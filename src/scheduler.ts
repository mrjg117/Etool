// Cron 分发：单一 scheduled 入口，新定时功能只需加任务函数并登记到 TASKS
//
// 续期网格：证书到期日逐渐对齐到 30 天刻度（unixDay % 30 === 0）。刻度日续期
// 的新证书到期日 = 刻度日 + 90 天，自动落在网格上；进了窗口但非刻度日时只在
// 剩余 < 4 天（安全底线）才强制续，其余等下一个刻度日。每张证书 ≤2 次续期落
// 网格，稳态每 60 天续一次、余量恰 30 天，到期日全部落在刻度上。
//
// 自动批量推送：扫「证书已更新而目标未推」的脏目标，打成一个批次一次 dispatch。
// 推送状态寄生在成功 job 的 certHash 里，本任务 0 KV 写（dispatch 失败才落 job）。

import { certHashOf, dispatchPushBatch } from "./push";
import { getCert, getSettings, listCertIndex, listPushJobs, listPushTargets } from "./store";
import type { Env, PushJob, PushTarget } from "./types";

type ScheduledTask = (env: Env) => Promise<void>;

const TASKS: ScheduledTask[] = [scanCertRenewals, scanAutoPush];

const DAY = 86400000;
const TICK_DAYS = 30; // 网格周期（天）
const SAFE_DAYS = 4; // 安全底线：剩余不足即强制续期/允许重推，不等网格
const RETRY_DAYS = 3; // 推送失败退避
const STALE_MS = 3600_000; // dispatched/running 超时视为卡死，放行重新派发

export async function runScheduler(env: Env): Promise<void> {
  for (const task of TASKS) await task(env);
}

function isTickDay(now: number): boolean {
  return Math.floor(now / DAY) % TICK_DAYS === 0;
}

// 低频扫描登记表：进入续期窗口的按网格规则入队（1 次 list，稳态 0 写）
async function scanCertRenewals(env: Env): Promise<void> {
  const settings = await getSettings(env.etool);
  const index = await listCertIndex(env.etool);
  const renewBefore = settings.renewBeforeDays || 30;
  const now = Date.now();
  const tick = isTickDay(now);
  let sent = 0;

  for (const entry of index) {
    const notAfter = entry.notAfter ? Date.parse(entry.notAfter) : NaN;
    // 无到期时间（排队中/失败/从未签发）：直接入队重试
    if (!Number.isFinite(notAfter)) {
      await env.etool_queue.send({ type: "cert-issue", domain: entry.domain });
      sent++;
      continue;
    }
    const remDays = Math.floor((notAfter - now) / DAY);
    if (remDays > renewBefore) continue; // 未进窗口
    // 刻度日续期 → 新到期日落网格；非刻度日仅安全底线强制
    if (!tick && remDays >= SAFE_DAYS) continue;
    await env.etool_queue.send({ type: "cert-issue", domain: entry.domain });
    sent++;
  }
  console.log(`[cron] 登记表 ${index.length} 条，入队 ${sent} 条${tick ? "（网格日）" : ""}`);
}

// 自动批量推送：只处理 autoPush=on 的目标；无 job / 证书已换 / 失败超退避 /
// 任务卡死 → 脏。无有效证书的目标安静跳过（不报错不重试）。
async function scanAutoPush(env: Env): Promise<void> {
  const settings = await getSettings(env.etool);
  if (!settings.workerOrigin) return; // 从未有过管理端请求，runner 无法回连
  const targets = await listPushTargets(env.etool);
  const auto = targets.filter((t) => t.autoPush === true);
  if (!auto.length) return;

  const jobs = await listPushJobs(env.etool, 1000);
  // listPushJobs 最新在前 → 正序遍历首个即每台最新 job（手动推送同样计入状态）
  const latest = new Map<string, PushJob>();
  for (const j of jobs) {
    if (!latest.has(j.targetId)) latest.set(j.targetId, j);
  }

  const now = Date.now();
  const dirty: PushTarget[] = [];
  for (const t of auto) {
    const cert = await getCert(env.etool, t.domain);
    if (!cert || cert.status !== "active" || !cert.certPem) continue;
    const last = latest.get(t.id);
    if (last) {
      if (last.status === "dispatched" || last.status === "running") {
        if (now - Date.parse(last.createdAtIso) < STALE_MS) continue; // 进行中
        // 卡死（dispatch 成功但 runner 没跑）→ 放行重新派发
      } else if (last.status === "done") {
        if (last.certHash === (await certHashOf(cert.certPem))) continue; // 已推过这张证书
      } else if (last.status === "failed" && last.finishedAtIso) {
        if (now - Date.parse(last.finishedAtIso) < RETRY_DAYS * DAY) continue; // 退避中
      }
    }
    dirty.push(t);
  }
  if (!dirty.length) return;
  console.log(`[cron] 自动推送 ${dirty.length} 台: ${dirty.map((t) => t.host).join(", ")}`);
  const r = await dispatchPushBatch(env, dirty, settings.workerOrigin);
  if (!r.ok) console.error(`[cron] 自动推送 dispatch 失败: ${r.error}`);
}
