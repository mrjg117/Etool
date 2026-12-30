// Cron 分发：单一 scheduled 入口，新定时功能只需加任务函数并登记到 TASKS

import { getSettings, listCertIndex } from "./store";
import type { Env } from "./types";

type ScheduledTask = (env: Env) => Promise<void>;

const TASKS: ScheduledTask[] = [scanCertRenewals];

export async function runScheduler(env: Env): Promise<void> {
  for (const task of TASKS) await task(env);
}

// 低频扫描登记表，到期或未签发的入队（1 次 list，0 写）
async function scanCertRenewals(env: Env): Promise<void> {
  const settings = await getSettings(env.etool);
  const index = await listCertIndex(env.etool);
  const renewBefore = settings.renewBeforeDays || 30;
  const now = Date.now();
  let sent = 0;

  for (const entry of index) {
    const notAfter = entry.notAfter ? Date.parse(entry.notAfter) : NaN;
    // 无到期时间（排队中/失败/从未签发）或已进入续期窗口
    const due =
      !Number.isFinite(notAfter) ||
      Math.floor((notAfter - now) / 86400000) <= renewBefore;
    if (due) {
      await env.etool_queue.send({ type: "cert-issue", domain: entry.domain });
      sent++;
    }
  }
  console.log(`[cron] 登记表 ${index.length} 条，入队 ${sent} 条`);
}
