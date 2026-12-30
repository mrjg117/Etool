// Queue 分发：按 msg.type 查表；中间重试 0 KV 写，最终失败才落库 + 通知

import { validDomain } from "./auth";
import { issueCertificate } from "./issue";
import { appendLog, getCert, getSettings, notify, saveCert } from "./store";
import type { Env, QueueMessage, Settings } from "./types";

const MAX_ATTEMPTS = 3; // 与 wrangler.jsonc max_retries: 2 对应（首次 + 2 次重试）

type QueueHandler = (
  body: QueueMessage,
  msg: Message<QueueMessage>,
  env: Env,
  settings: Settings,
) => Promise<void>;

const HANDLERS: Record<QueueMessage["type"], QueueHandler> = {
  "cert-issue": handleCertIssue,
};

export async function handleQueueBatch(
  batch: MessageBatch<QueueMessage>,
  env: Env,
): Promise<void> {
  const settings = await getSettings(env.etool);
  for (const msg of batch.messages) {
    const handler = HANDLERS[msg.body?.type];
    if (!handler) {
      console.warn(`[consumer] 未知消息类型，丢弃: ${String(msg.body?.type)}`);
      msg.ack();
      continue;
    }
    await handler(msg.body, msg, env, settings);
  }
}

// 每条消息签 1 个域名；仅最终失败写 lastError + 日志环
async function handleCertIssue(
  body: QueueMessage,
  msg: Message<QueueMessage>,
  env: Env,
  settings: Settings,
): Promise<void> {
  const domain = (body.domain ?? "").trim().toLowerCase();
  if (!validDomain(domain)) {
    console.warn(`[consumer] 非法域名，丢弃: ${domain}`);
    msg.ack();
    return;
  }
  try {
    const rec = await issueCertificate(env, domain, Boolean(body.force));
    msg.ack();
    await notify(settings, `✅ ${domain} 证书已更新（${rec.provider}，至 ${rec.notAfterIso?.slice(0, 10)}）`);
  } catch (err) {
    const message = (err instanceof Error ? err.message : String(err)).slice(0, 300);
    console.error(`[consumer] ${domain} 第 ${msg.attempts} 次失败: ${message}`);
    if (msg.attempts >= MAX_ATTEMPTS) {
      // 最终失败：1 写（lastError 落库）+ 1 写（日志环形缓冲）
      const rec = await getCert(env.etool, domain);
      if (rec) {
        rec.status = "error";
        rec.lastError = message;
        rec.lastErrorAtIso = new Date().toISOString();
        await saveCert(env.etool, rec);
      }
      await appendLog(env.etool, { t: new Date().toISOString(), domain, msg: message });
      await notify(settings, `❌ ${domain} 签发最终失败: ${message}`);
    }
    msg.retry();
  }
}
