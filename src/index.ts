// Worker 入口：只做 http / scheduled / queue 分发

import { handleQueueBatch } from "./consumer";
import { route } from "./routes";
import { runScheduler } from "./scheduler";
import type { Env, QueueMessage } from "./types";

export default {
  async fetch(request: Request, env: Env, ctx: ExecutionContext): Promise<Response> {
    try {
      return await route(request, env, ctx);
    } catch (err) {
      // 把 Worker 异常直接回给调用方，避免只看到 1101 看不到原因
      console.error("[fetch] 未处理异常:", err);
      const detail = err instanceof Error ? `${err.message}\n${err.stack ?? ""}` : String(err);
      return Response.json({ error: "internal_error", detail: detail.slice(0, 2000) }, { status: 500 });
    }
  },

  async scheduled(_controller: ScheduledController, env: Env, ctx: ExecutionContext): Promise<void> {
    ctx.waitUntil(runScheduler(env));
  },

  async queue(batch: MessageBatch<QueueMessage>, env: Env): Promise<void> {
    await handleQueueBatch(batch, env);
  },
};
