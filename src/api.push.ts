// 推送管理端点：SSH 密钥、目标 CRUD、触发推送（/api/push*）

import { json } from "./http";
import { validDomain } from "./auth";
import {
  deletePushTarget,
  getCert,
  getPushJob,
  getPushTarget,
  listPushJobs,
  listPushTargets,
  newJobId,
  savePushJob,
  savePushTarget,
} from "./store";
import { dispatchBridge, ensurePushKey, makeBridgeToken, setJob } from "./push";
import { getPushKey } from "./store";
import type { Env, PushTarget } from "./types";

// 生成/返回 SSH 公钥（幂等：已有即返回现有）
export async function handlePushKeyGen(_request: Request, env: Env): Promise<Response> {
  const key = await ensurePushKey(env);
  return json({ pubSsh: key.pubSsh });
}

export async function handlePushTargets(request: Request, env: Env): Promise<Response> {
  const body = (await request.json().catch(() => ({}))) as Partial<PushTarget>;
  const host = (body.host ?? "").trim();
  const port = Number(body.port) || 22;
  const user = (body.user ?? "").trim();
  const remotePath = (body.remotePath ?? "").trim();
  const domain = (body.domain ?? "").trim().toLowerCase();
  const reloadCmd = (body.reloadCmd ?? "").trim();
  if (!/^[a-z0-9._-]{1,253}$/i.test(host)) return json({ error: "invalid_host" }, 400);
  if (port < 1 || port > 65535) return json({ error: "invalid_port" }, 400);
  if (!/^[a-z_][a-z0-9_-]{0,31}$/.test(user)) return json({ error: "invalid_user" }, 400);
  if (!remotePath.startsWith("/") || remotePath.includes("..")) {
    return json({ error: "invalid_path" }, 400);
  }
  if (!validDomain(domain)) return json({ error: "invalid_domain" }, 400);
  const t: PushTarget = {
    id: newJobId(),
    host,
    port,
    user,
    remotePath: remotePath.replace(/\/+$/, ""),
    domain,
    reloadCmd: reloadCmd || undefined,
    createdAtIso: new Date().toISOString(),
  };
  await savePushTarget(env.etool, t);
  return json({ ok: true });
}

export async function handlePushTargetDelete(_request: Request, env: Env, url: URL): Promise<Response> {
  const id = url.searchParams.get("id") ?? "";
  if (!id) return json({ error: "invalid_request" }, 400);
  await deletePushTarget(env.etool, id);
  return json({ ok: true });
}

// 重置主机指纹（TOFU 重新信任：下次推送重新记录）
export async function handlePushTrust(_request: Request, env: Env, url: URL): Promise<Response> {
  const id = url.searchParams.get("id") ?? "";
  const t = await getPushTarget(env.etool, id);
  if (!t) return json({ error: "not_found" }, 404);
  delete t.fingerprint;
  await savePushTarget(env.etool, t);
  return json({ ok: true });
}

// 触发推送：校验 → 建 job → dispatch GHA
export async function handlePushRun(request: Request, env: Env, url: URL): Promise<Response> {
  const body = (await request.json().catch(() => ({}))) as { id?: string };
  const id = (body.id ?? "").trim();
  const target = await getPushTarget(env.etool, id);
  if (!target) return json({ error: "not_found" }, 404);
  const cert = await getCert(env.etool, target.domain);
  if (!cert || cert.status !== "active" || !cert.certPem || !cert.keyPem) {
    return json({ error: "cert_not_active" }, 400);
  }
  await ensurePushKey(env);

  const jobId = newJobId();
  const job = {
    id: jobId,
    status: "dispatched" as const,
    targetId: target.id,
    host: `${target.host}:${target.port}`,
    domain: target.domain,
    createdAtIso: new Date().toISOString(),
  };
  const token = await makeBridgeToken(env.SESSION_SECRET, jobId);
  const origin = url.origin;
  const d = await dispatchBridge(env, jobId, origin, token, target);
  if (!d.ok) {
    await savePushJob(env.etool, { ...job, status: "failed", error: d.error });
    return json({ error: "dispatch_failed", detail: d.error }, 502);
  }
  await savePushJob(env.etool, job);
  return json({ ok: true, jobId });
}

// 列表（页面 state 用）
export async function pushState(env: Env): Promise<{
  targets: PushTarget[];
  jobs: Awaited<ReturnType<typeof listPushJobs>>;
  pubSsh: string | null;
}> {
  const [targets, jobs, key] = await Promise.all([
    listPushTargets(env.etool),
    listPushJobs(env.etool),
    getPushKey(env.etool),
  ]);
  return { targets, jobs, pubSsh: key?.pubSsh ?? null };
}
