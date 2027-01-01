// 推送管理端点：SSH 密钥、目标 CRUD（含列表级自动推送开关）、批量触发推送
// （/api/push*），以及 GHA runner 专用免 Access 端点（/p/push/batch、/p/push/job、
// /p/push/report，OIDC 鉴权）

import { json } from "./http";
import { validDomain } from "./auth";
import {
  deletePushTarget,
  getCert,
  getPushTarget,
  listPushJobs,
  listPushTargets,
  rememberOrigin,
  savePushTarget,
} from "./store";
import {
  completeJob,
  dispatchPushBatch,
  ensurePushKey,
  loadPushBundle,
  loadPushBundles,
  verifyOidc,
  type PushReport,
} from "./push";
import { getPushKey } from "./store";
import type { Env, PushTarget } from "./types";

// 生成/返回 SSH 公钥（幂等：已有即返回现有）
export async function handlePushKeyGen(_request: Request, env: Env): Promise<Response> {
  const key = await ensurePushKey(env);
  return json({ pubSsh: key.pubSsh });
}

export async function handlePushTargets(request: Request, env: Env, url: URL): Promise<Response> {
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
    id: crypto.randomUUID().slice(0, 8),
    host,
    port,
    user,
    remotePath: remotePath.replace(/\/+$/, ""),
    domain,
    reloadCmd: reloadCmd || undefined,
    autoPush: body.autoPush === true || undefined,
    createdAtIso: new Date().toISOString(),
  };
  await rememberOrigin(env.etool, url.origin);
  await savePushTarget(env.etool, t);
  return json({ ok: true });
}

// 列表级自动推送开关：on = 证书更新后由 cron 自动批量推
export async function handlePushAuto(request: Request, env: Env, url: URL): Promise<Response> {
  const body = (await request.json().catch(() => ({}))) as { id?: string; on?: boolean };
  const t = await getPushTarget(env.etool, (body.id ?? "").trim());
  if (!t) return json({ error: "not_found" }, 404);
  t.autoPush = body.on === true;
  await rememberOrigin(env.etool, url.origin);
  await savePushTarget(env.etool, t);
  return json({ ok: true, autoPush: t.autoPush });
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

// 触发推送（单台/批量）：body { id } 或 { ids } → 校验 → 一批一次 dispatch GHA
export async function handlePushRun(request: Request, env: Env, url: URL): Promise<Response> {
  const body = (await request.json().catch(() => ({}))) as { id?: string; ids?: string[] };
  const rawIds = Array.isArray(body.ids) && body.ids.length ? body.ids : body.id ? [body.id] : [];
  const ids = [...new Set(rawIds.map((i) => String(i).trim()).filter(Boolean))];
  if (!ids.length) return json({ error: "invalid_request" }, 400);
  const skipped: { id: string; host?: string; error: string }[] = [];
  const targets: PushTarget[] = [];
  for (const id of ids) {
    const t = await getPushTarget(env.etool, id);
    if (!t) {
      skipped.push({ id, error: "not_found" });
      continue;
    }
    const cert = await getCert(env.etool, t.domain);
    if (!cert || cert.status !== "active" || !cert.certPem || !cert.keyPem) {
      skipped.push({ id, host: t.host, error: "cert_not_active" });
      continue;
    }
    targets.push(t);
  }
  if (!targets.length) return json({ error: skipped[0]?.error ?? "nothing_to_push", skipped }, 400);
  await rememberOrigin(env.etool, url.origin);
  const r = await dispatchPushBatch(env, targets, url.origin);
  if (!r.ok) return json({ error: "dispatch_failed", detail: r.error, skipped }, 502);
  return json({ ok: true, batchId: r.batchId, count: targets.length, skipped });
}

// ---------- GHA runner 端点（免 Access，GitHub OIDC 鉴权） ----------

function oidcError(err: unknown): Response {
  return json({ error: err instanceof Error ? err.message : "forbidden" }, 403);
}

// runner 领取整批：OIDC 校验 → 一次性下发全部 bundle → jobs 进 running
export async function handlePushBatchFetch(request: Request, env: Env, url: URL): Promise<Response> {
  const batchId = url.searchParams.get("batch") ?? "";
  if (!batchId) return json({ error: "invalid_request" }, 400);
  try {
    await verifyOidc(env, request);
  } catch (err) {
    return oidcError(err);
  }
  const bundles = await loadPushBundles(env, batchId);
  if (!bundles || !bundles.length) return json({ error: "batch unavailable or already taken" }, 409);
  return json({ bundles });
}

// runner 领取单任务（旧 workflow 兼容，仅处理改造前在途任务）
export async function handlePushJobFetch(request: Request, env: Env, url: URL): Promise<Response> {
  const jobId = url.searchParams.get("job") ?? "";
  if (!jobId) return json({ error: "invalid_request" }, 400);
  try {
    await verifyOidc(env, request);
  } catch (err) {
    return oidcError(err);
  }
  // loadPushBundle 已把 job 置为 running（一次性语义）
  const bundle = await loadPushBundle(env, jobId);
  if (!bundle) return json({ error: "job unavailable or already taken" }, 409);
  return json(bundle);
}

// runner 回报结果（逐 job）：OIDC 校验 → 更新 job + TOFU 指纹
export async function handlePushReport(request: Request, env: Env, url: URL): Promise<Response> {
  const jobId = url.searchParams.get("job") ?? "";
  if (!jobId) return json({ error: "invalid_request" }, 400);
  try {
    await verifyOidc(env, request);
  } catch (err) {
    return oidcError(err);
  }
  const body = (await request.json().catch(() => ({}))) as Partial<PushReport>;
  const report: PushReport = {
    ok: !!body.ok,
    error: typeof body.error === "string" ? body.error : undefined,
    output: typeof body.output === "string" ? body.output : undefined,
    fingerprint: typeof body.fingerprint === "string" ? body.fingerprint : undefined,
  };
  const job = await completeJob(env, jobId, report);
  if (!job) return json({ error: "job not running" }, 409);
  return json({ ok: true });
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
