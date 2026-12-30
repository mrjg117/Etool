// DNS 账号管理端点（/api/dns*）

import { encryptText } from "./crypto";
import { buildProvider, PLATFORMS } from "./dns";
import { json } from "./http";
import { deleteDnsAccount, getDnsAccount, newId, saveDnsAccount } from "./store";
import type { DnsAccount, DnsPlatform, Env } from "./types";

export async function handleDnsAdd(request: Request, env: Env): Promise<Response> {
  const body = (await request.json().catch(() => ({}))) as {
    platform?: DnsPlatform;
    name?: string;
    token?: string;
  };
  const platform = body.platform;
  const name = (body.name ?? "").trim().slice(0, 60);
  if (!platform || !PLATFORMS[platform]) return json({ error: "invalid_platform" }, 400);
  if (!name) return json({ error: "invalid_name" }, 400);
  if (!body.token?.trim()) return json({ error: "invalid_token" }, 400);
  const acct: DnsAccount = {
    id: newId(),
    platform,
    name,
    createdAtIso: new Date().toISOString(),
    tokenEnc: await encryptText(env.SESSION_SECRET, body.token.trim()),
    status: "unverified",
  };
  await saveDnsAccount(env.etool, acct);
  // 添加后立即自动验证一次：把 验证时间/状态 顺手填上（1 次 subrequest，随添加动作发生）
  try {
    const provider = await buildProvider(acct, env.SESSION_SECRET);
    const result = await provider.verify();
    acct.status = result.ok ? "ok" : "fail";
    acct.statusDetail = result.detail.slice(0, 200);
    acct.verifiedAtIso = new Date().toISOString();
    await saveDnsAccount(env.etool, acct);
  } catch {
    /* 自动验证失败不阻塞添加，保持 unverified 可手动再验 */
  }
  return json({ ok: true, id: acct.id });
}

export async function handleDnsDelete(_request: Request, env: Env, url: URL): Promise<Response> {
  await deleteDnsAccount(env.etool, url.searchParams.get("id") ?? "");
  return json({ ok: true });
}

export async function handleDnsVerify(request: Request, env: Env): Promise<Response> {
  const body = (await request.json().catch(() => ({}))) as { id?: string };
  const acct = await getDnsAccount(env.etool, body.id ?? "");
  if (!acct) return json({ error: "not_found" }, 404);
  const provider = await buildProvider(acct, env.SESSION_SECRET);
  const result = await provider.verify();
  acct.status = result.ok ? "ok" : "fail";
  acct.statusDetail = result.detail.slice(0, 200);
  acct.verifiedAtIso = new Date().toISOString();
  await saveDnsAccount(env.etool, acct);
  return json({ ok: result.ok, detail: acct.statusDetail });
}
