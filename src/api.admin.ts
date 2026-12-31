// 管理面端点：页面外壳、登录、通行密钥、状态快照、设置（/ 与 /api/*）

import { createSessionCookie, isAdmin, verifyPassword } from "./auth";
import { platformList } from "./dns";
import { clientIp, json, rateLimited } from "./http";
import { pushState } from "./api.push";
import {
  deleteWebauthnCredential,
  getLogs,
  getSettings,
  getWebauthnCredential,
  listCertIndex,
  listDnsAccounts,
  saveSettings,
  saveWebauthnCredential,
} from "./store";
import { verifyTotp } from "./totp";
import { renderPage } from "./ui";
import type {
  AssertionRequest,
  RegisterRequest,
  StoredCredential,
} from "./webauthn";
import { makeChallengeToken, verifyAssertion, verifyRegistration } from "./webauthn";
import type { Env, Settings } from "./types";

// 控制页（受 Access 保护；登录态由页面自身展示）
export async function handleAdminPage(request: Request, env: Env): Promise<Response> {
  return new Response(renderPage(await isAdmin(request, env)), {
    headers: { "Content-Type": "text/html; charset=utf-8", "Cache-Control": "no-store" },
  });
}

export async function handleLogin(request: Request, env: Env): Promise<Response> {
  if (rateLimited(clientIp(request))) return json({ error: "too_many_requests" }, 429);
  const body = (await request.json().catch(() => ({}))) as { password?: string; totp?: string };
  if (!env.ADMIN_PASSWORD_HASH || !env.SESSION_SECRET) {
    return json({ error: "admin_not_configured" }, 500);
  }
  if (!(await verifyPassword(body.password ?? "", env.ADMIN_PASSWORD_HASH))) {
    return json({ error: "invalid_password" }, 401);
  }
  // TOTP 二验：settings 里配了密钥就强制（登录低频，1 次 KV 读无压力）
  const settings = await getSettings(env.etool);
  if (settings.totpSecret) {
    if (!body.totp) return json({ error: "totp_required" }, 401);
    if (!(await verifyTotp(settings.totpSecret, body.totp))) {
      return json({ error: "invalid_totp" }, 401);
    }
  }
  return json({ ok: true }, 200, {
    "Set-Cookie": await createSessionCookie(env.SESSION_SECRET),
    "Cache-Control": "no-store",
  });
}

export async function handleLogout(): Promise<Response> {
  return json({ ok: true }, 200, {
    "Set-Cookie": "etool_session=; HttpOnly; Secure; SameSite=Strict; Path=/; Max-Age=0",
  });
}

// 通行密钥：登录选项（无需会话；未注册返回 404，前端隐藏按钮）
export async function handleWebauthnLoginOptions(_request: Request, env: Env, url: URL): Promise<Response> {
  const cred = await getWebauthnCredential(env.etool);
  if (!cred) return json({ error: "webauthn_not_set" }, 404);
  const { token, challenge } = await makeChallengeToken(env.SESSION_SECRET, "auth");
  return json({ token, challenge, rpId: url.hostname, allowCredentials: [cred.credId] });
}

// 通行密钥：登录（成功即发会话 cookie，免密码）
export async function handleWebauthnLogin(request: Request, env: Env, url: URL): Promise<Response> {
  if (rateLimited(clientIp(request))) return json({ error: "too_many_requests" }, 429);
  const cred = await getWebauthnCredential(env.etool);
  if (!cred) return json({ error: "webauthn_not_set" }, 404);
  const body = (await request.json().catch(() => ({}))) as AssertionRequest;
  try {
    await verifyAssertion(env.SESSION_SECRET, url.origin, url.hostname, body, cred);
  } catch (err) {
    return json({ error: "webauthn_failed", detail: err instanceof Error ? err.message : String(err) }, 401);
  }
  return json({ ok: true }, 200, {
    "Set-Cookie": await createSessionCookie(env.SESSION_SECRET),
    "Cache-Control": "no-store",
  });
}

// 通行密钥：注册选项（需管理员会话）
export async function handleWebauthnRegisterOptions(_request: Request, env: Env, url: URL): Promise<Response> {
  const { token, challenge } = await makeChallengeToken(env.SESSION_SECRET, "reg");
  return json({
    token,
    challenge,
    rp: { id: url.hostname, name: "Etool" },
    user: { id: "admin", name: "admin" },
  });
}

// 通行密钥：验证注册响应并存凭证（1 次 KV 写）
export async function handleWebauthnRegister(request: Request, env: Env, url: URL): Promise<Response> {
  const body = (await request.json().catch(() => ({}))) as RegisterRequest;
  let cred: StoredCredential;
  try {
    cred = await verifyRegistration(env.SESSION_SECRET, url.origin, body);
  } catch (err) {
    return json({ error: "webauthn_failed", detail: err instanceof Error ? err.message : String(err) }, 400);
  }
  await saveWebauthnCredential(env.etool, cred);
  return json({ ok: true });
}

export async function handleWebauthnDelete(_request: Request, env: Env): Promise<Response> {
  await deleteWebauthnCredential(env.etool);
  return json({ ok: true });
}

// 一次性数据快照：列表全部走 metadata，免读正文
export async function handleState(_request: Request, env: Env): Promise<Response> {
  const settings = await getSettings(env.etool);
  const [certs, dnsAccounts, logs, webauthnCred, push] = await Promise.all([
    listCertIndex(env.etool),
    listDnsAccounts(env.etool),
    getLogs(env.etool),
    getWebauthnCredential(env.etool),
    pushState(env),
  ]);
  return json({
    settings,
    certs,
    dnsAccounts,
    logs,
    platforms: platformList(),
    webauthn: !!webauthnCred,
    ...push,
  });
}

// 设置（不再含 DNS Token，DNS Token 走 /api/dns）
export async function handleSettings(request: Request, env: Env): Promise<Response> {
  const body = (await request.json().catch(() => ({}))) as Partial<Settings>;
  const current = await getSettings(env.etool);
  const next: Settings = {
    ...current,
    renewBeforeDays: Math.min(89, Math.max(1, Number(body.renewBeforeDays) || 30)),
    dnsPropagationSeconds: Math.min(120, Math.max(0, Number(body.dnsPropagationSeconds) || 0)),
    acmeContactEmail: body.acmeContactEmail?.trim() || undefined,
    allowedDomains: Array.isArray(body.allowedDomains)
      ? body.allowedDomains.map((s) => s.trim()).filter(Boolean) // 整行保存，格式见 auth.parsePullRules
      : current.allowedDomains,
    webhook: body.webhook?.trim() || undefined,
    // TOTP 密钥：传空串=清除禁用
    totpSecret: body.totpSecret !== undefined ? (body.totpSecret.trim() || undefined) : current.totpSecret,
    caProviders: Array.isArray(body.caProviders) && body.caProviders.length
      ? body.caProviders
      : current.caProviders,
  };
  await saveSettings(env.etool, next);
  return json({ ok: true });
}
