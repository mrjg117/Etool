// 全站路由表：唯一声明端点的位置
//
// 访问分区（与 Cloudflare WAF / Access 策略一一对应）：
//   /               Access 保护；管理页、登录页
//   /api/*          Access 保护；auth=admin 走会话鉴权，auth=none 走登录流程
//   /p/*            免 Access；auth=pass 由 handler 自行鉴权（Token/IP 白名单）
//   /{slug}         预留短链（免 Access）

import {
  handleAdminPage,
  handleLogin,
  handleLogout,
  handleSettings,
  handleState,
  handleWebauthnDelete,
  handleWebauthnLogin,
  handleWebauthnLoginOptions,
  handleWebauthnRegister,
  handleWebauthnRegisterOptions,
} from "./api.admin";
import {
  handleCertAdd,
  handleCertDelete,
  handleCertDetail,
  handleCertDownload,
  handleCertIssue,
  handlePullCert,
} from "./api.cert";
import { handleDnsAdd, handleDnsDelete, handleDnsVerify } from "./api.dns";
import {
  handlePushAuto,
  handlePushBatchFetch,
  handlePushJobFetch,
  handlePushKeyGen,
  handlePushReport,
  handlePushRun,
  handlePushTargetDelete,
  handlePushTargets,
  handlePushTrust,
} from "./api.push";
import { isAdmin } from "./auth";
import { json } from "./http";
import type { Env } from "./types";

export type AuthMode = "admin" | "none" | "pass";
export type Handler = (request: Request, env: Env, url: URL, ctx: ExecutionContext) => Promise<Response>;
export interface Route {
  m: "GET" | "POST" | "DELETE";
  p: string;
  auth: AuthMode;
  h: Handler;
}

const ROUTES: Route[] = [
  // 免 Access 外部端点
  { m: "GET", p: "/p/cert", auth: "pass", h: handlePullCert },
  { m: "GET", p: "/p/health", auth: "pass", h: async () => json({ ok: true }) },
  { m: "GET", p: "/p/push/batch", auth: "pass", h: handlePushBatchFetch }, // GHA runner 领整批（OIDC）
  { m: "GET", p: "/p/push/job", auth: "pass", h: handlePushJobFetch }, // GHA runner 领单任务（OIDC，旧版兼容）
  { m: "POST", p: "/p/push/report", auth: "pass", h: handlePushReport }, // GHA runner 回报（OIDC）

  // 控制页 + 登录流程（Access 保护，应用内免会话）
  { m: "GET", p: "/", auth: "none", h: handleAdminPage },
  { m: "POST", p: "/api/login", auth: "none", h: handleLogin },
  { m: "POST", p: "/api/logout", auth: "none", h: handleLogout },
  { m: "POST", p: "/api/webauthn/login-options", auth: "none", h: handleWebauthnLoginOptions },
  { m: "POST", p: "/api/webauthn/login", auth: "none", h: handleWebauthnLogin },

  // 管理端点（Access + 会话双层）
  { m: "GET", p: "/api/state", auth: "admin", h: handleState },
  { m: "POST", p: "/api/settings", auth: "admin", h: handleSettings },
  { m: "GET", p: "/api/webauthn/register-options", auth: "admin", h: handleWebauthnRegisterOptions },
  { m: "POST", p: "/api/webauthn/register", auth: "admin", h: handleWebauthnRegister },
  { m: "DELETE", p: "/api/webauthn", auth: "admin", h: handleWebauthnDelete },

  { m: "POST", p: "/api/certs", auth: "admin", h: handleCertAdd },
  { m: "GET", p: "/api/cert", auth: "admin", h: handleCertDetail },
  { m: "DELETE", p: "/api/cert", auth: "admin", h: handleCertDelete },
  { m: "POST", p: "/api/issue", auth: "admin", h: handleCertIssue },
  { m: "GET", p: "/api/cert/download", auth: "admin", h: handleCertDownload },

  { m: "POST", p: "/api/dns", auth: "admin", h: handleDnsAdd },
  { m: "DELETE", p: "/api/dns", auth: "admin", h: handleDnsDelete },
  { m: "POST", p: "/api/dns/verify", auth: "admin", h: handleDnsVerify },

  // SSH 推送（页面/cron 触发 → 一次 GHA 批量推送 → 客户机）
  { m: "POST", p: "/api/push/keygen", auth: "admin", h: handlePushKeyGen },
  { m: "POST", p: "/api/push/targets", auth: "admin", h: handlePushTargets },
  { m: "DELETE", p: "/api/push/targets", auth: "admin", h: handlePushTargetDelete },
  { m: "POST", p: "/api/push/auto", auth: "admin", h: handlePushAuto }, // 列表级自动推送开关
  { m: "POST", p: "/api/push/trust", auth: "admin", h: handlePushTrust },
  { m: "POST", p: "/api/push/run", auth: "admin", h: handlePushRun }, // 单台/批量
];

const EXACT = new Map<string, Route>(ROUTES.map((r) => [`${r.m} ${r.p}`, r]));

// 精确匹配 + 前置鉴权，分发零正则
export async function route(request: Request, env: Env, ctx: ExecutionContext): Promise<Response> {
  const url = new URL(request.url);
  const r = EXACT.get(`${request.method} ${url.pathname}`);
  if (!r) return json({ error: "not_found" }, 404);
  if (r.auth === "admin" && !(await isAdmin(request, env))) {
    return json({ error: "unauthorized" }, 401);
  }
  return r.h(request, env, url, ctx);
}
