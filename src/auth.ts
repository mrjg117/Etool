// 单管理员鉴权：PBKDF2-SHA256 校验 + HMAC 签名 Cookie（0 KV 写）
// 外部拉取：Bearer Token + 域名白名单

import { bytesToB64Url } from "./crypto";
import type { Env, Settings } from "./types";

const enc = new TextEncoder();
const COOKIE = "etool_session";
const TTL_SECONDS = 12 * 3600;

function safeEqual(a: Uint8Array, b: Uint8Array): boolean {
  if (a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) diff |= a[i] ^ b[i];
  return diff === 0;
}

function safeEqualStr(a: string, b: string): boolean {
  return safeEqual(enc.encode(a), enc.encode(b));
}

export async function verifyPassword(password: string, stored: string): Promise<boolean> {
  // Secret 里直接存明文密码（CF Secret 写入后不可读），至少 8 位
  return stored.length >= 8 && safeEqualStr(password, stored);
}

async function signSession(secret: string, exp: number): Promise<string> {
  const key = await crypto.subtle.importKey(
    "raw",
    enc.encode(secret),
    { name: "HMAC", hash: "SHA-256" },
    false,
    ["sign"],
  );
  const sig = await crypto.subtle.sign("HMAC", key, enc.encode(String(exp)));
  return bytesToB64Url(new Uint8Array(sig));
}

export async function createSessionCookie(secret: string): Promise<string> {
  const exp = Math.floor(Date.now() / 1000) + TTL_SECONDS;
  const sig = await signSession(secret, exp);
  return `${COOKIE}=${exp}.${sig}; HttpOnly; Secure; SameSite=Strict; Path=/; Max-Age=${TTL_SECONDS}`;
}

export async function isAdmin(request: Request, env: Env): Promise<boolean> {
  if (!env.SESSION_SECRET) return false; // Secret 未配置时不抛异常，交给登录页报 admin_not_configured
  const cookie = request.headers.get("cookie") ?? "";
  const m = cookie.match(/(?:^|;\s*)etool_session=([^;]+)/);
  if (!m) return false;
  const [expStr, sig] = m[1].split(".");
  const exp = Number(expStr);
  if (!Number.isFinite(exp) || exp < Math.floor(Date.now() / 1000)) return false;
  if (!sig) return false;
  return safeEqualStr(sig, await signSession(env.SESSION_SECRET, exp));
}

export function validDomain(domain: string): boolean {
  // 每段：字母/数字/汉字开头结尾，中间可带连字符；末段（TLD）至少 2 字符且必须含字母或汉字——
  // 拒绝 1.2.3.4 / x.x.x.x 这类纯数字或单字符段串、x.x.x.x. 带尾点、以连字符开头结尾的段
  return /^(\*\.)?(?:[a-z0-9\u4e00-\u9fa5](?:[a-z0-9\u4e00-\u9fa5-]*[a-z0-9\u4e00-\u9fa5])?\.)+[a-z0-9\u4e00-\u9fa5-]*[a-z\u4e00-\u9fa5][a-z0-9\u4e00-\u9fa5-]{1,}$/.test(
    domain,
  );
}

// 免鉴权 IP 白名单行格式（只控制免 Token 拉取，Token 通道不限域名）：
//   域名列表或 *  -  IP列表（每项为精确 IP 或 IP/掩码，v4/v6 均可）
//   example.com,*.foo.com - 1.2.3.4,10.0.0.0/24,2001:db8::/32
//   * - 8.8.8.8          「*」= 免 Token 拉取所有已登记域名
export interface PullRule {
  domains: string[]; // ["*"] 表示全部域名
  ips: string[]; // 每项 "1.2.3.4" 或 "10.0.0.0/24"
}

// 解析 IP 为 { v: 4|6, n: bigint }；不合法返回 null。v6 不支持内嵌 IPv4 写法（::ffff:1.2.3.4）
export function parseIp(ip: string): { v: 4 | 6; n: bigint } | null {
  if (ip.includes(".")) {
    const p = ip.split(".");
    if (p.length !== 4) return null;
    let n = 0n;
    for (const x of p) {
      if (!/^\d{1,3}$/.test(x) || Number(x) > 255) return null;
      n = (n << 8n) + BigInt(Number(x));
    }
    return { v: 4, n };
  }
  const parts = ip.toLowerCase().split("::");
  if (parts.length > 2) return null;
  const head = parts[0] ? parts[0].split(":") : [];
  const tail = parts.length === 2 && parts[1] ? parts[1].split(":") : [];
  const fill = 8 - head.length - tail.length;
  if (fill < 0 || (parts.length === 1 && fill !== 0)) return null;
  const groups = [...head, ...Array(fill).fill("0"), ...tail];
  if (groups.some((g) => !/^[0-9a-f]{1,4}$/.test(g))) return null;
  let n = 0n;
  for (const g of groups) n = (n << 16n) + BigInt(parseInt(g, 16));
  return { v: 6, n };
}

// 校验单个 IP 条目：精确 IP 或 IP/掩码（掩码位数 v4≤32、v6≤128）
export function validIpEntry(s: string): boolean {
  const i = s.indexOf("/");
  const base = i === -1 ? s : s.slice(0, i);
  const bitsStr = i === -1 ? undefined : s.slice(i + 1);
  const p = parseIp(base);
  if (!p) return false;
  if (bitsStr === undefined) return true;
  if (!/^\d{1,3}$/.test(bitsStr)) return false;
  const bits = Number(bitsStr);
  return bits >= 0 && bits <= (p.v === 4 ? 32 : 128);
}

// 来源 IP 是否命中任一条目（精确按全位比较；掩码按前缀比较；v4/v6 不互跨）
export function ipMatches(ip: string, entries: string[]): boolean {
  const p = parseIp(ip);
  if (!p) return false;
  for (const e of entries) {
    const i = e.indexOf("/");
    const q = parseIp(i === -1 ? e : e.slice(0, i));
    if (!q || q.v !== p.v) continue;
    const max = BigInt(p.v === 4 ? 32 : 128);
    let mask = (1n << max) - 1n;
    if (i !== -1) {
      const bits = BigInt(Number(e.slice(i + 1)));
      mask = bits === 0n ? 0n : ((1n << bits) - 1n) << (max - bits);
    }
    if ((p.n & mask) === (q.n & mask)) return true;
  }
  return false;
}

export function parsePullRules(lines: string[]): PullRule[] {
  const out: PullRule[] = [];
  for (const raw of lines) {
    // 右侧锚定为 IP/CIDR/逗号集合，域名可含连字符不受影响
    const m = raw.trim().match(/^(.+?)\s*-\s*([0-9a-fA-F:./,]+)$/);
    if (!m) continue;
    const left = m[1].trim().toLowerCase();
    const domains = left === "*" ? ["*"] : left.split(",").map((s) => s.trim()).filter(validDomain);
    const ips = m[2].split(",").map((s) => s.trim()).filter(validIpEntry);
    if (domains.length && ips.length) out.push({ domains, ips });
  }
  return out;
}

export function isDomainAllowed(domain: string, allowed: string[]): boolean {
  if (!validDomain(domain)) return false;
  for (const entry of allowed) {
    const e = entry.trim().toLowerCase();
    if (e === "*") return true;
    if (e === domain) return true;
    if (e.startsWith("*.") && domain.endsWith(e.slice(1))) return true;
  }
  return false;
}

export function checkPullAuth(
  request: Request,
  env: Env,
  settings: Settings,
  domain: string,
): { status: 401 | 403; error: string } | null {
  // 1) IP 免 Token 通道：来源 IP 命中该行条目（精确或掩码）且域名在白名单内
  const ip = request.headers.get("cf-connecting-ip") ?? "";
  if (ip) {
    for (const r of parsePullRules(settings.allowedDomains ?? [])) {
      if (ipMatches(ip, r.ips) && isDomainAllowed(domain, r.domains)) return null;
    }
  }

  // 2) Token 通道：Token 对即可，不限域名（未登记的域名在 /cert 里自然 404）
  const auth = request.headers.get("authorization") ?? "";
  if (!env.PULL_TOKEN || !safeEqualStr(auth, `Bearer ${env.PULL_TOKEN}`)) {
    return { status: 401, error: "unauthorized" };
  }
  return null;
}
