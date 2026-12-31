// SSH 推送编排：页面触发 → dispatch GHA → runner 以 GitHub OIDC 身份向
// Worker 换取私钥与证书（仅进内存）→ ssh2 直连客户机写文件 → 回报结果。
// 机密分布：SSH 私钥 / GITHUB_TOKEN 只存 Worker；runner 只在内存短暂持有
// 私钥，不落盘、不打印、job 结束销毁；除本仓库 push workflow 外无人可换凭据。

import { base64ToBytes, concat, decryptText, encryptText, extractFirstCertificatePem } from "./crypto";
import { getCert, getPushJob, getPushKey, getPushTarget, savePushJob, savePushKey, savePushTarget } from "./store";
import type { Env, PushJob, PushJobStatus, PushKey, PushTarget } from "./types";

const enc = new TextEncoder();

function stdB64(bytes: Uint8Array): string {
  let s = "";
  for (let i = 0; i < bytes.length; i += 0x8000) {
    s += String.fromCharCode(...bytes.subarray(i, i + 0x8000));
  }
  return btoa(s);
}

function u32(n: number): Uint8Array {
  return new Uint8Array([(n >>> 24) & 255, (n >>> 16) & 255, (n >>> 8) & 255, n & 255]);
}

function sshString(b: Uint8Array): Uint8Array {
  return concat(u32(b.length), b);
}

// ---------- SSH 密钥对（ed25519） ----------

// ed25519 PKCS#8 → OpenSSH 容器 PEM（ssh2 v2 私钥解析只认 OPENSSH PRIVATE KEY）
function pkcs8ToOpenSshPem(pkcs8B64: string, pubBlobB64: string): string {
  const der = base64ToBytes(pkcs8B64);
  const seed = der.subarray(der.length - 32); // ed25519 PKCS#8 固定头部，末 32B 即私钥
  const pub = base64ToBytes(pubBlobB64);
  const u32 = (n: number): Uint8Array => new Uint8Array([(n >>> 24) & 255, (n >>> 16) & 255, (n >>> 8) & 255, n & 255]);
  const sstr = (b: Uint8Array): Uint8Array => concat(u32(b.length), b);
  const check = crypto.getRandomValues(new Uint8Array(4));
  // OpenSSH ed25519 布局：keytype → pub32 → sk64(seed‖pub) → comment → padding
  const pub32 = pub.subarray(pub.length - 32);
  const inner = concat(
    check,
    check,
    sstr(enc.encode("ssh-ed25519")),
    sstr(pub32),
    sstr(concat(seed, pub32)),
    sstr(enc.encode("etool")),
  );
  const pad = (8 - (inner.length % 8)) % 8;
  const padded = new Uint8Array(inner.length + pad);
  padded.set(inner);
  for (let i = 0; i < pad; i++) padded[inner.length + i] = i + 1;
  const body = concat(
    enc.encode("openssh-key-v1\0"),
    sstr(enc.encode("none")),
    sstr(enc.encode("none")),
    sstr(new Uint8Array(0)),
    u32(1),
    sstr(pub),
    sstr(padded),
  );
  const b64 = stdB64(body);
  return `-----BEGIN OPENSSH PRIVATE KEY-----\n${b64.match(/.{1,70}/g)?.join("\n") ?? b64}\n-----END OPENSSH PRIVATE KEY-----\n`;
}

// 从 pubSsh 单行提取 SSH wire 公钥 blob（旧 KV 记录兼容用）
function pubBlobFromPubSsh(pubSsh: string): string {
  return pubSsh.split(" ")[1] ?? "";
}

export async function ensurePushKey(env: Env): Promise<PushKey> {
  const existing = await getPushKey(env.etool);
  if (existing) return existing;
  const pair = (await crypto.subtle.generateKey({ name: "Ed25519" }, true, ["sign"])) as CryptoKeyPair;
  const pubRaw = new Uint8Array((await crypto.subtle.exportKey("raw", pair.publicKey)) as ArrayBuffer);
  const pkcs8 = stdB64(new Uint8Array((await crypto.subtle.exportKey("pkcs8", pair.privateKey)) as ArrayBuffer));
  const blob = concat(sshString(enc.encode("ssh-ed25519")), sshString(pubRaw));
  const key: PushKey = {
    pubSsh: `ssh-ed25519 ${stdB64(blob)} etool`,
    privEnc: await encryptText(env.SESSION_SECRET, pkcs8ToOpenSshPem(pkcs8, stdB64(blob))),
  };
  await savePushKey(env.etool, key);
  return key;
}

// 解密私钥（仅在响应给 runner 的瞬间进内存）；旧记录存的是 PKCS#8 base64，现场转 OpenSSH PEM
async function loadPrivPem(env: Env): Promise<string> {
  const key = await getPushKey(env.etool);
  if (!key) throw new Error("push_key_missing");
  const raw = await decryptText(env.SESSION_SECRET, key.privEnc);
  if (raw.startsWith("-----BEGIN")) return raw;
  return pkcs8ToOpenSshPem(raw, pubBlobFromPubSsh(key.pubSsh));
}

// ---------- GitHub OIDC：runner 自带身份 JWT，仅本仓库 push workflow 可通过 ----------

const OIDC_ISS = "https://token.actions.githubusercontent.com";

export async function verifyOidc(env: Env, request: Request): Promise<void> {
  const token = (request.headers.get("Authorization") ?? "").replace(/^Bearer\s+/i, "").trim();
  if (!token) throw new Error("oidc token missing");
  const parts = token.split(".");
  if (parts.length !== 3) throw new Error("oidc token malformed");
  const dec = new TextDecoder();
  const payload = JSON.parse(dec.decode(base64ToBytes(parts[1])));
  if (payload.iss !== OIDC_ISS) throw new Error("oidc issuer mismatch");
  if (payload.repository !== env.GITHUB_REPO) throw new Error("oidc repository mismatch");
  if (Number(payload.exp) < Math.floor(Date.now() / 1000)) throw new Error("oidc token expired");
  const header = JSON.parse(dec.decode(base64ToBytes(parts[0])));
  const jwks = (await (await fetch(`${OIDC_ISS}/.well-known/jwks`)).json()) as {
    keys: { kid: string; kty: string }[];
  };
  const jwk = jwks.keys.find((k) => k.kid === header.kid && k.kty === "RSA");
  if (!jwk) throw new Error("oidc signing key not found");
  const key = await crypto.subtle.importKey("jwk", jwk, { name: "RSASSA-PKCS1-v1_5", hash: "SHA-256" }, false, ["verify"]);
  const ok = await crypto.subtle.verify(
    "RSASSA-PKCS1-v1_5",
    key,
    base64ToBytes(parts[2]),
    enc.encode(`${parts[0]}.${parts[1]}`),
  );
  if (!ok) throw new Error("oidc signature invalid");
}

// ---------- job 状态 ----------

export async function setJob(
  env: Env,
  job: PushJob,
  patch: Partial<PushJob> & { status?: PushJobStatus },
): Promise<void> {
  const next: PushJob = { ...job, ...patch };
  if (patch.status === "done" || patch.status === "failed") {
    next.finishedAtIso = new Date().toISOString();
  }
  await savePushJob(env.etool, next);
}

// ---------- dispatch GHA ----------

// inputs 只含 job_id 与 origin，均非机密；凭据由 runner 的 OIDC 身份保证
export async function dispatchPush(
  env: Env,
  jobId: string,
  origin: string,
): Promise<{ ok: true } | { ok: false; status: number; error: string }> {
  if (!env.GITHUB_TOKEN || !env.GITHUB_REPO) {
    return { ok: false, status: 500, error: "github_not_configured" };
  }
  const res = await fetch(`https://api.github.com/repos/${env.GITHUB_REPO}/actions/workflows/push.yml/dispatches`, {
    method: "POST",
    headers: {
      Authorization: `Bearer ${env.GITHUB_TOKEN}`,
      Accept: "application/vnd.github+json",
      "X-GitHub-Api-Version": "2022-11-28",
      "User-Agent": "etool",
      "Content-Type": "application/json",
    },
    body: JSON.stringify({ ref: "main", inputs: { job_id: jobId, origin } }),
  });
  if (!res.ok) {
    const detail = (await res.text().catch(() => "")).slice(0, 200);
    return { ok: false, status: res.status, error: `github_dispatch_${res.status}: ${detail}` };
  }
  return { ok: true };
}

// ---------- runner 换取凭据（GET /p/push/job） ----------

export interface PushBundle {
  host: string;
  port: number;
  user: string;
  remotePath: string;
  reloadCmd?: string;
  expectedFingerprint?: string; // TOFU：空 = 首次，接受并回报指纹
  privPem: string;
  fullchainPem: string;
  leafPem: string;
  keyPem: string;
}

// 一次性领取：领走后 job → running，再次请求 409（私钥不会二次下发）
export async function loadPushBundle(env: Env, jobId: string): Promise<PushBundle | null> {
  const job = await getPushJob(env.etool, jobId);
  if (!job || job.status !== "dispatched") return null;
  const target = await getPushTarget(env.etool, job.targetId);
  if (!target) return null;
  const cert = await getCert(env.etool, job.domain);
  if (!cert || cert.status !== "active" || !cert.certPem || !cert.keyPem) return null;
  let privPem: string;
  try {
    privPem = await loadPrivPem(env);
  } catch {
    return null;
  }
  return {
    host: target.host,
    port: target.port,
    user: target.user,
    remotePath: target.remotePath,
    reloadCmd: target.reloadCmd,
    expectedFingerprint: target.fingerprint,
    privPem,
    fullchainPem: cert.certPem,
    leafPem: extractFirstCertificatePem(cert.certPem),
    keyPem: cert.keyPem,
  };
}

// ---------- runner 回报（POST /p/push/report） ----------

export interface PushReport {
  ok: boolean;
  error?: string;
  output?: string;
  fingerprint?: string; // 实际主机指纹；目标未登记时据此 TOFU
}

export async function completeJob(env: Env, jobId: string, report: PushReport): Promise<PushJob | null> {
  const job = await getPushJob(env.etool, jobId);
  // 只认 running 状态：防止重放已结束任务、抢占未触发任务
  if (!job || job.status !== "running") return null;
  const patch: Partial<PushJob> = report.ok
    ? { status: "done", output: (report.output ?? "").slice(0, 4096) }
    : { status: "failed", error: (report.error ?? "unknown").slice(0, 500), output: (report.output ?? "").slice(0, 4096) };
  const next = { ...job, ...patch, finishedAtIso: new Date().toISOString() };
  await savePushJob(env.etool, next);
  // TOFU：首次回报登记指纹（Worker 不再比对，runner 已按 expectedFingerprint 校验）
  if (report.fingerprint) {
    const target = await getPushTarget(env.etool, job.targetId);
    if (target && !target.fingerprint) {
      target.fingerprint = report.fingerprint.slice(0, 200);
      await savePushTarget(env.etool, target);
    }
  }
  return next;
}
