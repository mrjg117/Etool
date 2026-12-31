// SSH 推送编排：目标管理数据在此之上，核心链路 = 页面触发 → dispatch GHA →
// GHA runner 哑字节桥（TCP↔WebSocket）→ Worker 内 SSH 客户端写证书。
// 机密分布：SSH 私钥 / GITHUB_TOKEN 只存 Worker；runner 只过密文，不留盘。

import { bytesToB64Url, concat, decryptText, encryptText, extractFirstCertificatePem } from "./crypto";
import { getCert, getPushKey, getPushJob, getPushTarget, newJobId, savePushJob, savePushKey, savePushTarget } from "./store";
import { SshClient, type SshSessionIo } from "./ssh";
import type { CertRecord, Env, PushJob, PushJobStatus, PushKey, PushTarget } from "./types";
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

export async function ensurePushKey(env: Env): Promise<PushKey> {
  const existing = await getPushKey(env.etool);
  if (existing) return existing;
  const pair = (await crypto.subtle.generateKey({ name: "Ed25519" }, true, [
    "sign",
  ])) as CryptoKeyPair;
  const pubRaw = new Uint8Array((await crypto.subtle.exportKey("raw", pair.publicKey)) as ArrayBuffer);
  const pkcs8 = new Uint8Array((await crypto.subtle.exportKey("pkcs8", pair.privateKey)) as ArrayBuffer);
  const blob = concat(sshString(enc.encode("ssh-ed25519")), sshString(pubRaw));
  const key: PushKey = {
    pubSsh: `ssh-ed25519 ${stdB64(blob)} etool`,
    pubBlobB64: stdB64(blob),
    privPkcs8B64: stdB64(pkcs8),
    privEnc: "",
  };
  key.privEnc = await encryptText(env.SESSION_SECRET, key.privPkcs8B64);
  await savePushKey(env.etool, key);
  return key;
}

async function loadPrivPkcs8(env: Env): Promise<string> {
  const key = await getPushKey(env.etool);
  if (!key) throw new Error("push_key_missing");
  return decryptText(env.SESSION_SECRET, key.privEnc);
}

// ---------- 桥接一次性令牌（90 秒有效，防重放） ----------

async function hmacToken(secret: string, payload: string): Promise<string> {
  const key = await crypto.subtle.importKey(
    "raw",
    enc.encode(secret),
    { name: "HMAC", hash: "SHA-256" },
    false,
    ["sign"],
  );
  const sig = new Uint8Array(await crypto.subtle.sign("HMAC", key, enc.encode(payload)));
  return bytesToB64Url(sig).slice(0, 32);
}

export async function makeBridgeToken(secret: string, jobId: string): Promise<string> {
  const exp = Math.floor(Date.now() / 1000) + 90;
  const payload = `${jobId}.${exp}`;
  return `${payload}.${await hmacToken(secret, `bridge|${payload}`)}`;
}

async function verifyBridgeToken(secret: string, jobId: string, token: string): Promise<boolean> {
  const parts = token.split(".");
  if (parts.length !== 3) return false;
  const [jid, expStr, mac] = parts;
  if (jid !== jobId || !/^\d+$/.test(expStr)) return false;
  if (Number(expStr) < Math.floor(Date.now() / 1000)) return false;
  const expect = await hmacToken(secret, `bridge|${jid}.${expStr}`);
  return mac === expect;
}

// ---------- 执行脚本（单 exec 写全部文件 + 可选 reload） ----------

function shQuote(s: string): string {
  return `'${s.replace(/'/g, `'\\''`)}'`;
}

export function buildScript(target: PushTarget, cert: CertRecord): string {
  const leaf = extractFirstCertificatePem(cert.certPem!);
  const files: [string, string][] = [
    ["fullchain.pem", cert.certPem!],
    ["cert.pem", leaf],
    ["key.pem", cert.keyPem!],
  ];
  const b64 = (pem: string) => stdB64(enc.encode(pem));
  const lines = ["set -e", `mkdir -p ${shQuote(target.remotePath)}`];
  for (const [name, content] of files) {
    const p = `${target.remotePath}/${name}`;
    lines.push(`base64 -d > ${shQuote(p)} <<'EOETOOL'`, b64(content), "EOETOOL");
  }
  lines.push(`chmod 600 ${shQuote(`${target.remotePath}/key.pem`)}`);
  if (target.reloadCmd?.trim()) lines.push(target.reloadCmd.trim());
  lines.push("echo ETOOL_PUSH_OK");
  return lines.join("\n") + "\n";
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

// 触发 bridge workflow；runner 回连 /p/bridge 建立 WebSocket 后 SSH 开始
export async function dispatchBridge(
  env: Env,
  jobId: string,
  origin: string,
  token: string,
  target: PushTarget,
): Promise<{ ok: true } | { ok: false; status: number; error: string }> {
  if (!env.GITHUB_TOKEN || !env.GITHUB_REPO) {
    return { ok: false, status: 500, error: "github_not_configured" };
  }
  const res = await fetch(
    `https://api.github.com/repos/${env.GITHUB_REPO}/actions/workflows/bridge.yml/dispatches`,
    {
      method: "POST",
      headers: {
        Authorization: `Bearer ${env.GITHUB_TOKEN}`,
        Accept: "application/vnd.github+json",
        "X-GitHub-Api-Version": "2022-11-28",
        "User-Agent": "etool",
        "Content-Type": "application/json",
      },
      body: JSON.stringify({
        ref: "main",
        inputs: {
          job_id: jobId,
          origin,
          token,
          host: target.host,
          port: String(target.port),
        },
      }),
    },
  );
  if (!res.ok) {
    const detail = (await res.text().catch(() => "")).slice(0, 200);
    return { ok: false, status: res.status, error: `github_dispatch_${res.status}: ${detail}` };
  }
  return { ok: true };
}

// ---------- bridge WebSocket 端点（/p/bridge） ----------

// GHA runner 专用：一次性 token 校验 + job 防重放（bridged 后拒绝再连）
export async function handleBridge(request: Request, env: Env, url: URL, ctx: ExecutionContext): Promise<Response> {
  const jobId = url.searchParams.get("job") ?? "";
  const token = url.searchParams.get("token") ?? "";
  if (!jobId || !(await verifyBridgeToken(env.SESSION_SECRET, jobId, token))) {
    return new Response("forbidden", { status: 403 });
  }
  const job = await getPushJob(env.etool, jobId);
  if (!job || job.status !== "dispatched") {
    return new Response("job unavailable", { status: 409 });
  }
  const pair = new WebSocketPair();
  pair[1].accept();
  ctx.waitUntil(executePush(env, jobId, pair[1]));
  return new Response(null, { status: 101, webSocket: pair[0] });
}

async function executePush(env: Env, jobId: string, ws: WebSocket): Promise<void> {
  const job = (await getPushJob(env.etool, jobId))!;
  const target = (await getPushTarget(env.etool, job.targetId))!;
  try {
    const cert = await getCert(env.etool, job.domain);
    if (!cert || cert.status !== "active" || !cert.certPem || !cert.keyPem) {
      throw new Error("certificate not active");
    }
    const privPkcs8B64 = await loadPrivPkcs8(env);
    const key = await getPushKey(env.etool);
    if (!key) throw new Error("push_key_missing");

    const io: SshSessionIo = {
      onData: (cb) => {
        // Workers WebSocket 无 DOM 风格 onmessage 属性，走 addEventListener
        ws.addEventListener("message", (ev) => {
          const d = (ev as MessageEvent).data;
          cb(typeof d === "string" ? enc.encode(d) : new Uint8Array(d as ArrayBuffer));
        });
      },
      onDead: (cb) => {
        ws.addEventListener("close", () => cb());
        ws.addEventListener("error", () => cb());
      },
      send: (d) => ws.send(d),
      close: () => {
        try {
          ws.close(1000, "done");
        } catch {
          // 已关
        }
      },
    };

    await setJob(env, job, { status: "bridged" });
    const client = new SshClient(io);
    const closed = new Promise<never>((_, reject) =>
      client.onDead(() => reject(new Error("bridge closed early"))),
    );
    const res = await Promise.race([
      client.run({
        user: target.user,
        privPkcs8B64,
        selfPubBlobB64: key.pubBlobB64,
        script: buildScript(target, cert),
        expectedFingerprint: target.fingerprint,
      }),
      closed,
    ]);
    // TOFU：首次连接登记指纹
    if (!target.fingerprint) {
      target.fingerprint = res.fingerprint;
      await savePushTarget(env.etool, target);
    }
    if (res.exec.exitCode !== undefined && res.exec.exitCode !== 0) {
      throw new Error(`remote exit ${res.exec.exitCode}: ${res.exec.output || "(no output)"}`);
    }
    await setJob(env, job, { status: "done", output: res.exec.output });
  } catch (err) {
    await setJob(env, job, {
      status: "failed",
      error: err instanceof Error ? err.message : String(err),
    });
  } finally {
    try {
      ws.close(1000, "done");
    } catch {
      // 已关
    }
  }
}
