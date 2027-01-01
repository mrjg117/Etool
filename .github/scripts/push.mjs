// GHA 批量推送脚本：以 GitHub OIDC 身份向 Worker 一次性领取整批私钥与证书
// （仅进内存），ssh2 逐台直连客户机写全部文件 + 可选 reload，逐 job 回报。
// 单台失败不影响其他台（继续推剩余的）；有失败则进程退出码非 0（workflow
// 标红但结果已逐台回报）。不落盘、不打印任何机密；进程结束内存即销毁。

import { createHash } from "node:crypto";
import { Client } from "ssh2";

const [, , origin, batchId] = process.argv;
if (!origin || !batchId) {
  console.error("usage: push.mjs <origin> <batch_id>");
  process.exit(2);
}

// GHA 注入的 OIDC 换取端点（permissions: id-token: write 时存在）
const OIDC_URL = process.env.ACTIONS_ID_TOKEN_REQUEST_URL;
const OIDC_TOK = process.env.ACTIONS_ID_TOKEN_REQUEST_TOKEN;

async function oidcJwt() {
  if (!OIDC_URL || !OIDC_TOK) {
    console.error("no OIDC identity: missing ACTIONS_ID_TOKEN_REQUEST_* (need permissions: id-token: write)");
    process.exit(3);
  }
  const res = await fetch(`${OIDC_URL}&audience=etool`, { headers: { Authorization: `Bearer ${OIDC_TOK}` } });
  if (!res.ok) {
    console.error(`oidc token request failed: HTTP ${res.status}`);
    process.exit(3);
  }
  return (await res.json()).value;
}

const bundles = await fetchBundles();
let failed = 0;

for (const b of bundles) {
  const tag = `${b.host}:${b.port}`;
  let actualFingerprint = "";
  try {
    const output = await connectAndPush(b, (key) => {
      actualFingerprint = createHash("sha256").update(key).digest("base64");
      // TOFU：expected 为空时接受并回报指纹；有期望值则严格比对
      return !b.expectedFingerprint || actualFingerprint === b.expectedFingerprint;
    });
    await report(b.jobId, true, output, actualFingerprint);
    console.log(`ok ${tag}`);
  } catch (err) {
    failed++;
    const msg = String(err?.message ?? err);
    await report(b.jobId, false, msg, actualFingerprint);
    console.error(`FAIL ${tag}: ${msg}`);
  }
}

process.exit(failed ? 1 : 0);

async function fetchBundles() {
  const res = await fetch(`${origin}/p/push/batch?batch=${encodeURIComponent(batchId)}`, {
    headers: { Authorization: `Bearer ${await oidcJwt()}` },
  });
  if (!res.ok) {
    console.error(`fetch batch failed: HTTP ${res.status}`);
    process.exit(3);
  }
  const b = await res.json();
  const bundles = Array.isArray(b.bundles) ? b.bundles : null;
  if (!bundles || !bundles.length) {
    console.error("batch has no claimable bundles");
    process.exit(3);
  }
  for (const x of bundles) {
    for (const k of ["jobId", "host", "port", "user", "remotePath", "privPem", "fullchainPem", "keyPem"]) {
      if (!x[k]) {
        console.error(`bundle missing field: ${k}`);
        process.exit(3);
      }
    }
  }
  return bundles;
}

function shQuote(s) {
  return `'${s.replace(/'/g, `'\\''`)}'`;
}

function buildScript(b) {
  const files = [
    ["fullchain.pem", b.fullchainPem],
    ["cert.pem", b.leafPem ?? b.fullchainPem],
    ["key.pem", b.keyPem],
  ];
  const b64 = (pem) => Buffer.from(pem).toString("base64");
  const lines = ["set -e", `mkdir -p ${shQuote(b.remotePath)}`];
  for (const [name, content] of files) {
    lines.push(`base64 -d > ${shQuote(`${b.remotePath}/${name}`)} <<'EOETOOL'`, b64(content), "EOETOOL");
  }
  lines.push(`chmod 600 ${shQuote(`${b.remotePath}/key.pem`)}`);
  if ((b.reloadCmd ?? "").trim()) lines.push(b.reloadCmd.trim());
  lines.push("echo ETOOL_PUSH_OK");
  return lines.join("\n") + "\n";
}

function connectAndPush(b, verifyFingerprint) {
  return new Promise((resolve, reject) => {
    const conn = new Client();
    let settled = false;
    const done = (fn, v) => {
      if (settled) return;
      settled = true;
      try { conn.end(); } catch { /* 已关 */ }
      fn(v);
    };
    conn
      .on("error", (e) => done(reject, new Error(`ssh: ${e.message}`)))
      .on("close", () => done(reject, new Error("ssh connection closed before finish")))
      .on("ready", () => {
        conn.exec(buildScript(b), (err, stream) => {
          if (err) return done(reject, err);
          let out = "";
          stream
            .on("data", (d) => (out += d.toString()))
            .on("stderr", (d) => (out += d.toString()))
            .on("close", (code) => {
              if (code !== 0) return done(reject, new Error(`remote exit ${code}: ${out.slice(-400).trim()}`));
              if (!out.includes("ETOOL_PUSH_OK")) return done(reject, new Error(`marker missing: ${out.slice(-400).trim()}`));
              done(resolve, out.trim().slice(0, 400));
            });
        });
      });
    conn.connect({
      host: b.host,
      port: Number(b.port),
      username: b.user,
      privateKey: Buffer.from(b.privPem),
      readyTimeout: 15_000,
      hostVerifier: (key, cb) => cb(verifyFingerprint(key)),
    });
  });
}

async function report(jobId, ok, message, fingerprint) {
  try {
    await fetch(`${origin}/p/push/report?job=${encodeURIComponent(jobId)}`, {
      method: "POST",
      headers: { "Content-Type": "application/json", Authorization: `Bearer ${await oidcJwt()}` },
      body: JSON.stringify(
        ok
          ? { ok: true, output: message, fingerprint }
          : { ok: false, error: String(message).slice(0, 500), fingerprint },
      ),
    });
  } catch (e) {
    console.error(`report failed: ${e.message}`);
  }
}
