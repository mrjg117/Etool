// 签发编排：DNS-01 + 多 CA 顺序回退；成功 1 次写，中间失败 0 写

import { AcmeClient } from "./acme";
import {
  bytesToB64Url,
  createCsr,
  extractFirstCertificatePem,
  generateKeyPair,
  jwkThumbprint,
  parseNotAfterFromPemChain,
  pemToDer,
  pfxPasswordFor,
  privateKeyToPem,
  publicJwk,
} from "./crypto";
import { buildProvider, type DnsProvider, type TxtHandle } from "./dns";
import { buildPkcs12 } from "./pkcs12";
import { getAcmeCredentials, getCert, getDnsAccount, getSettings, saveAcmeCredentials, saveCert } from "./store";
import type { CaConfig, CertRecord, Env, Settings } from "./types";

const enc = new TextEncoder();
const sleep = (ms: number) => new Promise((r) => setTimeout(r, ms));

function identifiersFor(domain: string): string[] {
  const d = domain.toLowerCase();
  return d.startsWith("*.") ? [d, d.slice(2)] : [d];
}

export async function issueCertificate(
  env: Env,
  domain: string,
  force = false,
): Promise<CertRecord> {
  const kv = env.etool;
  const settings = await getSettings(kv);
  const rec = await getCert(kv, domain);
  if (!rec) throw new Error("证书不在登记表中，请先添加");

  // 幂等：已签发且未进入续期窗口则跳过
  const renewBeforeDays = settings.renewBeforeDays || 30;
  if (!force && rec.notAfterIso) {
    const left = Math.floor((new Date(rec.notAfterIso).getTime() - Date.now()) / 86400000);
    if (Number.isFinite(left) && left > renewBeforeDays) return rec;
  }

  const acct = await getDnsAccount(kv, rec.dnsAccountId);
  if (!acct) throw new Error("绑定的 DNS 账号不存在或已被删除");
  const dns = await buildProvider(acct, env.SESSION_SECRET);

  let lastError: unknown;
  for (const ca of settings.caProviders) {
    try {
      return await issueWithCa(env, settings, dns, rec, ca);
    } catch (err) {
      lastError = err;
      console.error(`[${domain}] CA ${ca.name} 签发失败: ${err instanceof Error ? err.message : err}`);
    }
  }
  throw new Error(
    `所有 CA 均失败: ${lastError instanceof Error ? lastError.message : String(lastError)}`,
  );
}

async function pollUntil<T>(
  fetchState: () => Promise<T>,
  pendingReason: (state: T) => string | null,
  attempts = 15,
  intervalMs = 2000,
): Promise<T> {
  for (let i = 0; i < attempts; i++) {
    const state = await fetchState();
    const reason = pendingReason(state);
    if (!reason) return state;
    await sleep(intervalMs);
  }
  throw new Error("ACME 轮询超时");
}

async function issueWithCa(
  env: Env,
  settings: Settings,
  dns: DnsProvider,
  rec: CertRecord,
  ca: CaConfig,
): Promise<CertRecord> {
  const kv = env.etool;
  const domain = rec.domain;
  const saved = await getAcmeCredentials(kv, ca.name);
  const { client, credentials } = await AcmeClient.create(ca.directory, {
    saved,
    eab: ca.eabKid && ca.eabHmac ? { kid: ca.eabKid, hmac: ca.eabHmac } : undefined,
    contact: settings.acmeContactEmail,
  });
  if (!saved || saved.kid !== credentials.kid) {
    await saveAcmeCredentials(kv, ca.name, credentials);
  }

  const thumbprint = await jwkThumbprint(publicJwk(credentials.jwk));
  const domains = identifiersFor(domain);
  const handles: TxtHandle[] = [];
  let zoneId = rec.zoneId;

  try {
    const orderRes = await client.post(client.url("newOrder"), {
      identifiers: domains.map((d) => ({ type: "dns", value: d })),
    });
    const orderUrl = orderRes.headers.get("location");
    if (!orderUrl || !orderRes.json?.authorizations) {
      throw new Error("newOrder 返回缺少 Location/authorizations");
    }
    const order = orderRes.json;

    // 1. 每个 authorization 取 dns-01 challenge，写 TXT（复用 zoneId 缓存）
    const challenges: Array<{ url: string }> = [];
    for (const authzUrl of order.authorizations as string[]) {
      const authz = (await client.post(authzUrl, null)).json;
      const challenge = (authz?.challenges ?? []).find(
        (c: any) => c.type === "dns-01" && (c.status === "pending" || c.status === "valid"),
      );
      if (!challenge) throw new Error(`authz ${authzUrl} 无可用 dns-01 challenge`);
      if (challenge.status === "valid") continue;
      challenges.push({ url: challenge.url });

      const keyAuth = `${challenge.token}.${thumbprint}`;
      const value = bytesToB64Url(
        new Uint8Array(await crypto.subtle.digest("SHA-256", enc.encode(keyAuth))),
      );
      const handle = await dns.upsertTxt(domain, value, zoneId);
      handles.push(handle);
      zoneId = handle.zoneId ?? zoneId;
    }

    // 2. 等 DNS 传播后触发验证
    const waitSec = Number(settings.dnsPropagationSeconds ?? env.DNS_PROPAGATION_SECONDS ?? 20);
    if (handles.length > 0 && waitSec > 0) await sleep(waitSec * 1000);
    for (const c of challenges) {
      await client.post(c.url, {});
    }

    // 3. 轮询 authorization
    for (const authzUrl of order.authorizations as string[]) {
      const state = await pollUntil(
        async () => (await client.post(authzUrl, null)).json,
        (a) => (a.status === "valid" ? null : a.status === "invalid" ? "invalid" : "pending"),
      );
      if (state.status !== "valid") {
        throw new Error(`验证失败: ${JSON.stringify(state.challenges ?? state).slice(0, 300)}`);
      }
    }

    // 4. 新密钥 + CSR，finalize
    const keys = await generateKeyPair();
    const csr = await createCsr(domains, keys);
    await client.post(order.finalize, { csr: bytesToB64Url(csr) });

    const finalOrder = await pollUntil(
      async () => (await client.post(orderUrl, null)).json,
      (o) => (o.status === "valid" ? null : o.status === "invalid" ? "invalid" : "pending"),
    );
    if (finalOrder.status !== "valid" || !finalOrder.certificate) {
      throw new Error(`finalize 失败: ${JSON.stringify(finalOrder).slice(0, 300)}`);
    }

    const certPem = await client.get(finalOrder.certificate);
    const keyPem = await privateKeyToPem(keys.privateKey);
    const notAfter = parseNotAfterFromPemChain(certPem);

    // 预生成全部格式（纯 CPU，同一次调用内吃掉，0 额外消耗），仍只 1 次 KV 写
    const leafPem = extractFirstCertificatePem(certPem);
    const bundlePem = `${certPem}${certPem.endsWith("\n") ? "" : "\n"}${keyPem}`;
    const derB64 = bytesToB64Url(pemToDer(leafPem));
    let pfxB64: string | undefined;
    try {
      pfxB64 = bytesToB64Url(await buildPkcs12(certPem, keyPem, pfxPasswordFor(domain), domain));
    } catch (err) {
      // PFX 失败不影响证书本体，下载时可用派生密码现算兜底
      console.error(`[${domain}] PFX 预生成失败: ${err instanceof Error ? err.message : err}`);
    }

    // 成功：原地覆盖，1 次 KV 写
    rec.status = "active";
    rec.certPem = certPem;
    rec.keyPem = keyPem;
    rec.leafPem = leafPem;
    rec.bundlePem = bundlePem;
    rec.derB64 = derB64;
    rec.pfxB64 = pfxB64;
    rec.notAfterIso = notAfter.toISOString();
    rec.provider = ca.name;
    rec.updatedAtIso = new Date().toISOString();
    rec.zoneId = zoneId;
    rec.lastError = undefined;
    rec.lastErrorAtIso = undefined;
    await saveCert(kv, rec);
    return rec;
  } finally {
    for (const handle of handles) {
      await dns.deleteTxt(handle);
    }
  }
}
