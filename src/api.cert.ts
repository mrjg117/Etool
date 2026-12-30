// 证书相关端点：/p/cert（外部拉取）与 /api/cert*（管理）

import { checkPullAuth, validDomain } from "./auth";
import { b64UrlToBytes, extractFirstCertificatePem, pemToDer, pfxPasswordFor } from "./crypto";
import { json } from "./http";
import { buildPkcs12 } from "./pkcs12";
import {
  deleteCert,
  getCert,
  getDnsAccount,
  getSettings,
  saveCert,
} from "./store";
import type { CertStatus, Env } from "./types";

// 外部拉取证书（仅 active，0 KV 写；auth: pass，自行鉴权）
export async function handlePullCert(request: Request, env: Env, url: URL): Promise<Response> {
  const domain = (url.searchParams.get("domain") ?? "").trim().toLowerCase();
  if (!validDomain(domain)) return json({ error: "invalid_domain" }, 400);
  const settings = await getSettings(env.etool);
  const authErr = checkPullAuth(request, env, settings, domain);
  if (authErr) return json({ error: authErr.error }, authErr.status);

  const cert = await getCert(env.etool, domain);
  if (!cert || cert.status !== "active" || !cert.certPem) {
    return json({ error: "not_found" }, 404);
  }
  const etag = `"${cert.updatedAtIso}-${cert.notAfterIso}"`;
  if (request.headers.get("if-none-match") === etag) {
    return new Response(null, { status: 304, headers: { ETag: etag } });
  }
  return json(
    {
      domain: cert.domain,
      certPem: cert.certPem,
      keyPem: cert.keyPem,
      notAfter: cert.notAfterIso,
      provider: cert.provider,
    },
    200,
    { ETag: etag, "Cache-Control": "no-store" },
  );
}

// 登记新证书：直接进表 + 入队
export async function handleCertAdd(request: Request, env: Env): Promise<Response> {
  const body = (await request.json().catch(() => ({}))) as {
    domain?: string;
    dnsAccountId?: string;
  };
  const domain = (body.domain ?? "").trim().toLowerCase();
  const dnsAccountId = (body.dnsAccountId ?? "").trim();
  if (!validDomain(domain)) return json({ error: "invalid_domain" }, 400);
  if (!dnsAccountId || !(await getDnsAccount(env.etool, dnsAccountId))) {
    return json({ error: "dns_account_not_found" }, 400);
  }
  const existing = await getCert(env.etool, domain);
  if (existing) return json({ error: "already_exists" }, 409);
  const rec = {
    domain,
    status: "pending" as CertStatus,
    dnsAccountId,
    createdAtIso: new Date().toISOString(),
  };
  await saveCert(env.etool, rec);
  await env.etool_queue.send({ type: "cert-issue", domain, force: true });
  return json({ ok: true }, 202);
}

// 证书详情（全文，含 PEM/KEY）
export async function handleCertDetail(_request: Request, env: Env, url: URL): Promise<Response> {
  const domain = (url.searchParams.get("domain") ?? "").trim().toLowerCase();
  const cert = await getCert(env.etool, domain);
  if (!cert) return json({ error: "not_found" }, 404);
  let fingerprint: string | undefined;
  if (cert.certPem) {
    try {
      const der = pemToDer(cert.certPem);
      fingerprint = [...new Uint8Array(await crypto.subtle.digest("SHA-256", der as BufferSource))]
        .map((b) => b.toString(16).padStart(2, "0"))
        .join(":");
    } catch {
      // 忽略指纹计算失败
    }
  }
  return json({ ...cert, fingerprint });
}

export async function handleCertDelete(_request: Request, env: Env, url: URL): Promise<Response> {
  const domain = (url.searchParams.get("domain") ?? "").trim().toLowerCase();
  if (!validDomain(domain)) return json({ error: "invalid_domain" }, 400);
  await deleteCert(env.etool, domain);
  return json({ ok: true });
}

export async function handleCertIssue(request: Request, env: Env): Promise<Response> {
  const body = (await request.json().catch(() => ({}))) as { domain?: string };
  const domain = (body.domain ?? "").trim().toLowerCase();
  if (!validDomain(domain)) return json({ error: "invalid_domain" }, 400);
  await env.etool_queue.send({ type: "cert-issue", domain, force: true });
  return json({ ok: true }, 202);
}

// 多格式下载：fullchain / bundle / cert / key / der / pfx（签发时已预生成，此处即取即回）
export async function handleCertDownload(_request: Request, env: Env, url: URL): Promise<Response> {
  const domain = (url.searchParams.get("domain") ?? "").trim().toLowerCase();
  const fmt = url.searchParams.get("fmt") ?? "fullchain";
  if (!validDomain(domain)) return json({ error: "invalid_request" }, 400);
  const cert = await getCert(env.etool, domain);
  if (!cert || cert.status !== "active" || !cert.certPem || !cert.keyPem) {
    return json({ error: "not_found" }, 404);
  }

  const file = (body: Uint8Array | string, filename: string, type: string) =>
    new Response(body as BodyInit, {
      headers: {
        "Content-Type": type,
        "Content-Disposition": `attachment; filename="${filename}"`,
        "Cache-Control": "no-store",
      },
    });

  // 旧证书记录缺预生成字段时，纯 CPU 现算兜底（0 KV 写）
  const leafPem = cert.leafPem ?? extractFirstCertificatePem(cert.certPem);
  if (fmt === "fullchain") return file(cert.certPem, `${domain}.pem`, "application/x-pem-file");
  if (fmt === "bundle")
    return file(cert.bundlePem ?? `${cert.certPem}\n${cert.keyPem}`, `${domain}-bundle.pem`, "application/x-pem-file");
  if (fmt === "cert") return file(leafPem, `${domain}-cert.pem`, "application/x-pem-file");
  if (fmt === "key") return file(cert.keyPem, `${domain}.key`, "application/x-pem-file");
  if (fmt === "der")
    return file(cert.derB64 ? b64UrlToBytes(cert.derB64) : pemToDer(leafPem), `${domain}.cer`, "application/x-x509-ca-cert");
  if (fmt === "pfx") {
    let bytes: Uint8Array | null = cert.pfxB64 ? b64UrlToBytes(cert.pfxB64) : null;
    if (!bytes) bytes = await buildPkcs12(cert.certPem, cert.keyPem, pfxPasswordFor(domain), domain);
    return file(bytes, `${domain}.pfx`, "application/x-pkcs12");
  }
  return json({ error: "invalid_format" }, 400);
}
