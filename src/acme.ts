// ACME v2 (RFC 8555) 客户端，WebCrypto ES256，无第三方依赖

import { base64ToBytes, bytesToB64Url, publicJwk } from "./crypto";

const enc = new TextEncoder();

export interface AcmeCredentials {
  jwk: JsonWebKey; // 含 d 的私钥 JWK
  kid: string;
}

export interface AcmeResponse {
  status: number;
  headers: Headers;
  json: any;
  text: string;
}

export class AcmeClient {
  private nonce = "";
  private readonly directory: Record<string, string>;
  private readonly privateKey: CryptoKey;
  private readonly jwk: JsonWebKey;
  private kid: string;
  private readonly eab?: { kid: string; hmac: string };
  private readonly contact?: string;

  private constructor(
    directory: Record<string, string>,
    jwk: JsonWebKey,
    privateKey: CryptoKey,
    kid: string,
    eab?: { kid: string; hmac: string },
    contact?: string,
  ) {
    this.directory = directory;
    this.jwk = jwk;
    this.privateKey = privateKey;
    this.kid = kid;
    this.eab = eab;
    this.contact = contact;
  }

  static async create(
    directoryUrl: string,
    options: {
      saved?: AcmeCredentials;
      eab?: { kid: string; hmac: string };
      contact?: string;
    } = {},
  ): Promise<{ client: AcmeClient; credentials: AcmeCredentials }> {
    const dirRes = await fetch(directoryUrl);
    if (!dirRes.ok) throw new Error(`Directory ${directoryUrl} HTTP ${dirRes.status}`);
    const directory = (await dirRes.json()) as Record<string, string>;

    let jwk: JsonWebKey;
    let privateKey: CryptoKey;
    if (options.saved?.jwk?.d) {
      jwk = options.saved.jwk;
      privateKey = await crypto.subtle.importKey(
        "jwk",
        jwk,
        { name: "ECDSA", namedCurve: "P-256" },
        false,
        ["sign"],
      );
    } else {
      const pair = (await crypto.subtle.generateKey(
        { name: "ECDSA", namedCurve: "P-256" },
        true,
        ["sign", "verify"],
      )) as CryptoKeyPair;
      jwk = (await crypto.subtle.exportKey("jwk", pair.privateKey)) as JsonWebKey;
      privateKey = pair.privateKey;
    }

    const client = new AcmeClient(
      directory,
      jwk,
      privateKey,
      options.saved?.kid ?? "",
      options.eab,
      options.contact,
    );
    await client.refreshNonce();

    if (!client.kid) {
      const payload: Record<string, unknown> = { termsOfServiceAgreed: true };
      if (options.contact) payload.contact = [`mailto:${options.contact}`];
      if (options.eab?.kid && options.eab?.hmac) {
        payload.externalAccountBinding = await client.buildEab();
      }
      const res = await client.post(directory.newAccount, payload);
      const location = res.headers.get("location");
      if (!location) throw new Error("newAccount missing Location header");
      client.kid = location;
    }

    return { client, credentials: { jwk, kid: client.kid } };
  }

  private async refreshNonce(): Promise<void> {
    const url = this.directory.newNonce ?? this.directory.newAccount;
    const res = await fetch(url, { method: "HEAD" });
    const nonce = res.headers.get("replay-nonce");
    if (!nonce) throw new Error(`Missing Replay-Nonce from ${url}`);
    this.nonce = nonce;
  }

  private async buildEab(): Promise<{ alg: string; kid: string; hmac: string }> {
    const eab = this.eab!;
    const protectedHeader = {
      alg: "HS256",
      kid: eab.kid,
      url: this.directory.newAccount,
    };
    const protectedB64 = bytesToB64Url(enc.encode(JSON.stringify(protectedHeader)));
    const payloadB64 = bytesToB64Url(enc.encode(JSON.stringify(publicJwk(this.jwk))));
    const keyBytes = base64ToBytes(eab.hmac.replace(/-/g, "+").replace(/_/g, "/"));
    const key = await crypto.subtle.importKey("raw", keyBytes, { name: "HMAC", hash: "SHA-256" }, false, ["sign"]);
    const sig = new Uint8Array(
      await crypto.subtle.sign("HMAC", key, enc.encode(`${protectedB64}.${payloadB64}`)),
    );
    return { alg: "HS256", kid: eab.kid, hmac: bytesToB64Url(sig) };
  }

  // payload === null 表示 POST-as-GET (RFC 8555 §6.3)
  async post(url: string, payload: unknown): Promise<AcmeResponse> {
    if (!this.nonce) await this.refreshNonce();
    const protectedHeader: Record<string, unknown> = {
      alg: "ES256",
      nonce: this.nonce,
      url,
    };
    if (this.kid) {
      protectedHeader.kid = this.kid;
    } else {
      protectedHeader.jwk = publicJwk(this.jwk);
    }
    const protectedB64 = bytesToB64Url(enc.encode(JSON.stringify(protectedHeader)));
    const payloadB64 = payload === null ? "" : bytesToB64Url(enc.encode(JSON.stringify(payload)));
    const rawSig = new Uint8Array(
      await crypto.subtle.sign(
        { name: "ECDSA", hash: "SHA-256" },
        this.privateKey,
        enc.encode(`${protectedB64}.${payloadB64}`),
      ),
    );

    const res = await fetch(url, {
      method: "POST",
      headers: { "Content-Type": "application/jose+json" },
      body: JSON.stringify({
        protected: protectedB64,
        payload: payloadB64,
        // RFC 7515 ES256 签名 = 裸 r||s (P1363, 64 字节)，不是 X.509 的 DER 编码
        signature: bytesToB64Url(rawSig),
      }),
    });

    const nonce = res.headers.get("replay-nonce");
    if (nonce) this.nonce = nonce;
    const text = await res.text();
    let json: any = null;
    try {
      json = text ? JSON.parse(text) : null;
    } catch {
      // 下载证书时返回纯文本 PEM
    }
    if (res.status >= 400) {
      const detail = json?.detail ?? text.slice(0, 200);
      throw new Error(`ACME ${url} HTTP ${res.status}: ${detail}`);
    }
    return { status: res.status, headers: res.headers, json, text };
  }

  async get(url: string): Promise<string> {
    const res = await fetch(url);
    if (!res.ok) throw new Error(`GET ${url} HTTP ${res.status}`);
    return res.text();
  }

  url(key: string): string {
    const u = this.directory[key];
    if (!u) throw new Error(`Directory missing ${key}`);
    return u;
  }
}
