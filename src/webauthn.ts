// WebAuthn（通行密钥）：单人单管理员最小实现，零第三方依赖。
// - 挑战防重放：SESSION_SECRET HMAC 签名的无状态短期令牌（0 KV）
// - CBOR 手写解码（只解 attestationObject 用到的子集）
// - 签名计数器不做回写校验（单人场景风险可忽略，登录 0 KV 写）
// - KV 存 1 条凭证：webauthn:admin = { credId, jwk, createdAtIso }
import {
  b64UrlToBytes,
  bytesToB64Url,
  concat,
  derToP1363,
} from "./crypto";

// ---------- 无状态挑战令牌 ----------

interface ChallengePayload {
  typ: "reg" | "auth";
  ch: string; // b64url 随机 32 字节
  exp: number; // epoch ms
}

async function hmacKey(secret: string): Promise<CryptoKey> {
  return crypto.subtle.importKey(
    "raw",
    new TextEncoder().encode(secret) as unknown as ArrayBuffer,
    { name: "HMAC", hash: "SHA-256" },
    false,
    ["sign", "verify"],
  );
}

export async function makeChallengeToken(
  secret: string,
  typ: "reg" | "auth",
  ttlMs = 5 * 60 * 1000,
): Promise<{ token: string; challenge: string }> {
  const ch = bytesToB64Url(crypto.getRandomValues(new Uint8Array(32)));
  const payload: ChallengePayload = { typ, ch, exp: Date.now() + ttlMs };
  const body = bytesToB64Url(new TextEncoder().encode(JSON.stringify(payload)));
  const k = await hmacKey(secret);
  const sig = await crypto.subtle.sign("HMAC", k, b64UrlToBytes(body) as unknown as ArrayBuffer);
  return { token: `${body}.${bytesToB64Url(new Uint8Array(sig))}`, challenge: ch };
}

export async function verifyChallengeToken(
  secret: string,
  token: string,
  typ: "reg" | "auth",
): Promise<{ challenge: string } | null> {
  const dot = token.indexOf(".");
  if (dot === -1) return null;
  const body = token.slice(0, dot);
  const sigB64 = token.slice(dot + 1);
  const k = await hmacKey(secret);
  const ok = await crypto.subtle.verify(
    "HMAC",
    k,
    b64UrlToBytes(sigB64) as unknown as ArrayBuffer,
    b64UrlToBytes(body) as unknown as ArrayBuffer,
  );
  if (!ok) return null;
  let payload: ChallengePayload;
  try {
    payload = JSON.parse(new TextDecoder().decode(b64UrlToBytes(body))) as ChallengePayload;
  } catch {
    return null;
  }
  if (payload.typ !== typ || payload.exp < Date.now() || !payload.ch) return null;
  return { challenge: payload.ch };
}

// ---------- CBOR（子集解码：int/bytes/text/array/map） ----------

interface CborItem {
  value: unknown;
  size: number; // 消耗字节数
}

function cborDecodeAt(b: Uint8Array, p: number): CborItem {
  const mt = b[p] >> 5;
  const ai = b[p] & 0x1f;
  let q = p + 1;
  const readN = (): number => {
    if (ai < 24) return ai;
    const n = 1 << (ai - 24); // 1/2/4/8 字节
    let v = 0;
    for (let i = 0; i < n; i++) v = v * 256 + b[q++];
    return v; // 8 字节场景 WebAuthn 不用，精度足够
  };
  const len = readN();
  switch (mt) {
    case 0: // unsigned int
    case 1: // negative int
      return { value: mt === 0 ? len : -1 - len, size: q - p };
    case 2: // byte string
    case 3: { // text string
      const raw = b.slice(q, q + len);
      q += len;
      return { value: mt === 2 ? raw : new TextDecoder().decode(raw), size: q - p };
    }
    case 4: {
      const arr: unknown[] = [];
      for (let i = 0; i < len; i++) {
        const it = cborDecodeAt(b, q);
        arr.push(it.value);
        q += it.size;
      }
      return { value: arr, size: q - p };
    }
    case 5: {
      const map: Record<string | number, unknown> = {};
      for (let i = 0; i < len; i++) {
        const k = cborDecodeAt(b, q);
        q += k.size;
        const v = cborDecodeAt(b, q);
        q += v.size;
        map[k.value as string | number] = v.value;
      }
      return { value: map, size: q - p };
    }
    case 6: { // tag：跳过 tag 值直接返回内层
      const v = cborDecodeAt(b, q);
      return { value: v.value, size: q + v.size - p };
    }
    default:
      throw new Error(`cbor: unsupported major type ${mt}`);
  }
}

export function cborDecode(b: Uint8Array): unknown {
  const it = cborDecodeAt(b, 0);
  if (it.size !== b.length) throw new Error("cbor: trailing bytes");
  return it.value;
}

// ---------- authenticatorData ----------

export interface AuthData {
  flags: number;
  counter: number;
  credId?: Uint8Array;
  coseKey?: Record<string | number, unknown>;
}

export function parseAuthData(b: Uint8Array): AuthData {
  if (b.length < 37) throw new Error("authData too short");
  const flags = b[32];
  const counter =
    b[33] * 0x1000000 + b[34] * 0x10000 + b[35] * 0x100 + b[36];
  const d: AuthData = { flags, counter };
  if (flags & 0x40) {
    // AT 位：attested credential data
    if (b.length < 55) throw new Error("authData: no credential data");
    const credLen = b[53] * 0x100 + b[54];
    d.credId = b.slice(55, 55 + credLen);
    const it = cborDecodeAt(b, 55 + credLen);
    d.coseKey = it.value as Record<string | number, unknown>;
    if (!d.coseKey) throw new Error("authData: bad cose key");
  }
  return d;
}

// COSE key (ES256/P-256) → WebCrypto JWK
function coseToJwk(cose: Record<string | number, unknown>): JsonWebKey {
  if (cose[1] !== 2 || cose[3] !== -7 || cose[-1] !== 1) {
    throw new Error("cose: only ES256/P-256 supported");
  }
  const x = cose[-2] as Uint8Array;
  const y = cose[-3] as Uint8Array;
  if (!(x instanceof Uint8Array) || !(y instanceof Uint8Array)) {
    throw new Error("cose: bad coordinates");
  }
  return { kty: "EC", crv: "P-256", x: bytesToB64Url(x), y: bytesToB64Url(y) };
}

async function importPubKey(jwk: JsonWebKey): Promise<CryptoKey> {
  return crypto.subtle.importKey(
    "jwk",
    jwk,
    { name: "ECDSA", namedCurve: "P-256" },
    false,
    ["verify"],
  );
}

// ---------- clientDataJSON ----------

interface ClientData {
  type: string;
  challenge: string;
  origin: string;
}

function parseClientData(b64url: string): ClientData {
  return JSON.parse(new TextDecoder().decode(b64UrlToBytes(b64url))) as ClientData;
}

function checkClientData(
  cd: ClientData,
  expectType: "webauthn.create" | "webauthn.get",
  challenge: string,
  origin: string,
): void {
  if (cd.type !== expectType) throw new Error("clientData: wrong type");
  if (cd.challenge !== challenge) throw new Error("clientData: challenge mismatch");
  if (cd.origin !== origin) throw new Error("clientData: origin mismatch");
}

// ---------- 注册 ----------

export interface RegisterRequest {
  token: string;
  id: string;
  response: { clientDataJSON: string; attestationObject: string };
}

export interface StoredCredential {
  credId: string; // b64url
  jwk: JsonWebKey;
  createdAtIso: string;
}

export async function verifyRegistration(
  secret: string,
  origin: string,
  req: RegisterRequest,
): Promise<StoredCredential> {
  const ch = await verifyChallengeToken(secret, req.token, "reg");
  if (!ch) throw new Error("challenge 无效或已过期");
  const cd = parseClientData(req.response.clientDataJSON);
  checkClientData(cd, "webauthn.create", ch.challenge, origin);
  const attObj = cborDecode(b64UrlToBytes(req.response.attestationObject)) as Record<
    string,
    unknown
  >;
  if (typeof attObj.authData !== "object") throw new Error("attestation: no authData");
  const ad = parseAuthData(attObj.authData as Uint8Array);
  if (!(ad.flags & 0x01)) throw new Error("user not present");
  if (!(ad.flags & 0x40) || !ad.credId || !ad.coseKey) throw new Error("no credential");
  await importPubKey(coseToJwk(ad.coseKey)); // 可导入性预检
  return {
    credId: bytesToB64Url(ad.credId),
    jwk: coseToJwk(ad.coseKey),
    createdAtIso: new Date().toISOString(),
  };
}

// ---------- 断言（登录） ----------

export interface AssertionRequest {
  token: string;
  id: string;
  response: {
    clientDataJSON: string;
    authenticatorData: string;
    signature: string;
  };
}

export async function verifyAssertion(
  secret: string,
  origin: string,
  rpId: string,
  req: AssertionRequest,
  stored: StoredCredential,
): Promise<void> {
  const ch = await verifyChallengeToken(secret, req.token, "auth");
  if (!ch) throw new Error("challenge 无效或已过期");
  const cd = parseClientData(req.response.clientDataJSON);
  checkClientData(cd, "webauthn.get", ch.challenge, origin);
  const authData = b64UrlToBytes(req.response.authenticatorData);
  const ad = parseAuthData(authData);
  if (!(ad.flags & 0x01)) throw new Error("user not present");
  const rpHash = await crypto.subtle.digest(
    "SHA-256",
    new TextEncoder().encode(rpId) as unknown as ArrayBuffer,
  );
  if (bytesToB64Url(authData.slice(0, 32)) !== bytesToB64Url(new Uint8Array(rpHash))) {
    throw new Error("rpId hash mismatch");
  }
  if (req.id !== stored.credId) throw new Error("credential mismatch");
  const sigRaw = derToP1363(b64UrlToBytes(req.response.signature));
  const clientHash = await crypto.subtle.digest(
    "SHA-256",
    b64UrlToBytes(req.response.clientDataJSON) as unknown as ArrayBuffer,
  );
  const key = await importPubKey(stored.jwk);
  const ok = await crypto.subtle.verify(
    { name: "ECDSA", hash: "SHA-256" },
    key,
    sigRaw as unknown as ArrayBuffer,
    concat(authData, new Uint8Array(clientHash)) as unknown as ArrayBuffer,
  );
  if (!ok) throw new Error("signature verify failed");
}
