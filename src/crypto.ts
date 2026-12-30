// 零依赖 DER / PEM / base64url / CSR 工具，仅使用 WebCrypto

const enc = new TextEncoder();
const dec = new TextDecoder();

export function concat(...parts: Uint8Array[]): Uint8Array {
  const total = parts.reduce((n, p) => n + p.length, 0);
  const out = new Uint8Array(total);
  let off = 0;
  for (const p of parts) {
    out.set(p, off);
    off += p.length;
  }
  return out;
}

export function bytesToB64Url(bytes: Uint8Array): string {
  let s = "";
  for (let i = 0; i < bytes.length; i += 0x8000) {
    s += String.fromCharCode(...bytes.subarray(i, i + 0x8000));
  }
  return btoa(s).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

export function base64ToBytes(b64: string): Uint8Array {
  const normalized = b64.replace(/-/g, "+").replace(/_/g, "/");
  const padded = normalized + "=".repeat((4 - (normalized.length % 4)) % 4);
  const bin = atob(padded);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}

export function b64UrlToBytes(s: string): Uint8Array {
  return base64ToBytes(s);
}

function derLen(n: number): number[] {
  if (n < 0x80) return [n];
  const bytes: number[] = [];
  let v = n;
  while (v > 0) {
    bytes.unshift(v & 0xff);
    v = Math.floor(v / 256);
  }
  return [0x80 | bytes.length, ...bytes];
}

export function tlv(tag: number, content: Uint8Array): Uint8Array {
  return concat(new Uint8Array([tag, ...derLen(content.length)]), content);
}

export function derSeq(...parts: Uint8Array[]): Uint8Array {
  return tlv(0x30, concat(...parts));
}

export function derSet(...parts: Uint8Array[]): Uint8Array {
  return tlv(0x31, concat(...parts));
}

export function derInt(n: number): Uint8Array {
  if (n === 0) return new Uint8Array([0x02, 0x01, 0x00]);
  const bytes: number[] = [];
  let v = n;
  while (v > 0) {
    bytes.unshift(v & 0xff);
    v = Math.floor(v / 256);
  }
  if (bytes[0] & 0x80) bytes.unshift(0);
  return tlv(0x02, new Uint8Array(bytes));
}

export function derOid(arcs: number[]): Uint8Array {
  const out: number[] = [40 * arcs[0] + arcs[1]];
  for (const arc of arcs.slice(2)) {
    const stack: number[] = [arc & 0x7f];
    let v = arc >> 7;
    while (v > 0) {
      stack.unshift((v & 0x7f) | 0x80);
      v >>= 7;
    }
    out.push(...stack);
  }
  return tlv(0x06, new Uint8Array(out));
}

export function derBitString(bytes: Uint8Array): Uint8Array {
  return tlv(0x03, concat(new Uint8Array([0x00]), bytes));
}

// WebCrypto ECDSA 输出 IEEE P1363 (r || s)，X.509 / ACME 需要 ASN.1 DER
export function p1363ToDer(sig: Uint8Array): Uint8Array {
  const half = sig.length / 2;
  const clean = (b: Uint8Array): Uint8Array => {
    let i = 0;
    while (i < b.length - 1 && b[i] === 0) i++;
    const t = b.slice(i);
    return t[0] & 0x80 ? concat(new Uint8Array([0]), t) : t;
  };
  return derSeq(tlv(0x02, clean(sig.slice(0, half))), tlv(0x02, clean(sig.slice(half))));
}

// WebAuthn 断言签名是 ASN.1 DER，WebCrypto ECDSA verify 要 IEEE P1363 (r || s)
export function derToP1363(sig: Uint8Array, half = 32): Uint8Array {
  let p = 0;
  if (sig[p++] !== 0x30) throw new Error("bad der seq");
  const seqLen = sig[p++];
  if (seqLen & 0x80) p += (seqLen & 0x7f); // 长格式长度字节（单管理员场景不会超过 127）
  const readInt = (): Uint8Array => {
    if (sig[p++] !== 0x02) throw new Error("bad der int");
    const len = sig[p++];
    let v = sig.slice(p, p + len);
    p += len;
    while (v.length > 1 && v[0] === 0) v = v.slice(1); // 去符号填充
    const out = new Uint8Array(half);
    out.set(half >= v.length ? v : v.slice(v.length - half), half - Math.min(v.length, half));
    return out;
  };
  return concat(readInt(), readInt());
}

export function derToPem(der: Uint8Array, label: string): string {
  let s = "";
  for (let i = 0; i < der.length; i += 48) {
    let chunk = "";
    for (const b of der.subarray(i, i + 48)) chunk += String.fromCharCode(b);
    s += btoa(chunk) + "\n";
  }
  return `-----BEGIN ${label}-----\n${s}-----END ${label}-----\n`;
}

export function pemToDer(pem: string): Uint8Array {
  const body = pem.replace(/-----[^-]+-----/g, "").replace(/\s+/g, "");
  return base64ToBytes(body);
}

export function extractFirstCertificatePem(chain: string): string {
  const m = chain.match(/-----BEGIN CERTIFICATE-----[\s\S]*?-----END CERTIFICATE-----/);
  if (!m) throw new Error("No CERTIFICATE block found");
  return m[0];
}

export function publicJwk(jwk: JsonWebKey): JsonWebKey {
  return { kty: jwk.kty, crv: jwk.crv, x: jwk.x, y: jwk.y };
}

export async function jwkThumbprint(jwk: JsonWebKey): Promise<string> {
  const canon = `{"crv":"P-256","kty":"EC","x":${JSON.stringify(jwk.x)},"y":${JSON.stringify(jwk.y)}}`;
  return bytesToB64Url(new Uint8Array(await crypto.subtle.digest("SHA-256", enc.encode(canon))));
}

async function aesKey(secret: string): Promise<CryptoKey> {
  const digest = await crypto.subtle.digest("SHA-256", enc.encode(secret));
  return crypto.subtle.importKey("raw", digest, { name: "AES-GCM" }, false, ["encrypt", "decrypt"]);
}

export async function encryptText(secret: string, plain: string): Promise<string> {
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const ct = new Uint8Array(
    await crypto.subtle.encrypt({ name: "AES-GCM", iv }, await aesKey(secret), enc.encode(plain)),
  );
  return bytesToB64Url(concat(iv, ct));
}

export async function decryptText(secret: string, token: string): Promise<string> {
  const raw = base64ToBytes(token);
  const iv = raw.slice(0, 12);
  const ct = raw.slice(12);
  return dec.decode(
    await crypto.subtle.decrypt({ name: "AES-GCM", iv }, await aesKey(secret), ct),
  );
}

export async function generateKeyPair(): Promise<CryptoKeyPair> {
  return (await crypto.subtle.generateKey(
    { name: "ECDSA", namedCurve: "P-256" },
    true,
    ["sign", "verify"],
  )) as CryptoKeyPair;
}

// PKCS#10 CSR (ECDSA P-256 + ecdsa-with-SHA256 + SAN dNSName)
export async function createCsr(domains: string[], keys: CryptoKeyPair): Promise<Uint8Array> {
  if (domains.length === 0) throw new Error("CSR requires at least one domain");
  const spki = new Uint8Array((await crypto.subtle.exportKey("spki", keys.publicKey)) as ArrayBuffer);
  const cn = derSeq(derOid([2, 5, 4, 3]), tlv(0x0c, enc.encode(domains[0])));
  const subject = derSeq(derSet(cn));

  // SAN 扩展 (OID 2.5.29.17)，CA 只认 SAN，CN 仅作兼容
  const generalNames = derSeq(...domains.map((d) => tlv(0x82, enc.encode(d))));
  const sanExt = derSeq(derOid([2, 5, 29, 17]), tlv(0x04, generalNames));
  const attr = derSeq(derOid([1, 2, 840, 113549, 1, 9, 14]), derSet(derSeq(sanExt)));

  const cri = derSeq(derInt(0), subject, spki, tlv(0xa0, attr));
  const alg = derSeq(derOid([1, 2, 840, 10045, 4, 3, 2]));
  const rawSig = new Uint8Array(
    await crypto.subtle.sign({ name: "ECDSA", hash: "SHA-256" }, keys.privateKey, cri),
  );
  return derSeq(cri, alg, derBitString(p1363ToDer(rawSig)));
}

export async function privateKeyToPem(privateKey: CryptoKey): Promise<string> {
  const pkcs8 = new Uint8Array((await crypto.subtle.exportKey("pkcs8", privateKey)) as ArrayBuffer);
  return derToPem(pkcs8, "PRIVATE KEY");
}

interface TlvNode {
  tag: number;
  contentStart: number;
  contentEnd: number;
  next: number;
}

function readTlv(data: Uint8Array, offset: number): TlvNode {
  const tag = data[offset];
  let p = offset + 1;
  let len = data[p++];
  if (len & 0x80) {
    const n = len & 0x7f;
    len = 0;
    for (let i = 0; i < n; i++) len = len * 256 + data[p++];
  }
  return { tag, contentStart: p, contentEnd: p + len, next: p + len };
}

function children(data: Uint8Array, node: TlvNode): TlvNode[] {
  const out: TlvNode[] = [];
  for (let p = node.contentStart; p < node.contentEnd; ) {
    const c = readTlv(data, p);
    out.push(c);
    p = c.next;
  }
  return out;
}

// 从证书链第一张证书的 TBSCertificate.validity.notAfter 解析到期时间
export function parseNotAfterFromPemChain(chain: string): Date {
  const data = pemToDer(extractFirstCertificatePem(chain));
  const cert = readTlv(data, 0);
  const tbs = children(data, cert)[0];
  const fields = children(data, tbs);
  const validity = fields[0].tag === 0xa0 ? fields[4] : fields[3];
  const notAfter = children(data, validity)[1];
  const s = dec.decode(data.subarray(notAfter.contentStart, notAfter.contentEnd));
  if (notAfter.tag === 0x17) {
    const yy = Number(s.slice(0, 2));
    const year = yy >= 50 ? 1900 + yy : 2000 + yy;
    return new Date(
      Date.UTC(
        year,
        Number(s.slice(2, 4)) - 1,
        Number(s.slice(4, 6)),
        Number(s.slice(6, 8)),
        Number(s.slice(8, 10)),
        Number(s.slice(10, 12)),
      ),
    );
  }
  return new Date(
    Date.UTC(
      Number(s.slice(0, 4)),
      Number(s.slice(4, 6)) - 1,
      Number(s.slice(6, 8)),
      Number(s.slice(8, 10)),
      Number(s.slice(10, 12)),
      Number(s.slice(12, 14)),
    ),
  );
}

// PFX 密码按域名自动派生：只保留字母/数字/汉字，其余（*.、点号、连字符等）全去——最大兼容。
// *.aaa.com / aaa.com → aaacom；my-site.com → mysitecom；中文.com → 中文com
export function pfxPasswordFor(domain: string): string {
  return domain.replace(/[^a-z0-9\u4e00-\u9fa5]/g, "");
}
