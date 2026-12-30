// PKCS#12 (.pfx) 生成：零依赖，DER 手写
// 结构：data ContentInfo 内含 [pkcs8ShroudedKeyBag(PBES2/AES-256-CBC) + certBag 证书链]
// MAC = HMAC-SHA256（RFC 7292 PKCS12 KDF 派生密钥），OpenSSL 3 / Windows 10+ 均支持

import { concat, derInt, derOid, derSeq, pemToDer, tlv } from "./crypto";

function derOctet(b: Uint8Array): Uint8Array {
  return tlv(0x04, b);
}
function ctx(n: number, content: Uint8Array): Uint8Array {
  return tlv(0xa0 | n, content);
}
function derNull(): Uint8Array {
  return tlv(0x05, new Uint8Array(0));
}
function bmpStr(password: string): Uint8Array {
  // BMPString = UTF-16BE + 结尾 0x0000（PKCS#12 要求 null 结尾）
  const out = new Uint8Array(password.length * 2 + 2);
  for (let i = 0; i < password.length; i++) {
    const c = password.charCodeAt(i);
    out[i * 2] = c >> 8;
    out[i * 2 + 1] = c & 0xff;
  }
  return out;
}
function utf8(s: string): Uint8Array {
  return new TextEncoder().encode(s);
}

const OID = {
  data: [1, 2, 840, 113549, 1, 7, 1],
  pbes2: [1, 2, 840, 113549, 1, 5, 13],
  pbkdf2: [1, 2, 840, 113549, 1, 5, 12],
  hmacSha256: [1, 2, 840, 113549, 2, 9],
  hmacSha1: [1, 3, 14, 3, 2, 26],
  aes256Cbc: [2, 16, 840, 1, 101, 3, 4, 1, 42],
  pkcs8ShroudedKeyBag: [1, 2, 840, 113549, 1, 12, 10, 1, 2],
  certBag: [1, 2, 840, 113549, 1, 12, 10, 1, 3],
  x509Cert: [1, 2, 840, 113549, 1, 9, 22, 1],
  friendlyName: [1, 2, 840, 113549, 1, 9, 20],
  localKeyId: [1, 2, 840, 113549, 1, 9, 21],
} as const;

const PBKDF2_ITER = 2048;
const MAC_ITER = 2048;

// RFC 7292 Appendix B — PKCS12 KDF（仅用于 MAC 密钥；PBES2 用标准 PBKDF2）
async function pkcs12Kdf(
  id: number,
  password: Uint8Array,
  salt: Uint8Array,
  iterations: number,
  keyLen: number,
): Promise<Uint8Array> {
  const u = 20; // SHA-1（MAC 用 SHA-1 兼容性最广：Windows XP+ / macOS / OpenSSL 全支持）
  const v = 64;
  const D = new Uint8Array(v).fill(id);
  const sl = salt.length === 0 ? v : Math.ceil(salt.length / v) * v;
  const S = new Uint8Array(sl);
  for (let i = 0; i < sl; i++) S[i] = salt[i % salt.length];
  const pl = password.length === 0 ? v : Math.ceil(password.length / v) * v;
  const P = new Uint8Array(pl);
  for (let i = 0; i < pl; i++) P[i] = password[i % password.length];
  const I = concat(S, P);

  const hash = async (msg: Uint8Array): Promise<Uint8Array> =>
    new Uint8Array(await crypto.subtle.digest("SHA-1", msg as BufferSource));

  const key = new Uint8Array(keyLen);
  let filled = 0;
  while (filled < keyLen) {
    // A = H(D || I)，再迭代哈希（普通哈希链，非 HMAC）
    let a = await hash(concat(D, I));
    for (let i = 1; i < iterations; i++) a = await hash(a);
    const take = Math.min(u, keyLen - filled);
    key.set(a.subarray(0, take), filled);
    filled += take;
    if (filled >= keyLen) break;
    // Ij = (Ij + B + 1) mod 2^(8v)
    const B = a.subarray(a.length - v);
    for (let off = 0; off < I.length; off += v) {
      let carry = 1;
      for (let i = v - 1; i >= 0; i--) {
        const sum = I[off + i] + B[i] + carry;
        I[off + i] = sum & 0xff;
        carry = sum >> 8;
      }
    }
  }
  return key;
}

// EncryptedPrivateKeyInfo：PBES2(PBKDF2-SHA256 → AES-256-CBC) 包 pkcs8
async function shroudPkcs8(pkcs8Der: Uint8Array, password: string): Promise<Uint8Array> {
  const salt = crypto.getRandomValues(new Uint8Array(16));
  const iv = crypto.getRandomValues(new Uint8Array(16));
  const baseKey = await crypto.subtle.importKey("raw", utf8(password) as BufferSource, "PBKDF2", false, [
    "deriveBits",
  ]);
  const bits = await crypto.subtle.deriveBits(
    { name: "PBKDF2", salt: salt as BufferSource, iterations: PBKDF2_ITER, hash: "SHA-256" },
    baseKey,
    256,
  );
  const aesKey = await crypto.subtle.importKey("raw", bits, "AES-CBC", false, ["encrypt"]);
  const cipher = new Uint8Array(await crypto.subtle.encrypt({ name: "AES-CBC", iv: iv as BufferSource }, aesKey, pkcs8Der as BufferSource));

  const kdfParams = derSeq(
    derOctet(salt),
    derInt(PBKDF2_ITER),
    derInt(32),
    derSeq(derOid([...OID.hmacSha256]), derNull()),
  );
  const encScheme = derSeq(derOid([...OID.aes256Cbc]), derOctet(iv));
  const algId = derSeq(
    derOid([...OID.pbes2]),
    derSeq(derSeq(derOid([...OID.pbkdf2]), kdfParams), encScheme),
  );
  return derSeq(algId, derOctet(cipher));
}

function certBag(certDer: Uint8Array, attrs: Uint8Array[]): Uint8Array {
  const bag = ctx(0, derSeq(derOid([...OID.x509Cert]), ctx(0, derOctet(certDer))));
  return derSeq(derOid([...OID.certBag]), bag, attrSet(attrs));
}

function attrSet(attrs: Uint8Array[]): Uint8Array {
  // SET OF 需按编码字节排序（DER）
  const sorted = [...attrs].sort((a, b) => {
    const n = Math.min(a.length, b.length);
    for (let i = 0; i < n; i++) {
      if (a[i] !== b[i]) return a[i] - b[i];
    }
    return a.length - b.length;
  });
  return tlv(0x31, concat(...sorted));
}

function attr(oid: readonly number[], value: Uint8Array): Uint8Array {
  return derSeq(derOid([...oid]), tlv(0x31, value));
}

// 拆 PEM 链为多个证书
function splitChain(chainPem: string): Uint8Array[] {
  const out: Uint8Array[] = [];
  const re = /-----BEGIN CERTIFICATE-----[\s\S]*?-----END CERTIFICATE-----/g;
  for (const m of chainPem.matchAll(re)) out.push(pemToDer(m[0]));
  return out;
}

export async function buildPkcs12(
  fullchainPem: string,
  keyPem: string,
  password: string,
  name = "certificate",
): Promise<Uint8Array> {
  if (!password) throw new Error("PFX 密码不能为空");
  const certs = splitChain(fullchainPem);
  if (!certs.length) throw new Error("证书链为空");
  const leaf = certs[0];
  const keyDer = pemToDer(keyPem);

  const localKeyId = new Uint8Array(await crypto.subtle.digest("SHA-1", leaf as BufferSource));
  const attrs: Uint8Array[] = [
    attr(OID.localKeyId, derOctet(localKeyId)),
    attr(OID.friendlyName, tlv(0x1e, bmpStr(name))), // 0x1e = BMPString
  ];

  const keyBag = derSeq(derOid([...OID.pkcs8ShroudedKeyBag]), ctx(0, await shroudPkcs8(keyDer, password)), attrSet(attrs));
  const certBags = certs.map((c, i) =>
    certBag(c, i === 0 ? attrs : [attr(OID.friendlyName, tlv(0x1e, bmpStr(name + "-ca-" + i)))]),
  );
  const safeContents = derSeq(keyBag, ...certBags);

  // PFX → ContentInfo(data, OCTET( AuthenticatedSafe )) → 内层 ContentInfo(data, OCTET( SafeContents ))
  const innerInfo = derSeq(derOid([...OID.data]), ctx(0, derOctet(safeContents)));
  const authSafe = derSeq(innerInfo); // AuthenticatedSafe = SEQUENCE OF ContentInfo
  const contentInfo = derSeq(derOid([...OID.data]), ctx(0, derOctet(authSafe)));

  // MAC（对 AuthenticatedSafe DER 全文）
  const macSalt = crypto.getRandomValues(new Uint8Array(16));
  const macKeyBytes = await pkcs12Kdf(3, bmpStr(password), macSalt, MAC_ITER, 20);
  const macKey = await crypto.subtle.importKey(
    "raw",
    macKeyBytes as BufferSource,
    { name: "HMAC", hash: "SHA-1" },
    false,
    ["sign"],
  );
  const digest = new Uint8Array(await crypto.subtle.sign("HMAC", macKey, authSafe as BufferSource));
  const macData = derSeq(
    derSeq(derSeq(derOid([...OID.hmacSha1]), derNull()), derOctet(digest)),
    derOctet(macSalt),
    derInt(MAC_ITER),
  );

  return derSeq(derInt(3), contentInfo, macData);
}
