// TOTP（RFC 6238）：登录二次验证。纯 CPU 计算，0 KV 写、0 外部请求。
// 密钥存 settings.totpSecret（base32，设置页可生成）；未设置则不启用。

const B32 = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";

// 随机 base32 密钥（默认 20 字节 = 160 bit）
export function generateTotpSecret(bytes = 20): string {
  const raw = new Uint8Array(bytes);
  crypto.getRandomValues(raw);
  let bits = 0;
  let val = 0;
  let out = "";
  for (const b of raw) {
    val = (val << 8) | b;
    bits += 8;
    while (bits >= 5) {
      out += B32[(val >>> (bits - 5)) & 31];
      bits -= 5;
    }
  }
  if (bits > 0) out += B32[(val << (5 - bits)) & 31];
  return out;
}

function b32decode(s: string): Uint8Array {
  const out: number[] = [];
  let bits = 0;
  let val = 0;
  for (const c of s.toUpperCase().replace(/=+$/, "")) {
    const i = B32.indexOf(c);
    if (i === -1) continue;
    val = (val << 5) | i;
    bits += 5;
    if (bits >= 8) {
      out.push((val >>> (bits - 8)) & 255);
      bits -= 8;
    }
  }
  return new Uint8Array(out);
}

// 校验 6 位动态码，±1 时间窗（30s/窗）容忍时钟漂移
export async function verifyTotp(secretB32: string, code: string, skew = 1): Promise<boolean> {
  const m = code.trim().replace(/\s/g, "");
  if (!/^\d{6}$/.test(m)) return false;
  const key = b32decode(secretB32);
  if (!key.length) return false;
  const now = Math.floor(Date.now() / 30000);
  const k = await crypto.subtle.importKey(
    "raw",
    key as unknown as ArrayBuffer,
    { name: "HMAC", hash: "SHA-1" },
    false,
    ["sign"],
  );
  for (let i = -skew; i <= skew; i++) {
    const counter = BigInt(now + i);
    const buf = new ArrayBuffer(8);
    const v = new DataView(buf);
    v.setUint32(0, Number((counter >> 32n) & 0xffffffffn));
    v.setUint32(4, Number(counter & 0xffffffffn));
    const sig = new Uint8Array(await crypto.subtle.sign("HMAC", k, buf));
    const off = sig[19] & 0xf;
    const hotp =
      ((((sig[off] & 0x7f) << 24) | (sig[off + 1] << 16) | (sig[off + 2] << 8) | sig[off + 3]) %
        1000000);
    if (String(hotp).padStart(6, "0") === m) return true;
  }
  return false;
}

// 录入验证器 App 的标准 URI（NodeWarden/Bitwarden/Aegis 直接粘贴添加）
export function otpauthUri(secret: string, account: string, issuer = "Etool"): string {
  const label = encodeURIComponent(`${issuer}:${account}`);
  const p = new URLSearchParams({
    secret,
    issuer,
    algorithm: "SHA1",
    digits: "6",
    period: "30",
  });
  return `otpauth://totp/${label}?${p.toString()}`;
}
