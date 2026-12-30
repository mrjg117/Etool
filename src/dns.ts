// DNS-01 多平台（内置，代码侧注册表）：加新平台 = 在 PLATFORMS 里加一条实现
// zone 查询结果由调用方缓存复用，每域名一辈子只查 1 次

import { decryptText } from "./crypto";
import type { DnsAccount, DnsPlatform } from "./types";

export interface TxtHandle {
  fqdn: string;
  recordId: string;
  zoneId?: string;
}

export interface DnsProvider {
  verify(): Promise<{ ok: boolean; detail: string }>;
  upsertTxt(domain: string, value: string, cachedZoneId?: string): Promise<TxtHandle>;
  deleteTxt(handle: TxtHandle): Promise<void>;
}

// ---------- 平台注册表（加平台只改这里） ----------

export interface DnsPlatformDef {
  label: string; // UI 显示名
  hint: string; // Token 格式提示
  make(token: string): DnsProvider;
}

export const PLATFORMS: Record<DnsPlatform, DnsPlatformDef> = {
  cloudflare: {
    label: "Cloudflare",
    hint: "CF API Token，需 Zone.DNS 编辑权限",
    make: (t) => new CloudflareProvider(t),
  },
  dnspod: {
    label: "腾讯云 DNSPod",
    hint: "格式: ID,Token（DNSPod 控制台 → API 密钥 → DNSPod Token）",
    make: (t) => new DnspodProvider(t),
  },
  aliyun: {
    label: "阿里云",
    hint: "格式: AccessKeyId:AccessKeySecret（RAM 子账号，授权 AliyunDNSFullAccess）",
    make: (t) => {
      const i = t.indexOf(":");
      if (i <= 0 || i === t.length - 1) {
        throw new Error("阿里云 Token 格式应为 AccessKeyId:AccessKeySecret");
      }
      return new AliyunProvider(t.slice(0, i), t.slice(i + 1));
    },
  },
};

// 供 /api/state 下发，前端动态渲染平台下拉框
export function platformList(): Array<{ id: DnsPlatform; label: string; hint: string }> {
  return (Object.keys(PLATFORMS) as DnsPlatform[]).map((id) => ({
    id,
    label: PLATFORMS[id].label,
    hint: PLATFORMS[id].hint,
  }));
}

export async function buildProvider(acct: DnsAccount, secret: string): Promise<DnsProvider> {
  const token = acct.tokenEnc ? await decryptText(secret, acct.tokenEnc) : "";
  const def = PLATFORMS[acct.platform];
  if (!def) throw new Error(`未知 DNS 平台: ${acct.platform}`);
  if (!token) throw new Error(`DNS 账号 ${acct.name} 缺少 Token（${def.hint}）`);
  return def.make(token);
}

export function challengeFqdn(domain: string): string {
  const base = domain.startsWith("*.") ? domain.slice(2) : domain;
  return `_acme-challenge.${base}`;
}

// ---------- Cloudflare 内置 ----------

class CloudflareProvider implements DnsProvider {
  private readonly headers: Record<string, string>;

  constructor(token: string) {
    this.headers = { Authorization: `Bearer ${token}`, "Content-Type": "application/json" };
  }

  private async request(path: string, init: RequestInit = {}): Promise<any> {
    const res = await fetch(`https://api.cloudflare.com/client/v4${path}`, {
      ...init,
      headers: { ...this.headers, ...init.headers },
    });
    const json = (await res.json()) as any;
    if (!res.ok || json?.success === false) {
      const msg = json?.errors?.map((e: any) => e.message).join("; ") ?? `HTTP ${res.status}`;
      throw new Error(`Cloudflare API: ${msg}`);
    }
    return json.result;
  }

  private async findZoneId(fqdn: string, cached?: string): Promise<string> {
    if (cached) return cached;
    const labels = fqdn.split(".").slice(1); // 去掉 _acme-challenge
    for (let i = 0; i < labels.length - 1; i++) {
      const candidate = labels.slice(i).join(".").toLowerCase();
      const zones = await this.request(`/zones?name=${encodeURIComponent(candidate)}&status=active`);
      if (Array.isArray(zones) && zones[0]?.id && zones[0]?.name === candidate) {
        return zones[0].id;
      }
    }
    throw new Error(`找不到 ${fqdn} 对应的 Cloudflare Zone`);
  }

  async verify() {
    try {
      const r = await this.request("/user/tokens/verify");
      return { ok: r?.status === "active", detail: r?.status ?? "unknown" };
    } catch (err) {
      return { ok: false, detail: err instanceof Error ? err.message : String(err) };
    }
  }

  async upsertTxt(domain: string, value: string, cachedZoneId?: string): Promise<TxtHandle> {
    const fqdn = challengeFqdn(domain);
    const zoneId = await this.findZoneId(fqdn, cachedZoneId);
    const existing = await this.request(
      `/zones/${zoneId}/dns_records?type=TXT&name=${encodeURIComponent(fqdn)}`,
    );
    const same = Array.isArray(existing)
      ? existing.find((r: any) => r.content === `"${value}"` || r.content === value)
      : null;
    if (same) return { fqdn, recordId: same.id, zoneId };

    const created = await this.request(`/zones/${zoneId}/dns_records`, {
      method: "POST",
      body: JSON.stringify({ type: "TXT", name: fqdn, content: value, ttl: 60 }),
    });
    return { fqdn, recordId: created.id, zoneId };
  }

  async deleteTxt(handle: TxtHandle): Promise<void> {
    if (!handle.zoneId) return;
    try {
      await this.request(`/zones/${handle.zoneId}/dns_records/${handle.recordId}`, {
        method: "DELETE",
      });
    } catch (err) {
      console.warn(`清理 TXT 失败 ${handle.fqdn}: ${err}`);
    }
  }
}

// ---------- 腾讯云 DNSPod（token = 用户ID,Token，dnsapi.cn 老版 API，无需签名） ----------

class DnspodProvider implements DnsProvider {
  constructor(private readonly token: string) {}

  private async call(action: string, params: Record<string, string> = {}): Promise<any> {
    const body = new URLSearchParams({ login_token: this.token, format: "json", ...params });
    const res = await fetch(`https://dnsapi.cn/${action}`, {
      method: "POST",
      headers: {
        "Content-Type": "application/x-www-form-urlencoded",
        "User-Agent": "Etool/1.0 (etool)",
      },
      body: body.toString(),
    });
    const json = (await res.json()) as any;
    const code = json?.status?.code;
    if (String(code) !== "1") {
      throw new Error(`DNSPod ${action}: ${json?.status?.message ?? `HTTP ${res.status}`}`);
    }
    return json;
  }

  async verify() {
    try {
      const r = await this.call("Info");
      return { ok: true, detail: `ID ${r?.info?.user_id ?? "ok"} 凭证有效` };
    } catch (err) {
      return { ok: false, detail: err instanceof Error ? err.message : String(err) };
    }
  }

  // 从长到短试候选域，返回 zone 名（后续请求全部用域名而非 id，便于缓存）
  private async findZone(fqdn: string, cached?: string): Promise<string> {
    if (cached) return cached;
    const labels = fqdn.split(".").slice(1);
    for (let i = 0; i < labels.length - 1; i++) {
      const candidate = labels.slice(i).join(".").toLowerCase();
      try {
        const r = await this.call("Domain.Info", { domain: candidate });
        if (r?.domain?.name?.toLowerCase() === candidate) return candidate;
      } catch {
        // 继续试更短的候选
      }
    }
    throw new Error(`找不到 ${fqdn} 对应的 DNSPod 域名（确认域名已添加到该账号）`);
  }

  async upsertTxt(domain: string, value: string, cachedZoneId?: string): Promise<TxtHandle> {
    const fqdn = challengeFqdn(domain);
    const zone = await this.findZone(fqdn, cachedZoneId);
    const sub = fqdn.slice(0, fqdn.length - zone.length - 1);
    const list = await this.call("Record.List", { domain: zone, sub_domain: sub });
    const same = (list?.records ?? []).find(
      (r: any) => r.type === "TXT" && (r.value === value || r.value === `"${value}"`),
    );
    if (same) return { fqdn, recordId: String(same.id), zoneId: zone };
    const r = await this.call("Record.Create", {
      domain: zone,
      sub_domain: sub,
      record_type: "TXT",
      record_line_id: "0",
      value,
      ttl: "600",
    });
    return { fqdn, recordId: String(r?.record?.id), zoneId: zone };
  }

  async deleteTxt(handle: TxtHandle): Promise<void> {
    if (!handle.zoneId) return;
    try {
      await this.call("Record.Remove", { domain: handle.zoneId, record_id: handle.recordId });
    } catch (err) {
      console.warn(`清理 TXT 失败 ${handle.fqdn}: ${err}`);
    }
  }
}

// ---------- 阿里云 DNS（token = AccessKeyId:AccessKeySecret，RPC HMAC-SHA1 签名） ----------

const ALIDNS = "https://alidns.aliyuncs.com/";

function pct(s: string): string {
  return encodeURIComponent(s).replace(/\+/g, "%20").replace(/\*/g, "%2A").replace(/%7E/g, "~");
}

class AliyunProvider implements DnsProvider {
  constructor(
    private readonly ak: string,
    private readonly sk: string,
  ) {}

  private async call(action: string, params: Record<string, string> = {}): Promise<any> {
    const p: Record<string, string> = {
      Action: action,
      Format: "JSON",
      Version: "2015-01-09",
      AccessKeyId: this.ak,
      SignatureMethod: "HMAC-SHA1",
      SignatureVersion: "1.0",
      SignatureNonce: crypto.randomUUID(),
      Timestamp: new Date().toISOString().replace(/\.\d+Z$/, "Z"),
      ...params,
    };
    const query = Object.keys(p)
      .sort()
      .map((k) => `${pct(k)}=${pct(p[k])}`)
      .join("&");
    const key = await crypto.subtle.importKey(
      "raw",
      new TextEncoder().encode(`${this.sk}&`),
      { name: "HMAC", hash: "SHA-1" },
      false,
      ["sign"],
    );
    const sig = new Uint8Array(
      await crypto.subtle.sign("HMAC", key, new TextEncoder().encode(`GET&%2F&${pct(query)}`)),
    );
    let bin = "";
    for (const b of sig) bin += String.fromCharCode(b);
    const res = await fetch(`${ALIDNS}?${query}&Signature=${pct(btoa(bin))}`);
    const json = (await res.json()) as any;
    if (!res.ok || json?.Code) {
      throw new Error(`Aliyun ${action}: ${json?.Message ?? json?.Code ?? `HTTP ${res.status}`}`);
    }
    return json;
  }

  async verify() {
    try {
      await this.call("DescribeDomains", { PageSize: "1" });
      return { ok: true, detail: "凭证有效" };
    } catch (err) {
      return { ok: false, detail: err instanceof Error ? err.message : String(err) };
    }
  }

  private async findZone(fqdn: string, cached?: string): Promise<string> {
    if (cached) return cached;
    const labels = fqdn.split(".").slice(1);
    for (let i = 0; i < labels.length - 1; i++) {
      const candidate = labels.slice(i).join(".").toLowerCase();
      const r = await this.call("DescribeDomains", { KeyWord: candidate, PageSize: "10" });
      for (const d of r?.Domains?.Domain ?? []) {
        if (String(d.DomainName).toLowerCase() === candidate) return candidate;
      }
    }
    throw new Error(`找不到 ${fqdn} 对应的阿里云域名（确认域名已在云解析）`);
  }

  async upsertTxt(domain: string, value: string, cachedZoneId?: string): Promise<TxtHandle> {
    const fqdn = challengeFqdn(domain);
    const zone = await this.findZone(fqdn, cachedZoneId);
    const rr = fqdn.slice(0, fqdn.length - zone.length - 1);
    const list = await this.call("DescribeDomainRecords", {
      DomainName: zone,
      RRKeyWord: rr,
      TypeKeyword: "TXT",
      PageSize: "20",
    });
    const same = (list?.DomainRecords?.Record ?? []).find(
      (r: any) => r.Type === "TXT" && r.RR === rr && (r.Value === value || r.Value === `"${value}"`),
    );
    if (same) return { fqdn, recordId: String(same.RecordId), zoneId: zone };
    const r = await this.call("AddDomainRecord", {
      DomainName: zone,
      RR: rr,
      Type: "TXT",
      Value: value,
      TTL: "600",
    });
    return { fqdn, recordId: String(r?.RecordId), zoneId: zone };
  }

  async deleteTxt(handle: TxtHandle): Promise<void> {
    if (!handle.zoneId) return;
    try {
      await this.call("DeleteDomainRecord", { RecordId: handle.recordId });
    } catch (err) {
      console.warn(`清理 TXT 失败 ${handle.fqdn}: ${err}`);
    }
  }
}
