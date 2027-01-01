// 纯 KV 数据层：登记制证书表 + DNS 账号列表；稳态 0 写

import type { AcmeCredentials } from "./acme";
import type { StoredCredential } from "./webauthn";
import {
  DEFAULT_SETTINGS,
  LOG_MAX,
  type CertMeta,
  type CertRecord,
  type DnsAccount,
  type DnsMeta,
  type LogEntry,
  type PushBatch,
  type PushJob,
  type PushJobStatus,
  type PushKey,
  type PushTarget,
  type Settings,
} from "./types";

// KV key 统一构造：现有 key 值不变，新功能用 cfg:<feature>:main 独立键
export const kvKey = {
  cert: (domain: string) => `cert:${domain.toLowerCase()}`,
  dnsAccount: (id: string) => `dnsacct:${id}`,
  acmeAccount: (ca: string) => `acme:acct:${ca}`,
  settings: "settings",
  logs: "log:recent",
  webauthn: "webauthn:admin",
  config: (feature: string) => `cfg:${feature}:main`,
  pushTarget: (id: string) => `pushtgt:${id}`,
  pushJob: (id: string) => `pushjob:${id}`,
  pushBatch: (id: string) => `pushbatch:${id}`,
  pushKey: "push:key",
};

// ---------- 证书登记表 ----------

export async function getCert(kv: KVNamespace, domain: string): Promise<CertRecord | null> {
  const raw = await kv.get(kvKey.cert(domain));
  if (!raw) return null;
  try {
    return JSON.parse(raw) as CertRecord;
  } catch {
    return null;
  }
}

export async function saveCert(kv: KVNamespace, cert: CertRecord): Promise<void> {
  await kv.put(kvKey.cert(cert.domain), JSON.stringify(cert), {
    metadata: {
      status: cert.status,
      notAfter: cert.notAfterIso,
      err: cert.lastError?.slice(0, 200),
    } satisfies CertMeta,
  });
}

export async function deleteCert(kv: KVNamespace, domain: string): Promise<void> {
  await kv.delete(kvKey.cert(domain));
}

export interface CertIndexEntry {
  domain: string;
  status?: string;
  notAfter?: string;
  err?: string;
}

export async function listCertIndex(kv: KVNamespace): Promise<CertIndexEntry[]> {
  const out: CertIndexEntry[] = [];
  let cursor: string | undefined;
  do {
    const page = await kv.list<CertMeta>({ prefix: "cert:", cursor, limit: 1000 });
    for (const key of page.keys) {
      out.push({
        domain: key.name.slice("cert:".length),
        status: key.metadata?.status,
        notAfter: key.metadata?.notAfter,
        err: key.metadata?.err,
      });
    }
    cursor = page.list_complete ? undefined : page.cursor;
  } while (cursor);
  return out;
}

// ---------- DNS 账号 ----------

export function newId(): string {
  return crypto.randomUUID().slice(0, 8);
}

export async function getDnsAccount(kv: KVNamespace, id: string): Promise<DnsAccount | null> {
  const raw = await kv.get(kvKey.dnsAccount(id));
  if (!raw) return null;
  try {
    return JSON.parse(raw) as DnsAccount;
  } catch {
    return null;
  }
}

export async function saveDnsAccount(kv: KVNamespace, acct: DnsAccount): Promise<void> {
  await kv.put(kvKey.dnsAccount(acct.id), JSON.stringify(acct), {
    metadata: {
      platform: acct.platform,
      name: acct.name,
      status: acct.status ?? "unverified",
      verifiedAtIso: acct.verifiedAtIso,
    } satisfies DnsMeta,
  });
}

export async function deleteDnsAccount(kv: KVNamespace, id: string): Promise<void> {
  await kv.delete(kvKey.dnsAccount(id));
}

export interface DnsIndexEntry {
  id: string;
  platform?: string;
  name?: string;
  status?: string;
  verifiedAtIso?: string;
}

export async function listDnsAccounts(kv: KVNamespace): Promise<DnsIndexEntry[]> {
  const out: DnsIndexEntry[] = [];
  let cursor: string | undefined;
  do {
    const page = await kv.list<DnsMeta>({ prefix: "dnsacct:", cursor, limit: 1000 });
    for (const key of page.keys) {
      out.push({
        id: key.name.slice("dnsacct:".length),
        platform: key.metadata?.platform,
        name: key.metadata?.name,
        status: key.metadata?.status,
        verifiedAtIso: key.metadata?.verifiedAtIso,
      });
    }
    cursor = page.list_complete ? undefined : page.cursor;
  } while (cursor);
  return out;
}

// ---------- 日志（仅失败，环形缓冲） ----------

export async function appendLog(kv: KVNamespace, entry: LogEntry): Promise<void> {
  const raw = await kv.get(kvKey.logs);
  let list: LogEntry[] = [];
  try {
    list = raw ? (JSON.parse(raw) as LogEntry[]) : [];
  } catch {
    list = [];
  }
  list.unshift(entry);
  if (list.length > LOG_MAX) list.length = LOG_MAX;
  await kv.put(kvKey.logs, JSON.stringify(list));
}

export async function getLogs(kv: KVNamespace): Promise<LogEntry[]> {
  const raw = await kv.get(kvKey.logs);
  if (!raw) return [];
  try {
    return JSON.parse(raw) as LogEntry[];
  } catch {
    return [];
  }
}

// ---------- Webhook 通知 ----------

export async function notify(settings: Settings, text: string): Promise<void> {
  if (!settings.webhook) return;
  try {
    await fetch(settings.webhook, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ text }),
    });
  } catch (err) {
    console.warn("Webhook 通知失败:", err);
  }
}

// ---------- 设置 / ACME 账户 ----------

export async function getSettings(kv: KVNamespace): Promise<Settings> {
  const raw = await kv.get(kvKey.settings);
  if (!raw) return structuredClone(DEFAULT_SETTINGS);
  try {
    return { ...structuredClone(DEFAULT_SETTINGS), ...(JSON.parse(raw) as Partial<Settings>) };
  } catch {
    return structuredClone(DEFAULT_SETTINGS);
  }
}

export async function saveSettings(kv: KVNamespace, settings: Settings): Promise<void> {
  await kv.put(kvKey.settings, JSON.stringify(settings));
}

export async function getAcmeCredentials(
  kv: KVNamespace,
  ca: string,
): Promise<AcmeCredentials | undefined> {
  const raw = await kv.get(kvKey.acmeAccount(ca));
  if (!raw) return undefined;
  try {
    return JSON.parse(raw) as AcmeCredentials;
  } catch {
    return undefined;
  }
}

export async function saveAcmeCredentials(
  kv: KVNamespace,
  ca: string,
  creds: AcmeCredentials,
): Promise<void> {
  await kv.put(kvKey.acmeAccount(ca), JSON.stringify(creds));
}

// ---------- WebAuthn 通行密钥（单人 1 条凭证） ----------

export async function getWebauthnCredential(kv: KVNamespace): Promise<StoredCredential | undefined> {
  const raw = await kv.get(kvKey.webauthn);
  if (!raw) return undefined;
  try {
    return JSON.parse(raw) as StoredCredential;
  } catch {
    return undefined;
  }
}

export async function saveWebauthnCredential(kv: KVNamespace, cred: StoredCredential): Promise<void> {
  await kv.put(kvKey.webauthn, JSON.stringify(cred));
}

export async function deleteWebauthnCredential(kv: KVNamespace): Promise<void> {
  await kv.delete(kvKey.webauthn);
}

// ---------- SSH 推送：目标 / 任务 / 密钥 ----------

export async function getPushTarget(kv: KVNamespace, id: string): Promise<PushTarget | null> {
  const raw = await kv.get(kvKey.pushTarget(id));
  if (!raw) return null;
  try {
    return JSON.parse(raw) as PushTarget;
  } catch {
    return null;
  }
}

export async function savePushTarget(kv: KVNamespace, t: PushTarget): Promise<void> {
  await kv.put(kvKey.pushTarget(t.id), JSON.stringify(t), {
    metadata: { host: t.host, user: t.user, domain: t.domain } satisfies PushTargetMeta,
  });
}

export async function deletePushTarget(kv: KVNamespace, id: string): Promise<void> {
  await kv.delete(kvKey.pushTarget(id));
}

export interface PushTargetMeta {
  host?: string;
  user?: string;
  domain?: string;
}

export async function listPushTargets(kv: KVNamespace): Promise<PushTarget[]> {
  const page = await kv.list<PushTargetMeta>({ prefix: "pushtgt:", limit: 1000 });
  const out = await Promise.all(
    page.keys.map(async (k) => {
      const raw = await kv.get(k.name);
      if (!raw) return null;
      try {
        return JSON.parse(raw) as PushTarget;
      } catch {
        return null;
      }
    }),
  );
  return out.filter((t): t is PushTarget => !!t).sort((a, b) => a.createdAtIso.localeCompare(b.createdAtIso));
}

// 任务 id 带时间前缀，KV list 字典序即时间序，倒序取最近
export function newJobId(): string {
  return `${Date.now().toString(36)}-${crypto.randomUUID().slice(0, 8)}`;
}

export async function getPushJob(kv: KVNamespace, id: string): Promise<PushJob | null> {
  const raw = await kv.get(kvKey.pushJob(id));
  if (!raw) return null;
  try {
    return JSON.parse(raw) as PushJob;
  } catch {
    return null;
  }
}

export async function savePushJob(kv: KVNamespace, j: PushJob): Promise<void> {
  await kv.put(kvKey.pushJob(j.id), JSON.stringify(j), {
    // 90 天自动清：覆盖续期周期——脏扫描读成功 job 的 certHash 当推送状态
    expirationTtl: 90 * 86400,
    metadata: { status: j.status, host: j.host, domain: j.domain } satisfies PushJobMeta,
  });
}

export interface PushJobMeta {
  status?: PushJobStatus;
  host?: string;
  domain?: string;
}

export async function listPushJobs(kv: KVNamespace, limit = 20): Promise<PushJob[]> {
  // job 90 天 TTL，量级几百；全量收集 keys（分页到底）再取最新 limit 条
  const names: string[] = [];
  let cursor: string | undefined;
  do {
    const page = await kv.list<PushJobMeta>({ prefix: "pushjob:", cursor, limit: 1000 });
    for (const k of page.keys) names.push(k.name);
    cursor = page.list_complete ? undefined : page.cursor;
  } while (cursor);
  const out: PushJob[] = [];
  for (const name of names.slice(-limit).reverse()) {
    const raw = await kv.get(name);
    if (!raw) continue;
    try {
      out.push(JSON.parse(raw) as PushJob);
    } catch {
      // 跳过坏记录
    }
  }
  return out;
}

// ---------- 推送批次 ----------

export async function getPushBatch(kv: KVNamespace, id: string): Promise<PushBatch | null> {
  const raw = await kv.get(kvKey.pushBatch(id));
  if (!raw) return null;
  try {
    return JSON.parse(raw) as PushBatch;
  } catch {
    return null;
  }
}

// 与 job 同步过期：7 天足够 runner 回连领取
export async function savePushBatch(kv: KVNamespace, b: PushBatch): Promise<void> {
  await kv.put(kvKey.pushBatch(b.id), JSON.stringify(b), { expirationTtl: 7 * 86400 });
}

// 部署域名自动学习：管理员请求触发，值不变 0 写（GHA runner 回连 origin 用）
export async function rememberOrigin(kv: KVNamespace, origin: string): Promise<void> {
  const settings = await getSettings(kv);
  if (settings.workerOrigin === origin) return;
  settings.workerOrigin = origin;
  await saveSettings(kv, settings);
}

export async function getPushKey(kv: KVNamespace): Promise<PushKey | null> {
  const raw = await kv.get(kvKey.pushKey);
  if (!raw) return null;
  try {
    return JSON.parse(raw) as PushKey;
  } catch {
    return null;
  }
}

export async function savePushKey(kv: KVNamespace, key: PushKey): Promise<void> {
  await kv.put(kvKey.pushKey, JSON.stringify(key));
}
