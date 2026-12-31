// 数据模型：登记制证书表 + DNS 账号列表 + 精简日志

export type CertStatus = "pending" | "active" | "error";

export interface CaConfig {
  name: string;
  directory: string;
  eabKid?: string;
  eabHmac?: string;
}

export interface Settings {
  caProviders: CaConfig[];
  // 免鉴权 IP 白名单（整行原文，格式: "域名,域名 - IP"）：
  // 只控制免 Token 拉取；Token 通道不限域名，未登记的域名 /cert 自然 404
  allowedDomains: string[];
  renewBeforeDays: number;
  dnsPropagationSeconds: number;
  acmeContactEmail?: string;
  webhook?: string;
  // TOTP 登录二验密钥（base32，设置页生成/录入）；未设置则登录只要密码
  totpSecret?: string;
}

// 证书登记条目：添加即进表，签发成功原地补全
export interface CertRecord {
  domain: string;
  status: CertStatus;
  dnsAccountId: string;
  createdAtIso: string;
  // 签发成功后填充（全部塞进同一条记录，仍只 1 次 KV 写）
  certPem?: string;
  keyPem?: string;
  leafPem?: string; // 仅叶子证书 PEM
  bundlePem?: string; // 证书链+私钥合并 PEM
  derB64?: string; // 叶子证书 DER（base64url）
  pfxB64?: string; // 预生成 PKCS#12（base64url，密码按域名派生 pfxPasswordFor）
  notAfterIso?: string;
  provider?: string;
  updatedAtIso?: string;
  // zone id 缓存：每域名一辈子只查 1 次
  zoneId?: string;
  // 仅最终失败（重试耗尽）才写
  lastError?: string;
  lastErrorAtIso?: string;
}

// list metadata（免读正文）：err 截断存放
export interface CertMeta {
  status?: CertStatus;
  notAfter?: string;
  err?: string;
}

export type DnsPlatform = "cloudflare" | "dnspod" | "aliyun";

// DNS 账号：多平台多账号，验证状态手动触发
export interface DnsAccount {
  id: string;
  platform: DnsPlatform;
  name: string;
  createdAtIso: string;
  tokenEnc?: string; // AES-GCM，密钥取 SESSION_SECRET
  status?: "ok" | "fail" | "unverified";
  statusDetail?: string;
  verifiedAtIso?: string;
}

export interface DnsMeta {
  platform?: DnsPlatform;
  name?: string;
  status?: string;
  verifiedAtIso?: string;
}

export interface QueueMessage {
  type: "cert-issue";
  domain: string;
  force?: boolean;
}

// ---------- SSH 推送（页面触发 → Worker 跑 SSH 客户端 → GHA 哑字节桥） ----------

// 推送目标：客户机零安装，只需 authorized_keys 预置公钥（公钥非机密）
export interface PushTarget {
  id: string;
  host: string;
  port: number;
  user: string;
  remotePath: string; // 证书目录（自动创建）
  domain: string; // 推送哪张已登记证书
  reloadCmd?: string; // 写完文件后可选执行（如 systemctl reload nginx）
  fingerprint?: string; // TOFU 主机公钥指纹（SHA-256 base64），不匹配即拒绝
  createdAtIso: string;
}

export type PushJobStatus = "dispatched" | "bridged" | "done" | "failed";

// 推送任务：dispatched=GHA 已触发 / bridged=桥已接通 / done / failed
export interface PushJob {
  id: string;
  status: PushJobStatus;
  targetId: string;
  host: string;
  domain: string;
  createdAtIso: string;
  finishedAtIso?: string;
  error?: string;
  output?: string; // exec 输出片段（排错用，截断存储）
}

// Worker 内生成的 SSH ed25519 密钥对：公钥明文展示，私钥 AES-GCM 加密存
export interface PushKey {
  pubSsh: string; // openssh 单行公钥（写进 authorized_keys）
  pubBlobB64: string; // SSH wire 公钥 blob（认证时组装签名体）
  privPkcs8B64: string; // PKCS#8 私钥 base64（未加密时序值，落盘前 encryptText）
  privEnc: string; // encryptText(SESSION_SECRET, privPkcs8B64)
}

export interface LogEntry {
  t: string;
  domain: string;
  msg: string;
}

export interface Env {
  etool: KVNamespace;
  etool_queue: Queue<QueueMessage>;
  ADMIN_PASSWORD_HASH: string;
  SESSION_SECRET: string;
  PULL_TOKEN: string;
  // GHA 推送桥：dispatch workflow 用的 PAT（repo + workflow 权限）与仓库全名
  GITHUB_TOKEN?: string;
  GITHUB_REPO?: string;
  RENEW_BEFORE_DAYS?: string;
  DNS_PROPAGATION_SECONDS?: string;
}

const LE: CaConfig = {
  name: "letsencrypt",
  directory: "https://acme-v02.api.letsencrypt.org/directory",
};

export const DEFAULT_SETTINGS: Settings = {
  caProviders: [LE],
  allowedDomains: [],
  renewBeforeDays: 30,
  dnsPropagationSeconds: 20,
};

export const LOG_MAX = 50;
