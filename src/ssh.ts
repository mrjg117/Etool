// 精简 SSH-2.0 客户端：仅支持固定算法集，运行在 WebSocket 字节桥之上。
// 私钥签名全程在 Worker 内完成，GHA 桥只见密文。
//
//   kex:      ecdh-sha2-nistp256（WebCrypto ECDH P-256）
//   hostkey:  ssh-ed25519（WebCrypto Ed25519 verify，TOFU 指纹）
//   cipher:   aes256-gcm@openssh.com（RFC 5647，双向 AEAD，免独立 MAC）
//   auth:     publickey ssh-ed25519
//   channel:  单 session + exec "sh -s"，stdin 灌脚本写文件
//
// wire 参考：RFC 4251/4252/4253/4254 + RFC 8308(AEAD)

import { concat } from "./crypto";

const enc = new TextEncoder();
const dec = new TextDecoder();

// ---------- wire 基元 ----------

function u32(n: number): Uint8Array {
  return new Uint8Array([(n >>> 24) & 255, (n >>> 16) & 255, (n >>> 8) & 255, n & 255]);
}

function readU32(b: Uint8Array, o: number): number {
  return ((b[o] << 24) | (b[o + 1] << 16) | (b[o + 2] << 8) | b[o + 3]) >>> 0;
}

function sshString(b: Uint8Array): Uint8Array {
  return concat(u32(b.length), b);
}

function readString(b: Uint8Array, o: number): { data: Uint8Array; next: number } {
  const len = readU32(b, o);
  const start = o + 4;
  if (start + len > b.length) throw new Error("ssh: truncated");
  return { data: b.subarray(start, start + len), next: start + len };
}

// mpint：正整数，去前导零，最高位为 1 补 0
function sshMpint(b: Uint8Array): Uint8Array {
  let i = 0;
  while (i < b.length - 1 && b[i] === 0) i++;
  const v = b.subarray(i);
  const lead = v[0] & 0x80 ? 1 : 0;
  return sshString(concat(new Uint8Array(lead), v));
}

function sha256(data: Uint8Array): Promise<ArrayBuffer> {
  return crypto.subtle.digest("SHA-256", data as BufferSource);
}

function b64s(d: Uint8Array | ArrayBuffer): string {
  const bytes = d instanceof Uint8Array ? d : new Uint8Array(d);
  let s = "";
  for (let i = 0; i < bytes.length; i++) s += String.fromCharCode(bytes[i]);
  return btoa(s);
}

function b64ToBytes(s: string): Uint8Array {
  const bin = atob(s);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}

// ---------- 消息号 ----------

const MSG = {
  DISCONNECT: 1,
  IGNORE: 2,
  DEBUG: 4,
  SERVICE_REQUEST: 5,
  SERVICE_ACCEPT: 6,
  KEXINIT: 20,
  NEWKEYS: 21,
  KEX_ECDH_INIT: 30,
  KEX_ECDH_REPLY: 31,
  USERAUTH_REQUEST: 50,
  USERAUTH_FAILURE: 51,
  USERAUTH_SUCCESS: 52,
  USERAUTH_BANNER: 53,
  GLOBAL_REQUEST: 80,
  REQUEST_FAILURE: 82,
  CHANNEL_OPEN: 90,
  CHANNEL_OPEN_CONFIRMATION: 91,
  CHANNEL_OPEN_FAILURE: 92,
  CHANNEL_WINDOW_ADJUST: 93,
  CHANNEL_DATA: 94,
  CHANNEL_EOF: 96,
  CHANNEL_CLOSE: 97,
  CHANNEL_REQUEST: 98,
  CHANNEL_SUCCESS: 99,
  CHANNEL_FAILURE: 100,
} as const;

const BLOCK = 16;
const CLIENT_BANNER = "SSH-2.0-etool_1\r\n";

export interface SshSessionIo {
  onData: (cb: (chunk: Uint8Array) => void) => void;
  onDead: (cb: () => void) => void;
  send: (data: Uint8Array) => void;
  close: () => void;
}

export interface SshExecOutcome {
  output: string; // stdout/stderr 片段（排错）
  exitCode?: number;
}

export interface SshRunOptions {
  user: string;
  privPkcs8B64: string; // ed25519 私钥 PKCS#8 base64
  selfPubBlobB64: string; // 自身公钥 blob（sshString("ssh-ed25519")||sshString(pub32)）base64
  script: string; // 经 exec 写入的 shell 脚本
  expectedFingerprint?: string; // 期望主机指纹；空 = TOFU 首次记录
  trace?: (s: string) => void; // 逐步打点（调试用，不传则无日志）
}

export interface SshRunResult {
  fingerprint: string;
  exec: SshExecOutcome;
}

// 单方向 AEAD 状态（RFC 5647：nonce = IV 前 4B || seq 后 8B）
interface Direction {
  key: CryptoKey;
  iv: Uint8Array;
  seq: number;
}

async function aesKey(raw: Uint8Array): Promise<CryptoKey> {
  return crypto.subtle.importKey("raw", raw as BufferSource, { name: "AES-GCM" }, false, [
    "encrypt",
    "decrypt",
  ]);
}

function nonce(dir: Direction, seq: number): Uint8Array {
  const n = dir.iv.slice();
  const v = new DataView(n.buffer);
  v.setUint32(4, Math.floor(seq / 2 ** 32));
  v.setUint32(8, seq >>> 0);
  return n;
}

interface Pkt {
  t: number;
  p: Uint8Array;
}

export class SshClient {
  private io: SshSessionIo;
  private inBuf: Uint8Array = new Uint8Array(0);
  private bannerBuf: Uint8Array = new Uint8Array(0);
  private bannerText: string | null = null;
  private bannerWaiter: ((s: string) => void) | null = null;

  private tx: Direction | null = null;
  private rx: Direction | null = null;

  private waiters: {
    accept: (t: number) => boolean;
    resolve: (m: Pkt) => void;
    reject: (e: Error) => void;
  }[] = [];
  private queue: Pkt[] = [];
  private dataSink: ((s: string) => void) | null = null;
  private dead: Error | null = null;
  private deadCb: (() => void) | null = null;

  constructor(io: SshSessionIo) {
    this.io = io;
    io.onData((c) => this.feed(c));
    io.onDead(() => this.fail(new Error("ssh: connection closed")));
  }

  onDead(cb: () => void): void {
    this.deadCb = cb;
    if (this.dead) cb();
  }

  close(): void {
    try {
      this.io.close();
    } catch {
      // 忽略
    }
  }

  private fail(err: Error): void {
    if (this.dead) return;
    this.dead = err;
    const ws = this.waiters;
    this.waiters = [];
    ws.forEach((w) => w.reject(err));
    this.deadCb?.();
  }

  // ---------- 输入侧 ----------

  private feed(chunk: Uint8Array): void {
    if (this.dead) return;
    if (this.bannerText === null) {
      this.bannerBuf = concat(this.bannerBuf, chunk);
      for (;;) {
        const idx = this.bannerBuf.indexOf(10);
        if (idx === -1) return;
        const line = this.bannerBuf.subarray(0, idx);
        this.bannerBuf = this.bannerBuf.subarray(idx + 1);
        if (line.length >= 4 && dec.decode(line.subarray(0, 4)) === "SSH-") {
          // 行按 \n 切，去掉尾部 \r；exchange hash 用不含 CRLF 的版本串
          this.bannerText = dec.decode(line).replace(/[\r\n]+$/, "");
          this.inBuf = this.bannerBuf;
          this.bannerBuf = new Uint8Array(0);
          this.bannerWaiter?.(this.bannerText);
          this.bannerWaiter = null;
          this.slicePackets();
          return;
        }
      }
    }
    this.inBuf = concat(this.inBuf, chunk);
    this.slicePackets();
  }

  // 切包 + 解密，串行微任务分发
  private slicePackets(): void {
    for (;;) {
      if (this.inBuf.length < 4) return;
      const len = readU32(this.inBuf, 0);
      if (len > 256 * 1024) {
        this.fail(new Error(`ssh: packet too large (${len})`));
        return;
      }
      const total = 4 + len + (this.rx ? 16 : 0);
      if (this.inBuf.length < total) return;
      const body = this.inBuf.subarray(4, total);
      this.inBuf = this.inBuf.subarray(total);
      const rx = this.rx;
      // seq 必须在创建解密 promise 前同步占用，否则连续两包 nonce 撞车
      const seq = rx ? rx.seq++ : 0;
      const job = rx
        ? crypto.subtle
            .decrypt(
              {
                name: "AES-GCM",
                iv: nonce(rx, seq) as BufferSource,
                additionalData: u32(len) as BufferSource,
                tagLength: 128,
              },
              rx.key,
              body as BufferSource,
            )
            .then(
              (plain) => new Uint8Array(plain),
              () => {
                throw new Error("ssh: decrypt failed");
              },
            )
        : Promise.resolve(body.subarray(0, len));
      void job.then((plain) => {
        if (this.dead) return;
        const padLen = plain[0];
        if (padLen < 4 || 1 + padLen > len) {
          this.fail(new Error("ssh: bad padding"));
          return;
        }
        const payload = plain.subarray(1, len - padLen);
        if (payload.length === 0) return;
        this.dispatch(payload[0], payload.subarray(1));
      }, (e: Error) => this.fail(e));
    }
  }

  private dispatch(t: number, p: Uint8Array): void {
    if (t === MSG.IGNORE || t === MSG.DEBUG) return;
    if (t === MSG.DISCONNECT) {
      this.fail(new Error("ssh: server disconnected"));
      return;
    }
    if (t === MSG.GLOBAL_REQUEST) {
      this.send(MSG.REQUEST_FAILURE, new Uint8Array(0));
      return;
    }
    if (t === MSG.CHANNEL_DATA || t === 95 /* CHANNEL_EXTENDED_DATA */) {
      if (this.dataSink) {
        try {
          const st = t === MSG.CHANNEL_DATA ? 4 : 8;
          const d = readString(p, st);
          this.dataSink(dec.decode(d.data));
        } catch {
          // 忽略畸形
        }
      }
      return;
    }
    if (t === MSG.CHANNEL_WINDOW_ADJUST) return;
    const w = this.waiters.find((x) => x.accept(t));
    if (w) {
      this.waiters = this.waiters.filter((x) => x !== w);
      w.resolve({ t, p });
      return;
    }
    this.queue.push({ t, p });
  }

  // ---------- 输出侧 ----------

  private packetBytes(payload: Uint8Array): Uint8Array | Promise<Uint8Array> {
    const minLen = 4 + 1 + payload.length;
    let pad = BLOCK - (minLen % BLOCK);
    if (pad < 4) pad += BLOCK;
    const packetLen = 1 + payload.length + pad;
    const packet = concat(
      new Uint8Array([pad]),
      payload,
      crypto.getRandomValues(new Uint8Array(pad)),
    );
    if (!this.tx) return concat(u32(packetLen), packet);
    const tx = this.tx;
    // seq 同步占用：连续 send 时 nonce 不撞车
    const seq = tx.seq++;
    const aad = u32(packetLen);
    return crypto.subtle
      .encrypt(
        {
          name: "AES-GCM",
          iv: nonce(tx, seq) as BufferSource,
          additionalData: aad as BufferSource,
          tagLength: 128,
        },
        tx.key,
        packet as BufferSource,
      )
      .then((ct) => concat(aad, new Uint8Array(ct)));
  }

  private send(msgType: number, body: Uint8Array): void {
    const out = this.packetBytes(concat(new Uint8Array([msgType]), body));
    void Promise.resolve(out)
      .then((b) => this.io.send(b))
      .catch((e: Error) => this.fail(e));
  }

  // ---------- 等待 ----------

  private expect(...types: number[]): Promise<Pkt> {
    const idx = this.queue.findIndex((x) => types.includes(x.t));
    if (idx !== -1) return Promise.resolve(this.queue.splice(idx, 1)[0]);
    if (this.dead) return Promise.reject(this.dead);
    return new Promise<Pkt>((resolve, reject) => {
      this.waiters.push({ accept: (t: number) => types.includes(t), resolve, reject });
    });
  }

  banner(): Promise<string> {
    if (this.bannerText !== null) return Promise.resolve(this.bannerText);
    return new Promise((resolve, reject) => {
      this.bannerWaiter = resolve;
      this.onDead(() => reject(this.dead ?? new Error("ssh: closed")));
    });
  }

  // ---------- 会话 ----------

  async run(opts: SshRunOptions): Promise<SshRunResult> {
    const timer = setTimeout(() => this.fail(new Error("ssh: timeout (120s)")), 120_000);
    try {
      // 1. 版本交换（Worker 先发，服务器 banner 由桥送回）
      this.io.send(enc.encode(CLIENT_BANNER));
      const vS = await this.banner();
      const vC = CLIENT_BANNER.trim();
      opts.trace?.(`banner ok: vS=${vS}`);

      // 2. KEXINIT
      const iC = concat(new Uint8Array([MSG.KEXINIT]), this.kexInitPayload());
      this.sendPlain(iC);
      const sKex = await this.expect(MSG.KEXINIT);
      const iS = concat(new Uint8Array([MSG.KEXINIT]), sKex.p);
      opts.trace?.("kexinit ok");

      // 3. ECDH P-256
      const ecdh = (await crypto.subtle.generateKey(
        { name: "ECDH", namedCurve: "P-256" },
        false,
        ["deriveBits"],
      )) as CryptoKeyPair;
      const qC = new Uint8Array((await crypto.subtle.exportKey("raw", ecdh.publicKey)) as ArrayBuffer);
      this.sendPlain(concat(new Uint8Array([MSG.KEX_ECDH_INIT]), sshString(qC)));

      // 4. KEXDH_REPLY：K_S / f / 签名
      const reply = await this.expect(MSG.KEX_ECDH_REPLY);
      opts.trace?.("ecdh reply received");
      const ks = readString(reply.p, 0);
      const f = readString(reply.p, ks.next);
      const sigBlob = readString(reply.p, f.next);
      const sigAlgo = readString(sigBlob.data, 0);
      const hostSig = readString(sigBlob.data, sigAlgo.next);
      if (dec.decode(sigAlgo.data) !== "ssh-ed25519") throw new Error("ssh: host key algo mismatch");
      const hkType = readString(ks.data, 0);
      const hostPub = readString(ks.data, hkType.next);
      if (dec.decode(hkType.data) !== "ssh-ed25519") throw new Error("ssh: host key type mismatch");

      // 5. 共享秘密 + exchange hash
      const fKey = await crypto.subtle.importKey(
        "raw",
        f.data as BufferSource,
        { name: "ECDH", namedCurve: "P-256" },
        false,
        [],
      );
      const kBytes = new Uint8Array(
        await crypto.subtle.deriveBits(
          // Node 运行时读 public，Workers 类型声明 $public；多余字段运行时一律忽略
          { name: "ECDH", public: fKey, $public: fKey, namedCurve: "P-256" } as unknown as SubtleCryptoDeriveKeyAlgorithm,
          ecdh.privateKey,
          256,
        ),
      );
      const h = new Uint8Array(
        await sha256(
          concat(
            sshString(enc.encode(vC)),
            sshString(enc.encode(vS)),
            sshString(iC), // RFC 4253/5656：I_C 在前，I_S 在后
            sshString(iS),
            sshString(ks.data),
            sshString(qC),
            sshString(f.data),
            sshMpint(kBytes),
          ),
        ),
      );

      // 6. 主机签名验证 + TOFU 指纹
      const hostKey = await crypto.subtle.importKey(
        "raw",
        hostPub.data as BufferSource,
        { name: "Ed25519" },
        false,
        ["verify"],
      );
      const sigOk = await crypto.subtle.verify(
        { name: "Ed25519" },
        hostKey,
        hostSig.data as BufferSource,
        h as BufferSource,
      );
      if (!sigOk) throw new Error("ssh: host key signature invalid");
      const fingerprint = b64s(await sha256(ks.data));
      opts.trace?.(`host sig ok, fp=${fingerprint}`);
      if (opts.expectedFingerprint && opts.expectedFingerprint !== fingerprint) {
        throw new Error(`ssh: host key fingerprint changed (now ${fingerprint})`);
      }

      // 7. NEWKEYS + 双向密钥
      this.sendPlain(new Uint8Array([MSG.NEWKEYS]));
      await this.expect(MSG.NEWKEYS);
      opts.trace?.("newkeys ok");
      const sid = h;
      const derive = async (ch: string): Promise<Uint8Array> =>
        new Uint8Array(await sha256(concat(sshMpint(kBytes), h, enc.encode(ch), sid)));
      // RFC 4253 §7.2：A/B = IV（c2s/s2c），C/D = 加密 key（c2s/s2c）
      this.tx = {
        key: await aesKey(await derive("C")),
        iv: (await derive("A")).slice(0, 12),
        seq: 0,
      };
      this.rx = {
        key: await aesKey(await derive("D")),
        iv: (await derive("B")).slice(0, 12),
        seq: 0,
      };

      // 8. 认证
      this.send(MSG.SERVICE_REQUEST, sshString(enc.encode("ssh-userauth")));
      await this.expect(MSG.SERVICE_ACCEPT);
      opts.trace?.("service ok");

      const pkcs8 = b64ToBytes(opts.privPkcs8B64);
      const authKey = await crypto.subtle.importKey(
        "pkcs8",
        pkcs8 as BufferSource,
        { name: "Ed25519" },
        false,
        ["sign"],
      );
      const selfPubBlob = b64ToBytes(opts.selfPubBlobB64);
      // 签名数据 = string(session_id) || USERAUTH_REQUEST(have_sig=TRUE, 无签名域)
      const reqBody = concat(
        sshString(enc.encode(opts.user)),
        sshString(enc.encode("ssh-connection")),
        sshString(enc.encode("publickey")),
        new Uint8Array([1]),
        sshString(enc.encode("ssh-ed25519")),
        sshString(selfPubBlob),
      );
      const sigData = concat(sshString(sid), concat(new Uint8Array([MSG.USERAUTH_REQUEST]), reqBody));
      const authSig = new Uint8Array(await crypto.subtle.sign({ name: "Ed25519" }, authKey, sigData as BufferSource));
      this.send(
        MSG.USERAUTH_REQUEST,
        concat(reqBody, sshString(concat(sshString(enc.encode("ssh-ed25519")), sshString(authSig)))),
      );
      for (;;) {
        const m = await this.expect(
          MSG.USERAUTH_SUCCESS,
          MSG.USERAUTH_FAILURE,
          MSG.USERAUTH_BANNER,
        );
        if (m.t === MSG.USERAUTH_SUCCESS) break;
        if (m.t === MSG.USERAUTH_FAILURE) throw new Error("ssh: publickey auth rejected");
      }
      opts.trace?.("auth ok");

      // 9. session 通道 + exec
      this.send(
        MSG.CHANNEL_OPEN,
        concat(sshString(enc.encode("session")), u32(0), u32(2 * 1024 * 1024), u32(32768)),
      );
      const conf = await this.expect(MSG.CHANNEL_OPEN_CONFIRMATION);
      const serverCh = readU32(conf.p, 4);
      this.send(
        MSG.CHANNEL_REQUEST,
        concat(u32(serverCh), sshString(enc.encode("exec")), new Uint8Array([1]), sshString(enc.encode("sh -s"))),
      );
      const crc = await this.expect(MSG.CHANNEL_SUCCESS, MSG.CHANNEL_FAILURE);
      if (crc.t === MSG.CHANNEL_FAILURE) throw new Error("ssh: exec refused");
      opts.trace?.("channel + exec ok");

      // 10. 灌脚本 + EOF；收 stdout/stderr（截断 64KB）
      const sinkParts: string[] = [];
      let received = 0;
      this.dataSink = (s) => {
        received += s.length;
        sinkParts.push(s);
        if (received > 64 * 1024) this.dataSink = null;
      };
      this.send(MSG.CHANNEL_DATA, concat(u32(serverCh), sshString(enc.encode(opts.script))));
      this.send(MSG.CHANNEL_EOF, u32(serverCh));

      // 11. 等 exit-status + close
      let exitCode: number | undefined;
      for (;;) {
        const m = await this.expect(
          MSG.CHANNEL_REQUEST,
          MSG.CHANNEL_CLOSE,
          MSG.CHANNEL_OPEN_FAILURE,
        );
        opts.trace?.(`recv t=${m.t}`);
        if (m.t === MSG.CHANNEL_OPEN_FAILURE) throw new Error("ssh: channel open failed");
        if (m.t === MSG.CHANNEL_CLOSE) break;
        const name = readString(m.p, 4);
        if (dec.decode(name.data) === "exit-status") {
          exitCode = readU32(m.p, name.next + 1); // 跳过 want_reply 布尔
        }
      }
      this.send(MSG.CHANNEL_CLOSE, u32(serverCh));
      clearTimeout(timer);
      return {
        fingerprint,
        exec: {
          output: sinkParts.join("").slice(0, 800),
          exitCode,
        },
      };
    } catch (err) {
      clearTimeout(timer);
      this.close();
      throw err;
    }
  }

  private kexInitPayload(): Uint8Array {
    const n = (s: string) => sshString(enc.encode(s));
    return concat(
      crypto.getRandomValues(new Uint8Array(16)),
      n("ecdh-sha2-nistp256"),
      n("ssh-ed25519"),
      n("aes256-gcm@openssh.com"),
      n("aes256-gcm@openssh.com"),
      // AEAD 下 MAC 实际不使用，但列表留空会让部分实现（paramiko 等）协商失败
      n("hmac-sha2-256-etm@openssh.com"),
      n("hmac-sha2-256-etm@openssh.com"),
      n("none"),
      n("none"),
      n(""),
      n(""),
      new Uint8Array([0]),
      u32(0),
    );
  }

  // 加密启用前的明文完整包发送
  private sendPlain(payload: Uint8Array): void {
    const minLen = 4 + 1 + payload.length;
    let pad = BLOCK - (minLen % BLOCK);
    if (pad < 4) pad += BLOCK;
    const packetLen = 1 + payload.length + pad;
    const packet = concat(
      new Uint8Array([pad]),
      payload,
      crypto.getRandomValues(new Uint8Array(pad)),
    );
    this.io.send(concat(u32(packetLen), packet));
  }
}
