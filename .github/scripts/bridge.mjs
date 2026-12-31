// GHA runner 哑字节桥：连客户机 SSH(22) 与 Worker /p/bridge WebSocket，双向原样转发。
// 只见 SSH 密文：不解析、不落盘、不打日志；进程结束即销毁。

import net from "node:net";

const [, , origin, jobId, token, host, portArg] = process.argv;
if (!origin || !jobId || !token || !host || !portArg) {
  console.error("usage: bridge.mjs <origin> <job_id> <token> <host> <port>");
  process.exit(2);
}

const sock = net.connect(Number(portArg), host);
sock.on("error", (e) => {
  process.exit(3); // 客户机不可达，Worker 侧 job 将因桥超时判定失败
});

const ws = new WebSocket(`${origin.replace(/^http/, "ws")}/p/bridge?job=${encodeURIComponent(jobId)}&token=${encodeURIComponent(token)}`);

// TCP → WS（WS 未就绪前缓存）
let pending = [];
sock.on("data", (d) => {
  if (ws.readyState === WebSocket.OPEN) ws.send(d);
  else pending.push(d);
});

ws.onopen = () => {
  for (const d of pending) ws.send(d);
  pending = [];
};
ws.onmessage = async (ev) => {
  const data = ev.data;
  const buf = typeof Blob !== "undefined" && data instanceof Blob ? await data.arrayBuffer() : data;
  sock.write(Buffer.from(buf));
};
ws.onclose = () => {
  sock.destroy();
  process.exit(0);
};
ws.onerror = () => {
  sock.destroy();
  process.exit(4);
};
sock.on("close", () => {
  try {
    ws.close();
  } catch {
    // 已关
  }
  process.exit(0);
});

// 硬超时：整条链路 2 分钟内无结束就退出，job 由 Worker 侧判失败
setTimeout(() => {
  sock.destroy();
  try {
    ws.close();
  } catch {
    // 已关
  }
  process.exit(5);
}, 120_000);
