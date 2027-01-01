// 单页管理界面：侧边栏布局，GitHub 双主题（亮浅灰/暗 GitHub 黑，跟随系统），零前端依赖

export function renderPage(loggedIn: boolean): string {
  return `<!doctype html>
<html lang="zh-CN"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>Etool</title>
<style>
/* 主题：默认浅色；html[data-theme=dark] 强制深色；auto 时跟随系统 prefers-color-scheme */
:root{--bg:#f6f8fa;--panel:#ffffff;--elev:#ffffff;--code:#f6f8fa;--line:#d8dee4;--line2:#d0d7de;
--fg:#1f2328;--fg2:#59636e;--fg3:#6e7781;--brand:#0969da;--brand-ink:#0969da;--brand-soft:rgba(9,105,218,.1);
--brand-fg:#ffffff;--brand-hover:#0550ae;--ok:#1a7f37;--ok-soft:rgba(26,127,55,.12);--warn:#9a6700;--warn-soft:rgba(154,103,0,.14);
--err:#cf222e;--err-soft:rgba(207,34,46,.1);--info:#0969da;--info-soft:rgba(9,105,218,.1);
--row-hover:rgba(9,105,218,.045);--mask:rgba(68,78,89,.4);--shadow:0 16px 48px rgba(140,149,159,.25)}
html[data-theme="dark"]{--bg:#0d1117;--panel:#161b22;--elev:#161b22;--code:#0d1117;--line:#30363d;--line2:#30363d;
--fg:#e6edf3;--fg2:#9198a1;--fg3:#7d8590;--brand:#2f81f7;--brand-ink:#4493f8;--brand-soft:rgba(47,129,247,.16);
--brand-fg:#ffffff;--brand-hover:#58a6ff;--ok:#3fb950;--ok-soft:rgba(63,185,80,.15);--warn:#d29922;--warn-soft:rgba(212,153,34,.16);
--err:#f85149;--err-soft:rgba(248,81,73,.15);--info:#539bf5;--info-soft:rgba(84,155,245,.16);
--row-hover:rgba(177,186,196,.06);--mask:rgba(1,4,9,.72);--shadow:0 16px 48px rgba(1,4,9,.6)}
@media(prefers-color-scheme:dark){html[data-theme="auto"]{--bg:#0d1117;--panel:#161b22;--elev:#161b22;--code:#0d1117;--line:#30363d;--line2:#30363d;
--fg:#e6edf3;--fg2:#9198a1;--fg3:#7d8590;--brand:#2f81f7;--brand-ink:#4493f8;--brand-soft:rgba(47,129,247,.16);
--brand-fg:#ffffff;--brand-hover:#58a6ff;--ok:#3fb950;--ok-soft:rgba(63,185,80,.15);--warn:#d29922;--warn-soft:rgba(212,153,34,.16);
--err:#f85149;--err-soft:rgba(248,81,73,.15);--info:#539bf5;--info-soft:rgba(84,155,245,.16);
--row-hover:rgba(177,186,196,.06);--mask:rgba(1,4,9,.72);--shadow:0 16px 48px rgba(1,4,9,.6)}}
*{box-sizing:border-box;margin:0;padding:0}
body{background:var(--bg);color:var(--fg);font:14px/1.6 system-ui,-apple-system,"Segoe UI","PingFang SC","Microsoft YaHei",sans-serif;display:flex;min-height:100vh}
#side{width:212px;background:var(--panel);border-right:1px solid var(--line);padding:22px 14px;display:none;flex-direction:column;gap:5px;position:sticky;top:0;height:100vh}
.logo{padding:4px 12px 20px;font-weight:800;font-size:16px;letter-spacing:.3px}
.logo span{color:var(--brand)}
.nav{display:flex;align-items:center;gap:11px;padding:10px 13px;border-radius:11px;color:var(--fg3);cursor:pointer;font-weight:500;transition:.15s}
.nav:hover{color:var(--fg);background:var(--row-hover)}
.nav.on{color:var(--brand-ink);background:var(--brand-soft)}
.nav .ic{width:17px;height:17px;fill:none;stroke:currentColor;stroke-width:2;stroke-linecap:round;stroke-linejoin:round;flex-shrink:0}
#side .sp{flex:1}
#main{flex:1;padding:34px 56px 40px;min-width:0;width:100%}
h2{font-size:18px;font-weight:700;margin-bottom:5px}h3{font-size:13px;color:var(--fg2);margin:20px 0 10px;font-weight:600}
.sub{color:var(--fg3);font-size:12.5px;margin-bottom:22px}
.card{background:var(--panel);border:1px solid var(--line);border-radius:16px;padding:22px;margin-bottom:20px}
.row{display:flex;gap:10px;align-items:center;flex-wrap:wrap}
input,textarea,select,button{font:inherit;color:var(--fg);background:var(--code);border:1px solid var(--line2);border-radius:11px;padding:9px 13px;transition:.15s}
input:focus,textarea:focus,select:focus{outline:none;border-color:var(--brand);box-shadow:0 0 0 3px var(--brand-soft)}
textarea{width:100%;min-height:110px;font-family:ui-monospace,Consolas,monospace;font-size:12px;line-height:1.55;resize:vertical}
button{cursor:pointer;background:var(--brand);border-color:transparent;color:var(--brand-fg);font-weight:600}
button:hover{background:var(--brand-hover)}
button.ghost{background:transparent;border-color:var(--line2);color:var(--fg2);font-weight:500}
button.ghost:hover{border-color:var(--brand);color:var(--brand-ink);background:transparent}
button.danger{background:transparent;border-color:var(--line2);color:var(--err)}
button.danger:hover{border-color:var(--err);background:var(--err-soft)}
button:disabled{opacity:.45;cursor:not-allowed}
.grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(230px,1fr));gap:16px}
label{display:block;font-size:12px;color:var(--fg3);margin-bottom:6px;font-weight:500}
table{width:100%;border-collapse:collapse}
th,td{padding:12px 16px;text-align:left;border-bottom:1px solid var(--line);font-size:13px;white-space:nowrap}
th{padding-top:15px;padding-bottom:15px}
/* 表头相对内容右侧缩进一截（只有表头动，内容列不动） */
th:first-child{padding-left:44px}
/* 中间列（状态/平台/到期/剩余/验证时间）：表头+内容含标签全部居中 */
#t-cert th:not(:first-child):not(:last-child),#t-cert td:not(:first-child):not(:last-child),
#t-dns th:not(:first-child):not(:last-child),#t-dns td:not(:first-child):not(:last-child){text-align:center}
th{color:var(--fg3);font-weight:600;font-size:12px;cursor:pointer;user-select:none}
th:hover{color:var(--brand-ink)}
th .arw{color:var(--brand);font-size:10px}
tbody tr:last-child td{border-bottom:none}
tbody tr:hover{background:var(--row-hover)}
td .row{gap:6px}
/* 末列（操作）：定宽收窄+整列居中——列宽锁死为按钮组宽度，居中后右侧不会空出一大块 */
#t-cert th:last-child,#t-cert td:last-child,#t-dns th:last-child,#t-dns td:last-child{width:160px;text-align:center}
#t-cert td:last-child .row,#t-dns td:last-child .row{justify-content:center}
#t-cert td.empty,#t-dns td.empty,#t-log td.empty{text-align:center;padding-left:0;padding-right:0}
button.sm{padding:5px 11px;font-size:12px;border-radius:9px}
/* 行内二级操作菜单：默认收起，点「操作」展开，防误触 */
.menu-wrap{position:relative;display:inline-block}
.ops{position:absolute;right:0;top:calc(100% + 6px);background:var(--elev);border:1px solid var(--line2);border-radius:10px;box-shadow:var(--shadow);padding:5px;min-width:92px;z-index:15;display:none}
.ops.show{display:block}
.ops button{display:block;width:100%;background:transparent;border:none;border-radius:7px;text-align:left;padding:8px 12px;color:var(--fg);font-weight:500;font-size:12.5px}
.ops button:hover{background:var(--row-hover);color:var(--brand-ink)}
.ops button.danger{color:var(--err)}
.ops button.danger:hover{background:var(--err-soft);color:var(--err)}
.tbtn{background:transparent;border:none;color:var(--fg3);cursor:pointer;padding:4px;display:flex;align-items:center}
.tbtn:hover{color:var(--brand-ink)}
.tbtn svg{width:18px;height:18px;fill:none;stroke:currentColor;stroke-width:2;stroke-linecap:round;stroke-linejoin:round}
button.soliderr{background:var(--err);border-color:transparent;color:#fff}
button.soliderr:hover{filter:brightness(1.15)}
.badge{padding:3px 10px;border-radius:999px;font-size:11.5px;font-weight:600;background:var(--code);color:var(--fg3)}
.badge.ok{background:var(--ok-soft);color:var(--ok)}
.badge.warn{background:var(--warn-soft);color:var(--warn)}
.badge.err{background:var(--err-soft);color:var(--err)}
.badge.blue{background:var(--info-soft);color:var(--info)}
.badge.mint{background:var(--brand-soft);color:var(--brand-ink)}
.pagehead{display:flex;justify-content:space-between;align-items:flex-start;gap:18px;margin-bottom:24px}
.pagehead>div:first-child{flex:1;min-width:0;padding-left:21px}
.pagehead h2{margin-bottom:3px}
.pagehead .actions{display:flex;gap:10px;flex-shrink:0;align-items:center;flex-wrap:wrap;padding-top:4px;padding-right:21px}
.tblwrap{overflow-x:auto;padding:6px 4px}
.mut{color:var(--fg3);font-size:12px}
.empty{color:var(--fg3);text-align:center;padding:34px 0;font-size:13px}
#mask{position:fixed;inset:0;background:var(--mask);display:none;align-items:flex-start;justify-content:center;z-index:20;overflow-y:auto;padding:7vh 16px 40px;backdrop-filter:blur(3px)}
#mask.show{display:flex}
#modal{background:var(--elev);border:1px solid var(--line2);border-radius:18px;padding:26px;width:100%;max-width:580px;animation:up .18s ease}
#modal.small{max-width:360px;padding:22px}
@keyframes up{from{transform:translateY(10px);opacity:0}to{transform:none;opacity:1}}
#modal h3{margin:0 0 16px;font-size:16px;color:var(--fg);font-weight:700}
#msg{position:fixed;left:50%;top:76px;transform:translateX(-50%);background:var(--elev);border:1px solid var(--line2);padding:12px 17px;border-radius:12px;display:none;max-width:460px;z-index:30;box-shadow:var(--shadow);font-size:13px}
.kv{display:grid;grid-template-columns:100px 1fr;gap:9px 14px;font-size:13px;margin-bottom:16px}
.kv b{color:var(--fg3);font-weight:500;font-size:12px}
.fmt{display:flex;align-items:center;gap:8px;padding:11px 0;border-bottom:1px solid var(--line)}
.fmt:last-child{border-bottom:none}
.fmt .fn{flex:1;min-width:0}
.fmt .fn b{display:block;font-size:13px;font-weight:600}
.fmt .fn span{font-size:11.5px;color:var(--fg3)}
pre.code{background:var(--code);border:1px solid var(--line);border-radius:10px;padding:14px 16px;overflow-x:auto;font-size:12px;font-family:ui-monospace,Consolas,monospace;line-height:1.7;color:var(--fg2);white-space:pre;margin:0}
#login{min-height:100vh;display:flex;flex-direction:column;align-items:center;justify-content:center;padding:20px}
#login .logo{font-size:26px;padding:0}
#login .card{width:350px;max-width:100%;padding:30px;margin-top:22px;box-shadow:var(--shadow)}
#login label{font-size:12px;color:var(--fg3);margin-bottom:8px}
#login input{width:100%;height:42px;margin-bottom:16px}
#login button{width:100%;height:42px;font-size:14px;letter-spacing:6px}
#login .mut{text-align:center}
#app{display:none;flex:1}
@media(max-width:900px){#main{padding:24px 28px}.pagehead{flex-direction:column;gap:14px}}
@media(max-width:760px){#side{width:60px}.nav .t{display:none}.nav{justify-content:center}#main{padding:20px 22px}}
</style></head><body>
<div id="login" style="display:none">
  <div class="logo">Etool</div>
  <p class="mut">边缘工具箱</p>
  <div class="card">
    <label>管理员密码</label>
    <input id="pwd" type="password" placeholder="请输入密码" autocomplete="current-password">
    <input id="totp" type="text" inputmode="numeric" maxlength="6" placeholder="验证器 6 位动态码" style="display:none;margin-top:12px" autocomplete="one-time-code">
    <button id="btn-login">登 录</button>
    <button id="btn-passkey" class="ghost" style="display:none;margin-top:12px;width:100%">使用通行密钥登录</button>
  </div>
</div>
<div id="side">
  <div class="logo" style="display:flex;align-items:center;justify-content:space-between"><div>Etool</div><button type="button" id="btn-theme" class="tbtn"><svg id="ic-auto" viewBox="0 0 24 24"><rect x="2.5" y="4" width="19" height="13" rx="2"/><path d="M8.5 21h7M12 17v4"/></svg><svg id="ic-sun" style="display:none" viewBox="0 0 24 24"><circle cx="12" cy="12" r="4.5"/><path d="M12 2v2.5M12 19.5V22M2 12h2.5M19.5 12H22M4.6 4.6l1.8 1.8M17.6 17.6l1.8 1.8M4.6 19.4l1.8-1.8M17.6 6.4l1.8-1.8"/></svg><svg id="ic-moon" style="display:none" viewBox="0 0 24 24"><path d="M21 12.8A9 9 0 1 1 11.2 3a7 7 0 0 0 9.8 9.8z"/></svg></button></div>
  <div class="nav on" data-p="certs"><svg class="ic" viewBox="0 0 24 24"><circle cx="12" cy="8" r="6"/><path d="M8.8 12.9 7.5 22l4.5-2.7L16.5 22l-1.3-9.1"/></svg><span class="t">证书</span></div>
  <div class="nav" data-p="dns"><svg class="ic" viewBox="0 0 24 24"><circle cx="12" cy="12" r="9"/><path d="M3 12h18M12 3c2.8 2.6 4 5.7 4 9s-1.2 6.4-4 9c-2.8-2.6-4-5.7-4-9s1.2-6.4 4-9z"/></svg><span class="t">DNS 凭证</span></div>
  <div class="nav" data-p="push"><svg class="ic" viewBox="0 0 24 24"><path d="M22 2 11 13M22 2 15 22l-4-9-9-4z"/></svg><span class="t">推送</span></div>
  <div class="nav" data-p="logs"><svg class="ic" viewBox="0 0 24 24"><path d="M8 6h13M8 12h13M8 18h13M3.5 6h.01M3.5 12h.01M3.5 18h.01"/></svg><span class="t">日志</span></div>
  <div class="nav" data-p="settings"><svg class="ic" viewBox="0 0 24 24"><path d="M4 21v-6M4 12V3M12 21v-9M12 9V3M20 21v-4M20 14V3M2 15h4M10 9h4M18 17h4"/></svg><span class="t">设置</span></div>
  <div class="sp"></div>
  <div class="nav" id="btn-logout"><svg class="ic" viewBox="0 0 24 24"><path d="M9 21H6a2 2 0 0 1-2-2V5a2 2 0 0 1 2-2h3M16 17l5-5-5-5M21 12H9"/></svg><span class="t">退出</span></div>
</div>
<div id="app">
  <div id="main">
  <div id="p-certs">
    <div class="pagehead">
      <div><h2>证书</h2><div class="sub" style="margin-bottom:0">登记即入表，队列自动签发；剩 <span id="rbd">30</span> 天进入续期窗口，续期钉在 30 天网格上，到期日逐渐统一（旧证书始终有效到被替换）</div></div>
      <div class="actions"><input id="q" placeholder="搜索域名…" style="width:200px"><button id="btn-add-cert">+ 添加</button></div>
    </div>
    <div class="card tblwrap"><table id="t-cert"></table></div>
  </div>
  <div id="p-dns" style="display:none">
    <div class="pagehead">
      <div><h2>DNS 凭证</h2><div class="sub" style="margin-bottom:0">签发时增删 TXT 验证记录；Token 加密存储，验证为手动触发</div></div>
      <div class="actions"><button id="btn-add-dns">+ 添加账号</button></div>
    </div>
    <div class="card tblwrap"><table id="t-dns"></table></div>
  </div>
  <div id="p-logs" style="display:none">
    <div class="pagehead"><div><h2>日志</h2><div class="sub" style="margin-bottom:0">仅记录最终失败（重试耗尽）事件，最近 50 条</div></div></div>
    <div class="card tblwrap"><table id="t-log"></table></div>
  </div>
  <div id="p-push" style="display:none">
    <div class="pagehead">
      <div><h2>推送</h2><div class="sub" style="margin-bottom:0">经 GHA 把证书推到客户机，一次批量推多台；私钥只存 Worker，runner 仅内存短暂持有、用完销毁，客户机零安装。开「自动」的目标在证书更新后自动批量推（约 60 天一次，失败 3 天重试）</div></div>
      <div class="actions"><button id="btn-push-all" class="ghost">全部推送</button><button id="btn-add-tgt">+ 添加目标</button></div>
    </div>
    <div class="card">
      <h3 style="margin-top:0">SSH 公钥（写进客户机 authorized_keys，公钥非机密）</h3>
      <div class="row" style="flex-wrap:nowrap">
        <input id="push-pub" readonly style="flex:1;min-width:0;font-family:ui-monospace,Consolas,monospace" placeholder="尚未生成，点右侧生成">
        <button id="btn-push-pub-copy" class="sm ghost" style="display:none">复制</button>
        <button id="btn-push-keygen" class="ghost">生成密钥</button>
      </div>
    </div>
    <div class="card tblwrap"><table id="t-tgt"></table></div>
    <div class="card tblwrap"><table id="t-jobs"></table></div>
  </div>
  <div id="p-settings" style="display:none">
    <div class="pagehead"><div><h2>设置</h2><div class="sub" style="margin-bottom:0">保存立即生效</div></div></div>
    <div class="card">
      <div class="grid">
        <div><label>续期提前天数（剩余 ≤N 天自动续）</label><input id="s-renew" type="number" min="1" max="89"></div>
        <div><label>DNS 传播等待（秒）</label><input id="s-wait" type="number" min="0" max="120"></div>
        <div><label>ACME 联系邮箱（可选）</label><input id="s-email" placeholder="admin@example.com"></div>
        <div><label>Webhook 通知（可选）</label><input id="s-hook" placeholder="https://..."></div>
      </div>
      <h3>免鉴权 IP 白名单</h3>
      <div style="display:grid;grid-template-columns:1fr 1fr;gap:16px;align-items:start">
        <div>
          <label>规则编辑（每行一条：域名,域名 - IP，点「保存设置」时解析）</label>
          <textarea id="s-rule" style="min-height:130px" placeholder="example.com,*.foo.com - 1.2.3.4,10.0.0.0/24,2001:db8::/32&#10;* - 8.8.8.8"></textarea>
        </div>
        <div>
          <label>当前生效规则（只读，可复制到左侧修改）</label>
          <pre class="code" id="rule-view" style="min-height:130px;max-height:260px"></pre>
        </div>
      </div>
      <p id="rule-msg" class="mut" style="margin-top:10px"></p>
      <p class="mut">格式：域名列表 或 *  -  IP 列表（两边都逗号分隔）。域名支持 *. 通配，「*」= 免 Token 拉所有已登记域名；IP 每项可为精确 IP 或 IP/掩码（如 10.0.0.0/24，v4≤32、v6≤128 位，v6 不支持 ::ffff:1.2.3.4 内嵌写法）。命中即免 Token 拉取；只管免 Token 通道，其余一律走 Token。规则无效时其余设置照常保存，规则维持原值。</p>
      <h3>TOTP 登录二次验证</h3>
      <div class="row" style="flex-wrap:nowrap">
        <input id="s-totp" style="flex:1;min-width:0;font-family:ui-monospace,Consolas,monospace" placeholder="base32 密钥，留空=仅密码登录；清空后保存=关闭二验">
        <button id="btn-totp-gen" class="ghost">生成随机密钥</button>
      </div>
      <div class="row" style="margin-top:8px"><span id="s-otpauth" class="mut" style="font-family:ui-monospace,monospace;font-size:11px;word-break:break-all"></span>
        <button id="btn-totp-copy" class="sm ghost" style="display:none">复制 URI</button></div>
      <p class="mut">把 URI 或密钥录进验证器 App（NodeWarden/Bitwarden/Aegis 等，SHA1/6位/30秒），登录时输 6 位动态码。密钥改动要保存设置后才生效。</p>
      <h3>通行密钥（WebAuthn）</h3>
      <div class="row"><span id="pk-status" class="mut"></span>
        <button id="btn-pk-reg">注册通行密钥</button>
        <button id="btn-pk-del" class="danger" style="display:none">删除</button></div>
      <p class="mut">浏览器扩展（Bitwarden/KeePassXC）或 Windows Hello 均可，注册后登录页可免密码直接过指纹/PIN。注册/删除各 1 次 KV 写，登录 0 写。</p>
      <div class="row" style="margin-top:18px"><button id="btn-save">保存设置</button>
        <span class="mut">PULL_TOKEN 在 Worker Secret 中配置</span></div>
    </div>
    <div class="card">
      <h3 style="margin-top:0">API 使用方法</h3>
      <pre class="code" id="api-help"></pre>
      <div class="row" style="margin-top:12px"><button class="sm ghost" id="btn-copy-api">复制</button>
        <span class="mut">PULL_TOKEN 只放在服务端脚本/环境变量，不要写进前端代码或提交到仓库</span></div>
    </div>
  </div>
  </div>
</div>
<div id="mask"><div id="modal"></div></div>
<div id="msg"></div>
<script>
const $=s=>document.querySelector(s), esc=s=>String(s??'').replace(/[&<>"']/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
// 主题：auto 跟随系统 / dark 强制深 / light 强制浅，localStorage 记忆；按钮纯图标，hover 看标题
let theme=localStorage.getItem('theme')||'auto';
function applyTheme(){document.documentElement.dataset.theme=theme;
  const t=theme==='auto'?'跟随系统':theme==='dark'?'深色':'浅色';
  $('#btn-theme').title='主题：'+t+'（点击切换）';
  $('#ic-auto').style.display=theme==='auto'?'':'none';
  $('#ic-moon').style.display=theme==='dark'?'':'none';
  $('#ic-sun').style.display=theme==='light'?'':'none'}
applyTheme();
$('#btn-theme').onclick=()=>{theme=theme==='auto'?'dark':theme==='dark'?'light':'auto';
  localStorage.setItem('theme',theme);applyTheme()};
let S=null, sortKey='domain', sortDir=1, pollT=null;
function toast(t){const e=$('#msg');e.textContent=t;e.style.display='block';clearTimeout(e._t);e._t=setTimeout(()=>e.style.display='none',4200)}
async function api(p,o={}){const r=await fetch('/api'+p,{headers:{'Content-Type':'application/json',...o.headers},...o});
  if(r.status===401){showLogin();throw new Error('登录已过期')}
  const d=await r.json().catch(()=>({}));if(!r.ok)throw new Error(d.error||'HTTP '+r.status);return d}
function showLogin(){$('#app').style.display='none';$('#side').style.display='none';$('#login').style.display='flex';clearTimeout(pollT);
  fetch('/api/webauthn/login-options',{method:'POST'}).then(r=>{$('#btn-passkey').style.display=r.ok?'':'none'}).catch(()=>{})}
function showApp(){$('#login').style.display='none';$('#side').style.display='flex';$('#app').style.display='block'}
async function load(){S=await api('/state');render()}
// 队列签发中 / 推送进行中 → 每 4 秒轮询刷新；全部结束自动停（0 额度浪费）
function poll(){clearTimeout(pollT);
  const busy=S&&(S.certs.some(c=>c.status==='pending')||(S.jobs||[]).some(j=>j.status==='dispatched'||j.status==='running'));
  if(busy)pollT=setTimeout(async()=>{try{await load()}catch(e){}},4000)}
const VIEWS=['certs','dns','push','logs','settings']; // 新增页面只需在此登记并加 #p-<id> 块
function page(p){document.querySelectorAll('.nav[data-p]').forEach(n=>n.classList.toggle('on',n.dataset.p===p));
  VIEWS.forEach(x=>$('#p-'+x).style.display=x===p?'block':'none');
  try{localStorage.setItem('pg',p)}catch(e){}}
document.querySelectorAll('.nav[data-p]').forEach(n=>n.onclick=()=>page(n.dataset.p));
$('#btn-login').onclick=async()=>{try{await api('/login',{method:'POST',body:JSON.stringify({password:$('#pwd').value,totp:$('#totp').value.trim()})});
  $('#pwd').value='';$('#totp').value='';$('#totp').style.display='none';showApp();await load()}
  catch(e){if(e.message==='totp_required'){$('#totp').style.display='';$('#totp').focus();toast('已启用动态码验证，请输入验证器 6 位码')}
  else if(e.message==='invalid_totp')toast('动态码错误或已过期')
  else toast('登录失败: '+e.message)}};
$('#pwd').onkeydown=e=>{if(e.key==='Enter')$('#btn-login').click()};
$('#totp').onkeydown=e=>{if(e.key==='Enter')$('#btn-login').click()};
$('#btn-logout').onclick=async()=>{await api('/logout',{method:'POST'});showLogin()};
$('#q').oninput=()=>renderCerts();
$('#btn-add-cert').onclick=()=>{if(!S.dnsAccounts.length)return toast('请先在「DNS 凭证」添加账号');
  const PN={};(S.platforms||[]).forEach(p=>PN[p.id]=p.label);
  modal('<h3>添加证书</h3><label>域名（example.com 或 *.example.com）</label><input id="m-d" style="width:100%;margin-bottom:14px">'+
  '<label>DNS 账号</label><select id="m-a" style="width:100%;margin-bottom:18px">'+
  S.dnsAccounts.map(a=>'<option value="'+esc(a.id)+'">'+esc(a.name)+'（'+esc(PN[a.platform]||a.platform)+'）</option>').join('')+
  '</select><div class="row" style="justify-content:flex-end"><button class="ghost" onclick="closeModal()">取消</button>'+
  '<button id="m-ok">登记并签发</button></div>');
  $('#m-ok').onclick=async()=>{try{await api('/certs',{method:'POST',body:JSON.stringify({domain:$('#m-d').value.trim(),dnsAccountId:$('#m-a').value})});
    closeModal();toast('已登记并入队');await load()}catch(e){toast(e.message)}}};
$('#btn-add-dns').onclick=()=>{const opts=(S.platforms||[]).map(p=>'<option value="'+esc(p.id)+'">'+esc(p.label)+'</option>').join('');
  if(!opts)return toast('无可用平台');
  modal('<h3>添加 DNS 账号</h3><div class="grid" style="margin-bottom:12px">'+
  '<div><label>平台</label><select id="m-p" style="width:100%" onchange="pfChange()">'+opts+'</select></div>'+
  '<div><label>名称 / 备注</label><input id="m-n" style="width:100%" placeholder="主账号"></div></div>'+
  '<label>API Token</label><input id="m-t" type="password" style="width:100%;margin-bottom:14px">'+
  '<div id="m-hint" class="mut" style="margin:-4px 0 16px"></div>'+
  '<div class="row" style="justify-content:flex-end"><button class="ghost" onclick="closeModal()">取消</button><button id="m-ok">添加</button></div>');
  const P={};(S.platforms||[]).forEach(p=>P[p.id]=p);
  window.pfChange=()=>{$('#m-hint').textContent=P[$('#m-p').value]?.hint||''};
  window.pfChange();
  $('#m-ok').onclick=async()=>{
    try{await api('/dns',{method:'POST',body:JSON.stringify({platform:$('#m-p').value,name:$('#m-n').value.trim(),token:$('#m-t').value})});
    closeModal();toast('已添加');await load()}catch(e){toast(e.message)}}};
// 二级操作菜单：fixed 定位（不受表格 overflow 裁剪、不出滚动条），底部空间不够自动向上弹
function closeMenus(){document.querySelectorAll('.ops.show').forEach(x=>{x.classList.remove('show');x.style.cssText=''})}
document.addEventListener('click',e=>{
  const btn=e.target.closest('.ops-btn');
  if(btn){const m=btn.parentElement.querySelector('.ops'),wasOpen=m.classList.contains('show');
    closeMenus();
    if(!wasOpen){m.classList.add('show');
      const r=btn.getBoundingClientRect(),h=m.offsetHeight;
      m.style.cssText='position:fixed;right:'+Math.max(8,innerWidth-r.right)+'px;top:'+(r.bottom+6+h>innerHeight?r.top-h-6:r.bottom+6)+'px'}
    return}
  if(e.target.closest('.ops button[data-act]')){closeMenus();return}
  if(!e.target.closest('.ops'))closeMenus()});
function modal(html,small){const m=$('#modal');m.innerHTML=html;m.classList.toggle('small',!!small);$('#mask').classList.add('show')}
window.closeModal=()=>{$('#mask').classList.remove('show');$('#modal').classList.remove('small')};
function confirmModal(title,text,onok){modal('<h3>'+esc(title)+'</h3><p class="mut" style="margin-bottom:18px;white-space:normal">'+esc(text)+'</p>'+
  '<div class="row" style="justify-content:flex-end"><button type="button" class="ghost" onclick="closeModal()">取消</button>'+
  '<button type="button" class="soliderr" id="m-del">确认删除</button></div>',true);
  $('#m-del').onclick=async()=>{await onok();closeModal()}}
$('#mask').onclick=e=>{if(e.target.id==='mask')closeModal()};
function days(iso){return Math.floor((Date.parse(iso)-Date.now())/86400000)}
function stBadge(s){return s==='active'?'<span class="badge ok">已签发</span>':s==='error'?'<span class="badge err">失败</span>':'<span class="badge blue">排队中</span>'}
function sorted(list){return [...list].sort((a,b)=>{
  if(sortKey==='notAfter'){if(!a.notAfter)return 1;if(!b.notAfter)return -1}
  const x=sortKey==='notAfter'?Date.parse(a.notAfter||0):String(a[sortKey]||'').toLowerCase();
  const y=sortKey==='notAfter'?Date.parse(b.notAfter||0):String(b[sortKey]||'').toLowerCase();
  return x<y?-sortDir:x>y?sortDir:0})}
function th(k,label){return '<th data-k="'+k+'">'+label+(sortKey===k?'<span class="arw"> '+(sortDir>0?'↑':'↓')+'</span>':'')+'</th>'}
function renderCerts(){const q=$('#q').value.trim().toLowerCase();
  const list=sorted(S.certs.filter(c=>!q||c.domain.includes(q)));
  $('#rbd').textContent=S.settings.renewBeforeDays;
  $('#t-cert').innerHTML='<thead><tr>'+th('domain','域名')+th('status','状态')+th('notAfter','到期时间')+th('days','剩余')+'<th>操作</th></tr></thead><tbody>'+
    (list.length?list.map(c=>{const d=c.notAfter?days(c.notAfter):null;
      const tip=c.status==='error'&&c.err?' title="'+esc(c.err)+'"':'';
      return '<tr'+tip+'><td><code>'+esc(c.domain)+'</code></td><td>'+stBadge(c.status)+
      '</td><td>'+(c.notAfter?esc(c.notAfter.slice(0,10)):'—')+'</td><td>'+
      (d===null?'—':'<span class="badge '+(d<=30?'warn':'ok')+'">'+d+' 天</span>')+'</td>'+
      '<td><div class="row"><button type="button" class="sm ghost" data-act="info" data-d="'+esc(c.domain)+'">详情</button>'+
      '<div class="menu-wrap"><button type="button" class="sm ghost ops-btn">操作 ▾</button><div class="ops">'+
      '<button type="button" data-act="renew" data-d="'+esc(c.domain)+'">续期</button>'+
      '<button type="button" class="danger" data-act="del" data-d="'+esc(c.domain)+'">删除</button></div></div></div></td></tr>'}).join('')
    :'<tr><td colspan="5" class="empty">暂无证书，点右上角「+ 添加」登记</td></tr>')+'</tbody>'}
function renderDns(){const PN={};(S.platforms||[]).forEach(p=>PN[p.id]=p.label);$('#t-dns').innerHTML='<thead><tr><th>名称</th><th>平台</th><th>状态</th><th>验证时间</th><th>操作</th></tr></thead><tbody>'+
  (S.dnsAccounts.length?S.dnsAccounts.map(a=>{
    const b=a.status==='ok'?'<span class="badge ok">正常</span>':a.status==='fail'?'<span class="badge err">失败</span>':'<span class="badge">未验证</span>';
    return '<tr><td>'+esc(a.name)+'</td><td><span class="badge mint">'+esc(PN[a.platform]||a.platform)+'</span></td><td>'+b+'</td><td class="mut">'+(a.verifiedAtIso?esc(a.verifiedAtIso.slice(0,19).replace('T',' ')):'未验证')+'</td>'+
    '<td><div class="menu-wrap"><button type="button" class="sm ghost ops-btn">操作 ▾</button><div class="ops">'+
    '<button type="button" data-act="vdns" data-d="'+esc(a.id)+'">验证</button>'+
    '<button type="button" class="danger" data-act="ddns" data-d="'+esc(a.id)+'">删除</button></div></div></td></tr>'}).join('')
  :'<tr><td colspan="5" class="empty">暂无 DNS 账号，添加后才能登记证书</td></tr>')+'</tbody>'}
function renderLogs(){$('#t-log').innerHTML='<thead><tr><th style="width:150px">时间</th><th>域名</th><th>原因</th></tr></thead><tbody>'+
  (S.logs.length?S.logs.map(l=>'<tr><td class="mut">'+esc(l.t.slice(0,19).replace('T',' '))+'</td><td><code>'+esc(l.domain)+'</code></td><td style="white-space:normal">'+esc(l.msg)+'</td></tr>').join('')
  :'<tr><td colspan="3" class="empty">无失败记录</td></tr>')+'</tbody>'}
function renderPush(){
  const pub=$('#push-pub');
  if(S.pubSsh){pub.value=S.pubSsh;$('#btn-push-pub-copy').style.display=''}else{pub.value='';$('#btn-push-pub-copy').style.display='none'}
  $('#t-tgt').innerHTML='<thead><tr><th>主机</th><th>用户</th><th>证书</th><th>远程目录</th><th>自动</th><th>主机指纹</th><th>操作</th></tr></thead><tbody>'+
    (S.targets.length?S.targets.map(t=>'<tr><td><code>'+esc(t.host)+':'+t.port+'</code></td><td>'+esc(t.user)+
    '</td><td><code>'+esc(t.domain)+'</code></td><td class="mut">'+esc(t.remotePath)+'</td>'+
    '<td><button type="button" class="sm '+(t.autoPush?'':'ghost')+'" data-act="auto" data-on="'+(t.autoPush?0:1)+'" data-d="'+esc(t.id)+'" title="开启后证书更新时自动推送这台；手动推送不受影响">'+(t.autoPush?'自动开':'自动关')+'</button></td>'+
    '<td>'+(t.fingerprint?'<span class="badge ok" title="'+esc(t.fingerprint)+'">已登记</span>':'<span class="badge">待首次推送</span>')+'</td>'+
    '<td><div class="row"><button type="button" class="sm" data-act="run" data-d="'+esc(t.id)+'">推送</button>'+
    '<div class="menu-wrap"><button type="button" class="sm ghost ops-btn">操作 ▾</button><div class="ops">'+
    '<button type="button" data-act="trust" data-d="'+esc(t.id)+'">重置指纹</button>'+
    '<button type="button" class="danger" data-act="dtgt" data-d="'+esc(t.id)+'">删除</button></div></div></div></td></tr>').join('')
    :'<tr><td colspan="7" class="empty">暂无推送目标，点右上角「+ 添加目标」</td></tr>')+'</tbody>';
  const jb=s=>s==='done'?'<span class="badge ok">完成</span>':s==='failed'?'<span class="badge err">失败</span>':'<span class="badge blue">'+(s==='running'?'推送中':'已触发')+'</span>';
  $('#t-jobs').innerHTML='<thead><tr><th style="width:150px">时间</th><th>目标</th><th>证书</th><th>状态</th><th>详情</th></tr></thead><tbody>'+
    (S.jobs.length?S.jobs.map(j=>'<tr><td class="mut">'+esc(j.createdAtIso.slice(5,19).replace('T',' '))+'</td><td><code>'+esc(j.host)+'</code></td>'+
    '<td><code>'+esc(j.domain)+'</code></td><td>'+jb(j.status)+'</td><td class="mut" style="white-space:normal;max-width:280px">'+
    esc((j.status==='failed'&&j.error)||j.output||'—')+'</td></tr>').join('')
    :'<tr><td colspan="5" class="empty">暂无推送记录</td></tr>')+'</tbody>'}
$('#btn-push-keygen').onclick=async()=>{try{await api('/push/keygen',{method:'POST'});toast('已生成 SSH 密钥');await load()}catch(e){toast(e.message)}};
$('#btn-push-pub-copy').onclick=()=>{navigator.clipboard.writeText($('#push-pub').value);toast('已复制公钥')};
$('#btn-push-all').onclick=async()=>{const b=$('#btn-push-all');if(!S.targets.length)return toast('先添加推送目标');
  b.disabled=true;b.textContent='触发中…';
  try{const r=await api('/push/run',{method:'POST',body:JSON.stringify({ids:S.targets.map(t=>t.id)})});
    toast('已触发批量推送 '+r.count+' 台'+((r.skipped||[]).length?'（跳过 '+r.skipped.length+' 台：证书未签发或目标已失效）':''));await load()}
  catch(e){toast('推送失败: '+(e.detail||e.message))}
  b.disabled=false;b.textContent='全部推送'};
$('#btn-add-tgt').onclick=()=>{
  const active=S.certs.filter(c=>c.status==='active');
  if(!active.length)return toast('先签发一张证书再添加推送目标');
  modal('<h3>添加推送目标</h3><div class="grid" style="margin-bottom:12px">'+
  '<div><label>主机 / IP</label><input id="m-th" style="width:100%" placeholder="1.2.3.4"></div>'+
  '<div><label>SSH 端口</label><input id="m-tp" type="number" value="22" style="width:100%"></div>'+
  '<div><label>用户</label><input id="m-tu" style="width:100%" value="root"></div>'+
  '<div><label>证书</label><select id="m-td" style="width:100%">'+active.map(c=>'<option>'+esc(c.domain)+'</option>').join('')+'</select></div></div>'+
  '<label>远程目录（自动创建）</label><input id="m-tpath" style="width:100%;margin-bottom:14px" placeholder="/etc/nginx/certs">'+
  '<label>写完文件后执行的命令（可选，如 systemctl reload nginx）</label><input id="m-tcmd" style="width:100%;margin-bottom:14px">'+
  '<label style="display:flex;align-items:center;gap:8px;font-size:13px;color:var(--fg);margin-bottom:18px"><input type="checkbox" id="m-tauto" style="width:auto;margin:0"> 证书更新后自动推送（列表可随时开关）</label>'+
  '<div class="row" style="justify-content:flex-end"><button class="ghost" onclick="closeModal()">取消</button><button id="m-ok">添加</button></div>');
  $('#m-ok').onclick=async()=>{try{
    await api('/push/targets',{method:'POST',body:JSON.stringify({host:$('#m-th').value.trim(),port:Number($('#m-tp').value)||22,
      user:$('#m-tu').value.trim()||'root',domain:$('#m-td').value,remotePath:$('#m-tpath').value.trim(),reloadCmd:$('#m-tcmd').value.trim(),
      autoPush:$('#m-tauto').checked})});
    closeModal();toast('已添加目标');await load()}catch(e){toast(e.message)}}};
$('#t-tgt').onclick=async e=>{const b=e.target.closest('button[data-act]');if(!b)return;const act=b.dataset.act,id=b.dataset.d;
  if(act==='run'){b.disabled=true;b.textContent='推送中';try{await api('/push/run',{method:'POST',body:JSON.stringify({id})});
    toast('已触发推送');await load()}catch(err){b.disabled=false;b.textContent='推送';toast('推送失败: '+(err.detail||err.message))}}
  else if(act==='auto'){const on=b.dataset.on==='1';b.disabled=true;
    try{await api('/push/auto',{method:'POST',body:JSON.stringify({id,on})});await load()}catch(err){b.disabled=false;toast(err.message)}}
  else if(act==='trust'){await api('/push/trust?id='+encodeURIComponent(id),{method:'POST'});toast('已重置，下次推送重新记录指纹');await load()}
  else if(act==='dtgt'){confirmModal('删除推送目标','删除后不再向该机器推送证书（机器上已部署的文件不受影响）。',async()=>{
    await api('/push/targets?id='+encodeURIComponent(id),{method:'DELETE'});toast('已删除');await load()})}};
function renderApiHelp(){const h=location.origin;
  $('#api-help').textContent =
'# 白名单内 IP 的机器（免 Token）\\n'+
'curl "'+h+'/p/cert?domain=example.com"\\n\\n'+
'# 其他机器（Bearer Token = Worker Secret 中的 PULL_TOKEN）\\n'+
'curl -H "Authorization: Bearer <PULL_TOKEN>" "'+h+'/p/cert?domain=example.com"\\n\\n'+
'# 返回 JSON：{ domain, certPem, keyPem, notAfter, provider }\\n'+
'# certPem = 证书链(含中间证书)，keyPem = 私钥(PKCS#8)；带 If-None-Match 可走 304'}
// 免鉴权白名单：左编辑右展示。解析与服务端 parsePullRules 一致；保存时解析，有坏行则拒绝本次保存
// 行格式：域名,域名 或 *  -  IP,IP/掩码（逗号分隔多个；IP 为 v4/v6，可带掩码位数）
function validDom(d){return /^(\\*\\.)?(?:[a-z0-9\\u4e00-\\u9fa5](?:[a-z0-9\\u4e00-\\u9fa5-]*[a-z0-9\\u4e00-\\u9fa5])?\\.)+[a-z0-9\\u4e00-\\u9fa5-]*[a-z\\u4e00-\\u9fa5][a-z0-9\\u4e00-\\u9fa5-]{1,}$/.test(d)}
function parseIp(ip){if(ip.includes('.')){const p=ip.split('.');if(p.length!==4)return null;
  let n=0n;for(const x of p){if(!/^\\d{1,3}$/.test(x)||+x>255)return null;n=(n<<8n)+BigInt(+x)}return{v:4,n}}
  const parts=ip.toLowerCase().split('::');if(parts.length>2)return null;
  const head=parts[0]?parts[0].split(':'):[],tail=parts.length===2&&parts[1]?parts[1].split(':'):[];
  const fill=8-head.length-tail.length;if(fill<0||(parts.length===1&&fill!==0))return null;
  const gs=[...head,...Array(fill).fill('0'),...tail];
  if(gs.some(g=>!/^[0-9a-f]{1,4}$/.test(g)))return null;
  let n=0n;for(const g of gs)n=(n<<16n)+BigInt(parseInt(g,16));return{v:6,n}}
function validIpEntry(s){const i=s.indexOf('/'),base=i===-1?s:s.slice(0,i),b=i===-1?undefined:s.slice(i+1);
  const p=parseIp(base);if(!p)return false;if(b===undefined)return true;
  if(!/^\\d{1,3}$/.test(b))return false;const n=+b;return n>=0&&n<=(p.v===4?32:128)}
function parseRule(line){const m=line.trim().match(/^(.+?)\\s*-\\s*([0-9a-fA-F:./,]+)$/);
  if(!m)return{err:'格式应为「域名,域名 或 * - IP,IP/掩码」'};
  const left=m[1].trim().toLowerCase(),doms=[],bad=[];
  if(left!=='*')left.split(',').forEach(s=>{if(!s.trim())return;validDom(s.trim())?doms.push(s.trim()):bad.push(s.trim())});
  if(bad.length)return{err:'域名格式无效: '+bad.join(', ')};
  if(left!=='*'&&!doms.length)return{err:'缺少有效域名'};
  const ips=[],badIp=[];
  m[2].split(',').forEach(s=>{if(!s.trim())return;validIpEntry(s.trim())?ips.push(s.trim()):badIp.push(s.trim())});
  if(badIp.length)return{err:'IP/掩码无效: '+badIp.join(', ')};
  if(!ips.length)return{err:'缺少有效 IP'};
  return{domains:left==='*'?['*']:doms,ips}}
// 右栏：始终展示当前生效规则（S.settings），格式与左侧输入一致，可直接复制回左侧改
function renderActiveRules(){const list=S.settings.allowedDomains||[];
  $('#rule-view').textContent=list.length?list.map(l=>{const p=parseRule(l);
    return p.domains?p.domains.join(',')+' - '+p.ips.join(','):l}).join('\\n'):'（无生效规则）'}
function render(){renderCerts();renderDns();renderLogs();renderPush();renderApiHelp();renderPasskey();
  $('#s-renew').value=S.settings.renewBeforeDays;$('#s-wait').value=S.settings.dnsPropagationSeconds;
  $('#s-email').value=S.settings.acmeContactEmail||'';$('#s-hook').value=S.settings.webhook||'';
  $('#s-totp').value=S.settings.totpSecret||'';updateOtpauth();
  $('#s-rule').value=(S.settings.allowedDomains||[]).join('\\n');renderActiveRules();
  $('#rule-msg').textContent='';$('#rule-msg').style.color='';
  page(localStorage.getItem('pg')||'certs');poll()}
$('#btn-copy-api').onclick=()=>{navigator.clipboard.writeText($('#api-help').textContent);toast('已复制')};
// TOTP 设置：密钥录入/生成 + otpauth URI 展示
function otpauthUri(sec){return 'otpauth://totp/'+encodeURIComponent('Etool:admin')+'?'+new URLSearchParams({secret:sec,issuer:'Etool',algorithm:'SHA1',digits:'6',period:'30'}).toString()}
function updateOtpauth(){const v=$('#s-totp').value.trim(),ou=$('#s-otpauth'),cp=$('#btn-totp-copy');
  if(v){ou.textContent=otpauthUri(v);cp.style.display=''}else{ou.textContent='';cp.style.display='none'}}
$('#btn-totp-copy').onclick=()=>{navigator.clipboard.writeText(otpauthUri($('#s-totp').value.trim()));toast('已复制')};
$('#btn-totp-gen').onclick=()=>{const B='ABCDEFGHIJKLMNOPQRSTUVWXYZ234567',raw=new Uint8Array(20);crypto.getRandomValues(raw);
  let v=0,bits=0,out='';for(const x of raw){v=(v<<8)|x;bits+=8;while(bits>=5){out+=B[(v>>>(bits-5))&31];bits-=5}}if(bits>0)out+=B[(v<<(5-bits))&31];
  $('#s-totp').value=out;updateOtpauth()};
$('#s-totp').oninput=updateOtpauth;
// 通行密钥（WebAuthn）：b64url ↔ ArrayBuffer
const b64u=b=>{let s='';const u=new Uint8Array(b);for(let i=0;i<u.length;i++)s+=String.fromCharCode(u[i]);return btoa(s).replace(/\\+/g,'-').replace(/\\//g,'_').replace(/=+$/,'')};
const u64u=s=>{s=s.replace(/-/g,'+').replace(/_/g,'/');while(s.length%4)s+='=';return Uint8Array.from(atob(s),c=>c.charCodeAt(0)).buffer};
function renderPasskey(){$('#pk-status').textContent=S.webauthn?'已注册 1 个通行密钥':'未注册';
  $('#btn-pk-del').style.display=S.webauthn?'':'none'}
$('#btn-pk-reg').onclick=async()=>{try{
  const opts=await api('/webauthn/register-options');
  const cred=await navigator.credentials.create({publicKey:{
    challenge:u64u(opts.challenge),rp:{id:opts.rp.id,name:opts.rp.name},
    user:{id:new TextEncoder().encode('admin'),name:'admin',displayName:'Etool 管理员'},
    pubKeyCredParams:[{type:'public-key',alg:-7},{type:'public-key',alg:-257}],
    authenticatorSelection:{userVerification:'preferred',residentKey:'preferred'},
    attestation:'none',timeout:60000}});
  await api('/webauthn',{method:'POST',body:JSON.stringify({token:opts.token,id:cred.id,
    response:{clientDataJSON:b64u(cred.response.clientDataJSON),attestationObject:b64u(cred.response.attestationObject)}})});
  toast('通行密钥已注册');await load()}catch(e){toast('注册失败: '+(e.detail||e.message))}};
$('#btn-pk-del').onclick=()=>confirmModal('删除通行密钥','删除后登录只能用密码'+(S.settings.totpSecret?' + 动态码':'')+'，确认？',async()=>{
  await api('/webauthn',{method:'DELETE'});toast('已删除');await load()});
$('#btn-passkey').onclick=async()=>{try{
  const opts=await fetch('/api/webauthn/login-options',{method:'POST'}).then(r=>r.json());
  if(opts.error)throw new Error(opts.error);
  const cred=await navigator.credentials.get({publicKey:{challenge:u64u(opts.challenge),rpId:opts.rpId,
    allowCredentials:[{type:'public-key',id:u64u(opts.allowCredentials[0])}],userVerification:'preferred',timeout:60000}});
  const r=cred.response;
  const res=await fetch('/api/webauthn/login',{method:'POST',headers:{'Content-Type':'application/json'},
    body:JSON.stringify({token:opts.token,id:cred.id,response:{clientDataJSON:b64u(r.clientDataJSON),
    authenticatorData:b64u(r.authenticatorData),signature:b64u(r.signature)}})});
  const d=await res.json().catch(()=>({}));
  if(!res.ok)throw new Error(d.detail||d.error||'HTTP '+res.status);
  showApp();await load()}catch(e){toast('通行密钥登录失败: '+(e.detail||e.message))}};
$('#t-cert').onclick=async e=>{const thEl=e.target.closest('th[data-k]');
  if(thEl){const k=thEl.dataset.k==='days'?'notAfter':thEl.dataset.k;
    if(sortKey===k)sortDir*=-1;else{sortKey=k;sortDir=1}return renderCerts()}
  const b=e.target.closest('button[data-act]');if(!b)return;const act=b.dataset.act,d=b.dataset.d;
  if(act==='info'){const c=await api('/cert?domain='+encodeURIComponent(d));
    const leaf=()=>{const m=c.certPem.match(/-----BEGIN CERTIFICATE-----[\\s\\S]*?-----END CERTIFICATE-----/);return m?m[0]:c.certPem};
    const bundle=()=>c.bundlePem||(c.certPem+'\\n'+c.keyPem);
    // 文本格式（PEM 类）可复制；二进制（DER/PFX）只能下载
    const FMT=[['fullchain','PEM 证书链','Nginx / Caddy / Apache / Traefik',1],
      ['bundle','PEM 证书链 + 私钥','合并 PEM，整文件直接用',1],
      ['cert','PEM 仅证书','不含中间证书',1],
      ['key','PEM 私钥','PKCS#8，注意保密',1],
      ['der','DER 二进制（.cer）','Windows / Java 用，二进制不可复制',0],
      ['pfx','PFX 打包（IIS / Windows）','导入密码为域名只留字母数字（aaa.com 的密码是 aaacom）',0]];
    const rows=c.status==='active'?'<h3 style="margin-top:6px">复制 / 下载</h3>'+FMT.map(f=>
      '<div class="fmt"><div class="fn"><b>'+f[1]+'</b><span>'+f[2]+'</span></div>'+
      (f[3]?'<button class="sm ghost" data-cp="'+f[0]+'">复制</button>':'')+
      '<button class="sm" data-dl="'+f[0]+'">下载</button></div>').join(''):'';
    modal('<h3>'+esc(c.domain)+'</h3><div class="kv"><b>状态</b>'+stBadge(c.status)+
    '<b>CA</b>'+esc(c.provider||'—')+'<b>到期</b>'+(c.notAfterIso?esc(c.notAfterIso.slice(0,19).replace('T',' ')):'—')+
    (c.fingerprint?'<b>SHA-256</b><span style="word-break:break-all;font-family:monospace;font-size:11px">'+esc(c.fingerprint)+'</span>':'')+
    (c.lastError?'<b>失败原因</b><span style="color:var(--err)">'+esc(c.lastError)+'</span>':'')+'</div>'+rows+
    '<div class="row" style="justify-content:flex-end;margin-top:18px"><button class="ghost" onclick="closeModal()">关闭</button></div>');
    document.querySelectorAll('#modal [data-cp]').forEach(x=>x.onclick=()=>{const f=x.dataset.cp;
      navigator.clipboard.writeText(f==='key'?c.keyPem:f==='cert'?leaf():f==='bundle'?bundle():c.certPem);toast('已复制')});
    document.querySelectorAll('#modal [data-dl]').forEach(x=>x.onclick=()=>{location.href='/api/cert/download?domain='+encodeURIComponent(d)+'&fmt='+x.dataset.dl})}
  else if(act==='renew'){b.disabled=true;await api('/issue',{method:'POST',body:JSON.stringify({domain:d})});toast('已入队: '+d);await load()}
  else if(act==='del'){confirmModal('删除证书','将从登记表删除 '+d+'（KV 里的证书记录一并清除，已部署到你服务器上的证书不受影响）。',async()=>{
    await api('/cert?domain='+encodeURIComponent(d),{method:'DELETE'});toast('已删除');await load()})}};
$('#t-dns').onclick=async e=>{const b=e.target.closest('button[data-act]');if(!b)return;const act=b.dataset.act,id=b.dataset.d;
  if(act==='vdns'){b.disabled=true;b.textContent='验证中';try{const r=await api('/dns/verify',{method:'POST',body:JSON.stringify({id})});
    toast(r.ok?'验证通过':'验证失败: '+r.detail);await load()}catch(e){toast(e.message);await load()}}
  else if(act==='ddns'){confirmModal('删除 DNS 账号','使用该账号的证书将无法续签，确认删除？',async()=>{
    await api('/dns?id='+encodeURIComponent(id),{method:'DELETE'});toast('已删除');await load()})}};
$('#btn-save').onclick=async()=>{const lines=$('#s-rule').value.split('\\n').map(s=>s.trim()).filter(Boolean);
  const ok=[],bad=[];
  lines.forEach((l,i)=>{const p=parseRule(l);
    if(p.err)bad.push('第'+(i+1)+'行：'+p.err);else ok.push(p.domains.join(',')+' - '+p.ips.join(','))});
  // 规则全对→全部保存；有坏行→其余设置照常保存，规则保持当前生效值不动
  const body={renewBeforeDays:Number($('#s-renew').value)||30,
  dnsPropagationSeconds:Number($('#s-wait').value)||0,acmeContactEmail:$('#s-email').value.trim(),
  allowedDomains:bad.length?(S.settings.allowedDomains||[]):ok,webhook:$('#s-hook').value.trim(),
  totpSecret:$('#s-totp').value.trim()};
  try{await api('/settings',{method:'POST',body:JSON.stringify(body)});await load();
    if(bad.length){$('#rule-msg').textContent='规则未保存，无法识别的行：'+bad.join('；');$('#rule-msg').style.color='var(--err)';
      toast('其余设置已保存；规则有 '+bad.length+' 行无效，维持原规则')}
    else toast('已保存')}
  catch(e){toast(e.message)}};
(async()=>{try{S=await api('/state');showApp();render()}catch(e){showLogin()}})();
</script></body></html>`;
}
