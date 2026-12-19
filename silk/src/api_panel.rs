//! Embedded single-page API panel (overview / connections / logs tabs).
//! Kept as a Rust source constant instead of `include_str!` so the HTML
//! ships inside the crate's own module tree.

/// The full panel page, served verbatim at `/`.
pub const PANEL_HTML: &str = r#"
<!doctype html>
<html lang="zh">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>silk</title>
<style>
:root{--bg:#111;--card:#1c1c1e;--card2:#2c2c2e;--bd:#48484a;--fg:#eee;--mut:#98989d;--ok:#30d158;--warn:#ff453a;--acc:#0a84ff}
*{box-sizing:border-box}
body{font-family:system-ui,-apple-system,sans-serif;background:var(--bg);color:var(--fg);margin:0;font-size:14px}
header{display:flex;align-items:center;gap:10px;padding:12px 16px;border-bottom:1px solid var(--bd)}
header .dot{width:9px;height:9px;border-radius:50%;background:var(--ok)}
header .dot.bad{background:var(--warn)}
header h1{font-size:16px;margin:0;font-weight:600}
header .bind{color:var(--mut);font-size:12px;margin-left:auto}
nav{display:flex;gap:8px;padding:10px 16px}
nav button{background:var(--card);border:1px solid var(--bd);color:var(--mut);border-radius:8px;padding:6px 18px;font-size:14px;cursor:pointer}
nav button.on{color:var(--fg);border-color:var(--acc);background:#0a84ff22}
main{padding:0 16px 24px}
.page{display:none}.page.on{display:block}
.grid{display:grid;gap:10px;grid-template-columns:repeat(auto-fit,minmax(240px,1fr));margin-top:8px}
.card{background:var(--card);border:1px solid var(--bd);border-radius:10px;padding:12px 14px}
.card h3{margin:0 0 8px;font-size:12px;color:var(--mut);font-weight:500}
.kv{display:flex;justify-content:space-between;padding:2px 0;font-size:13px}
.kv b{font-weight:500;font-variant-numeric:tabular-nums}
.bar{height:8px;border-radius:4px;background:var(--card2);margin-top:6px}
.bar i{display:block;height:100%;border-radius:4px;background:var(--acc)}
table{width:100%;border-collapse:collapse;background:var(--card);border:1px solid var(--bd);border-radius:10px;overflow:hidden;margin-top:8px}
th{font-size:11px;color:var(--mut);text-align:left;padding:8px 10px;border-bottom:1px solid var(--bd);font-weight:500}
td{padding:6px 10px;border-bottom:1px solid #2a2a2c;font-size:13px;font-variant-numeric:tabular-nums;white-space:nowrap}
tr:last-child td{border-bottom:none}
.node{font-weight:600}.n-direct{color:var(--mut);font-weight:400}.n-block{color:var(--warn)}.n-proxy{color:var(--acc)}
.host{color:var(--fg);max-width:220px;overflow:hidden;text-overflow:ellipsis}.host-none{color:var(--mut)}
.fbar{display:flex;gap:6px;margin:8px 0 0}
.fbar button{background:var(--card);border:1px solid var(--bd);color:var(--mut);border-radius:6px;padding:4px 12px;font-size:12px;cursor:pointer}
.fbar button.on{color:var(--fg);border-color:var(--acc)}
#log{background:var(--card);border:1px solid var(--bd);border-radius:10px;padding:10px 12px;margin-top:8px;font:12px ui-monospace,Menlo,monospace;height:60vh;overflow-y:auto;white-space:pre-wrap;word-break:break-all}
#log .l{padding:1px 0;color:var(--fg)}#log .muted{color:var(--mut)}
.err{color:var(--warn);font-size:12px;padding:6px 0;min-height:1.2em}
.grp{margin-top:10px}
.grp h3{display:flex;justify-content:space-between;align-items:baseline;font-size:14px;color:var(--fg);font-weight:600}
.grp h3 small{color:var(--mut);font-weight:400;font-size:12px}
.opts{display:flex;flex-wrap:wrap;gap:8px}
.opts button{background:var(--card2);border:1px solid var(--bd);color:var(--fg);border-radius:8px;padding:8px 16px;font-size:13px;cursor:pointer;min-width:84px}
.opts button:hover{border-color:var(--acc)}
.opts button.on{border-color:var(--acc);background:#0a84ff33;color:#fff;font-weight:600}
.opts button.o-direct{color:var(--ok)}.opts button.o-block{color:var(--warn)}
.opts button:disabled{opacity:.6;cursor:wait}
.hint{color:var(--mut);font-size:12px;margin-top:8px}
</style>
</head>
<body>
<header><span class="dot" id="dot"></span><h1>silk</h1><span class="bind" id="bind"></span></header>
<nav>
  <button data-p="overview" class="on">总览</button>
  <button data-p="connections">连接</button>
  <button data-p="groups">策略组</button>
  <button data-p="logs">日志</button>
</nav>
<main>
  <div class="page on" id="p-overview">
    <div class="grid">
      <div class="card"><h3>数据面</h3><div id="dp"></div></div>
      <div class="card"><h3>计数</h3><div id="cnt"></div></div>
      <div class="card"><h3>DNS</h3><div id="dns"></div></div>
    </div>
    <div class="card" style="margin-top:10px"><h3>节点流量</h3><div id="nodes"></div></div>
  </div>
  <div class="page" id="p-connections">
    <div class="fbar" id="connFilter">
      <button data-f="all" class="on">全部</button>
      <button data-f="proxy">代理</button>
      <button data-f="direct">直连</button>
      <button data-f="block">阻断</button>
    </div>
    <table><thead><tr><th>源</th><th>目的</th><th>域名</th><th>节点</th><th>协议</th><th>状态</th><th>存活</th></tr></thead>
    <tbody id="connBody"></tbody></table>
    <div class="err" id="connErr"></div>
  </div>
  <div class="page" id="p-groups">
    <div id="groupList"></div>
    <div class="err" id="groupErr"></div>
  </div>
  <div class="page" id="p-logs">
    <div id="log" class="muted">等待日志…</div>
  </div>
</main>
<script>
const $=s=>document.querySelector(s),esc=t=>t.replace(/[&<>]/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;'}[c]));
const fmt=n=>n>=1e9?(n/1e9).toFixed(2)+'G':n>=1e6?(n/1e6).toFixed(2)+'M':n>=1e3?(n/1e3).toFixed(1)+'k':''+n;
const age=s=>s>=86400?(s/86400|0)+'d':s>=3600?(s/3600|0)+'h':s>=60?(s/60|0)+'m':s+'s';
document.querySelectorAll('nav button').forEach(b=>b.onclick=()=>{
  document.querySelectorAll('nav button').forEach(x=>x.classList.remove('on'));
  document.querySelectorAll('.page').forEach(x=>x.classList.remove('on'));
  b.classList.add('on');$('#p-'+b.dataset.p).classList.add('on');});
let connFilter='all';
document.querySelectorAll('#connFilter button').forEach(b=>b.onclick=()=>{
  connFilter=b.dataset.f;
  document.querySelectorAll('#connFilter button').forEach(x=>x.classList.remove('on'));
  b.classList.add('on');});
async function j(url){const r=await fetch(url);if(r.status===401){location.reload();throw 0}
  if(!r.ok)throw new Error(await r.text());return r.json()}

async function pollOverview(){
  try{
    const d=await j('/api/overview');
    $('#dot').classList.remove('bad');
    $('#bind').textContent='总览 · 连接 · 策略组 · 日志';
    $('#dp').innerHTML=[['LAN',d.datapath.lan||'—'],['WAN',d.datapath.wan||'—'],
      ['mark',d.datapath.mark?'0x'+d.datapath.mark.toString(16):'—'],
      ['规则世代',d.datapath.generation],['兜底(final)',d.datapath.final]]
      .map(([k,v])=>`<div class="kv"><span>${k}</span><b>${esc(''+v)}</b></div>`).join('');
    const c=d.counters;
    $('#cnt').innerHTML=[['直连',c.direct_pkts,fmt(c.direct_bytes)+' B'],
      ['代理',c.proxy_pkts,fmt(c.proxy_bytes)+' B'],['回程',c.reply_pkts,fmt(c.reply_bytes)+' B'],
      ['阻断',c.block_pkts,''],['DNS(TCP/53)',c.dns_tcp_pkts,''],['流缓存命中',c.tcp_pinned,'']]
      .map(([k,p,b])=>`<div class="kv"><span>${k}</span><b>${fmt(p)} 包${b?' · '+b:''}</b></div>`).join('');
    const f=d.dns.fakeip;
    $('#dns').innerHTML=[['查询缓存',d.dns.cache+' 条'],['fake-IP',f.enabled?`${f.used} / ${fmt(f.capacity)}`:'关闭']]
      .map(([k,v])=>`<div class="kv"><span>${k}</span><b>${esc(''+v)}</b></div>`).join('')
      +`<div class="kv"><span>规则</span><b>v4 ${d.rules.cidr_v4} · v6 ${d.rules.cidr_v6} · 端口 ${d.rules.ports} · 域名 ${d.rules.domain}</b></div>`;
    const max=Math.max(1,...d.nodes.map(n=>n.tx_bytes));
    $('#nodes').innerHTML=d.nodes.length?d.nodes.map(n=>
      `<div class="kv"><span>${esc(n.name)}</span><b>↑${fmt(n.tx_bytes)} ↓${fmt(n.rx_bytes)}</b></div>
       <div class="bar"><i style="width:${Math.max(2,n.tx_bytes/max*100)}%"></i></div>`).join('')
      :'<div class="kv muted">暂无节点流量</div>';
  }catch(e){if(e!==0)$('#dot').classList.add('bad')}
}

async function pollConns(){
  try{
    const d=await j('/api/connections');
    const rows=d.connections.filter(c=>connFilter==='all'
      ||(connFilter==='proxy'&&c.verdict>=1&&c.verdict!==3)
      ||(connFilter==='direct'&&c.verdict===0)
      ||(connFilter==='block'&&c.verdict===2));
    $('#connErr').textContent=`共 ${d.connections.length} 条，显示 ${rows.length} 条`;
    $('#connBody').innerHTML=rows.slice(0,300).map(c=>{
      const cls=c.verdict===2?'n-block':c.verdict===0?'n-direct':'n-proxy';
      const host=c.host?`<td class="host" title="${esc(c.host)}">${esc(c.host)}</td>`:'<td class="host-none">—</td>';
      return `<tr><td>${c.src}:${c.sport}</td><td>${c.dst}:${c.dport}</td>${host}
        <td class="${cls}">${esc(c.node)}</td><td>${c.proto}</td>
        <td>${c.closing?'closing':'open'}</td><td>${age(c.age_s)}</td></tr>`;}).join('')
      ||'<tr><td colspan="7" style="color:var(--mut)">无连接</td></tr>';
  }catch(e){if(e!==0)$('#connErr').textContent='加载失败'}
}

let grpBusy=false;
async function pollGroups(){
  if(grpBusy)return;
  try{
    const d=await j('/api/groups');
    $('#groupErr').textContent='';
    $('#groupList').innerHTML=d.groups.length?d.groups.map(g=>
      `<div class="card grp"><h3><span>${esc(g.name)}</span><small>当前：${esc(g.selected)}</small></h3>
       <div class="opts">${g.outbounds.map(o=>
         `<button class="o-${esc(o)} ${o===g.selected?'on':''}" data-g="${encodeURIComponent(g.name)}" data-o="${encodeURIComponent(o)}">${esc(o)}</button>`).join('')}</div></div>`).join('')
      +'<div class="hint">切换立即生效，只影响之后新建的连接；已建立的连接保持原出站。</div>'
      :'<div class="card grp"><div class="kv" style="color:var(--mut)">未配置策略组（node 列表里加 type: group）</div></div>';
  }catch(e){if(e!==0)$('#groupErr').textContent='加载失败'}
}
$('#groupList').addEventListener('click',async ev=>{
  const b=ev.target.closest('button[data-g]');if(!b||b.classList.contains('on'))return;
  grpBusy=true;b.disabled=true;
  try{
    const r=await fetch('/api/groups/select',{method:'POST',headers:{'content-type':'application/json'},
      body:JSON.stringify({group:decodeURIComponent(b.dataset.g),outbound:decodeURIComponent(b.dataset.o)})});
    if(r.status===401){location.reload();return}
    if(!r.ok){const t=await r.json().catch(()=>({}));$('#groupErr').textContent='切换失败：'+(t.error||r.status)}
  }catch(e){$('#groupErr').textContent='切换失败'}
  grpBusy=false;pollGroups();
});

let logCursor=0,logInit=false;
async function pollLogs(){
  try{
    const d=await j('/api/logs?after='+logCursor);
    if(d.lines.length){
      logCursor=d.next;
      const el=$('#log');
      el.insertAdjacentHTML('beforeend',
        d.lines.map(l=>`<div class="l">${esc(l.line)}</div>`).join(''));
      if(!logInit){logInit=true;el.classList.remove('muted');
        el.innerHTML=el.innerHTML.replace('等待日志…','')}
      while(el.childNodes.length>800)el.removeChild(el.firstChild);
      el.scrollTop=el.scrollHeight;
    }
  }catch(e){}
}

pollOverview();setInterval(pollOverview,2000);
pollConns();setInterval(pollConns,2000);
pollGroups();setInterval(pollGroups,3000);
pollLogs();setInterval(pollLogs,1500);
</script>
</body>
</html>
"#;
