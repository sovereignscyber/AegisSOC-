"""V2 presentation layer: a standalone dark SOC UI (no inline scripts/styles)."""

HTML = r'''<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<meta name="color-scheme" content="light">
<title>AegisSOC V2 — Security Operations Center</title>
<link rel="stylesheet" href="/static/v2.css">
</head>
<body>
<div class="app">
  <aside class="side" id="side">
    <div class="brand">
      <div class="mark">A</div>
      <div><div class="brand-name">AEGIS<b>SOC</b></div><div class="brand-sub">SECURITY OPERATIONS CENTER · V2</div></div>
    </div>
    <nav id="nav"></nav>
    <div class="side-foot" id="sideFoot"></div>
  </aside>
  <div class="main">
    <header class="top">
      <div><h1 id="title">SOC Overview</h1><div class="sub" id="subtitle">Live evidence from authoritative AegisSOC stores</div></div>
      <div class="top-right">
        <span class="pill" id="clock"></span>
        <span class="pill" id="rolePill">—</span>
        <button class="btn ghost" id="langBtn" title="Switch language">العربية</button>
        <button class="btn ghost" id="refreshBtn" title="Refresh data">↻</button>
      </div>
    </header>
    <div class="view" id="view"><div class="loading">Loading…</div></div>
  </div>
</div>
<div class="toast" id="toast"></div>
<a class="bot-dock" id="botDock" href="#chat" title="Open AI SOC Assistant" aria-label="Open AI SOC Assistant"><span class="bot"><i class="bot-eye"></i><i class="bot-eye"></i></span></a>
<script src="/static/v2.js" defer></script>
</body>
</html>
'''

CSS = r'''
:root{--bg:#f4f7fb;--side:#eef2f8;--panel:#ffffff;--panel2:#f8fafc;--border:#cbd5e1;--text:#0f172a;--muted:#64748b;--accent:#0284c7;--violet:#6d28d9;--good:#059669;--warn:#b45309;--bad:#dc2626;--crit:#be123c}
*{box-sizing:border-box}
html,body{margin:0;height:100%;background:var(--bg);color:var(--text);font-family:Inter,Segoe UI,system-ui,-apple-system,sans-serif;font-size:13px;font-variant-numeric:tabular-nums}
body::before{content:"";position:fixed;inset:0;z-index:0;pointer-events:none;background:radial-gradient(ellipse 70% 50% at 12% -10%,rgba(76,194,255,.11),transparent 70%),radial-gradient(ellipse 60% 45% at 100% 0%,rgba(139,108,255,.10),transparent 70%),linear-gradient(rgba(76,194,255,.022) 1px,transparent 1px),linear-gradient(90deg,rgba(76,194,255,.022) 1px,transparent 1px);background-size:auto,auto,44px 44px,44px 44px;animation:ambient 24s linear infinite}
@keyframes ambient{from{background-position:0 0,0 0,0 0,0 0}to{background-position:0 0,0 0,44px 44px,44px 44px}}
a{color:var(--accent);text-decoration:none}
.app{display:flex;min-height:100vh;position:relative;z-index:1}
.side{width:246px;flex:0 0 246px;background:linear-gradient(180deg,#0d1424,#080d18);border-right:1px solid var(--border);display:flex;flex-direction:column;position:sticky;top:0;height:100vh}
.brand{display:flex;gap:11px;align-items:center;padding:18px 16px;border-bottom:1px solid var(--border)}
.mark{width:36px;height:36px;border-radius:10px;display:grid;place-items:center;font-weight:900;font-size:18px;color:#06101d;background:linear-gradient(135deg,var(--accent),var(--violet));box-shadow:0 0 22px rgba(76,194,255,.28);animation:markPulse 4s ease-in-out infinite}
@keyframes markPulse{50%{box-shadow:0 0 32px rgba(139,108,255,.45)}}
.brand-name{font-weight:800;letter-spacing:.14em;font-size:15px}.brand-name b{color:var(--accent)}
.brand-sub{font-size:8.5px;color:var(--muted);letter-spacing:.12em;margin-top:3px}
#nav{overflow:auto;padding:10px 8px;flex:1}
.nav-group{font-size:9px;letter-spacing:.18em;color:#5e7391;padding:14px 10px 6px;text-transform:uppercase}
.nav-item{display:flex;gap:10px;align-items:center;padding:9px 10px;border-radius:8px;color:var(--muted);cursor:pointer;border:1px solid transparent;margin-bottom:2px;font-size:12.5px;position:relative;transition:background .18s,color .18s,border-color .18s,transform .18s}
.nav-item:hover{background:#131d2f;color:var(--text);transform:translateX(2px)}
.nav-item.active{background:linear-gradient(90deg,rgba(76,194,255,.16),rgba(139,108,255,.08));border-color:rgba(76,194,255,.28);color:#eaf6ff;font-weight:700}
.nav-item.active::before{content:"";position:absolute;inset-inline-start:0;top:20%;bottom:20%;width:2px;border-radius:2px;background:linear-gradient(var(--accent),var(--violet));box-shadow:0 0 10px var(--accent)}
.nav-item .ic{width:19px;text-align:center;color:var(--accent);font-size:14px}
.nav-item .dot{margin-inline-start:auto;min-width:18px;text-align:center;border-radius:9px;background:#1b2943;color:var(--accent);font-size:9px;padding:2px 5px}
.side-foot{border-top:1px solid var(--border);padding:11px 14px;font-size:10px;color:var(--muted);line-height:1.6}
.main{flex:1;min-width:0}
.top{height:70px;padding:0 24px;display:flex;align-items:center;justify-content:space-between;border-bottom:1px solid var(--border);background:rgba(10,15,26,.82);position:sticky;top:0;z-index:5;backdrop-filter:blur(14px)}
.top::after{content:"";position:absolute;inset-inline:0;bottom:-1px;height:1px;background:linear-gradient(90deg,transparent,var(--accent),var(--violet),transparent);opacity:.65}
.top h1{margin:0;font-size:18px;letter-spacing:.01em}.top .sub{font-size:10.5px;color:var(--muted);margin-top:3px}
.top-right{display:flex;gap:8px;align-items:center;flex-wrap:wrap;justify-content:flex-end}
.pill{font-size:10px;padding:5px 9px;border:1px solid var(--border);border-radius:999px;color:var(--muted);background:#0d1525;white-space:nowrap}
#clock{font-family:ui-monospace,Consolas,monospace;letter-spacing:.03em}
.view{padding:20px 24px 48px;max-width:1600px}
.grid{display:grid;gap:14px}.g4{grid-template-columns:repeat(4,minmax(0,1fr))}.g3{grid-template-columns:repeat(3,minmax(0,1fr))}.g2{grid-template-columns:repeat(2,minmax(0,1fr))}
.panel{background:linear-gradient(180deg,var(--panel),var(--panel2));border:1px solid var(--border);border-radius:12px;padding:15px 16px;min-width:0;position:relative;transition:transform .2s,border-color .2s,box-shadow .2s}
.panel:hover{border-color:rgba(76,194,255,.32);box-shadow:0 8px 26px rgba(0,0,0,.3),inset 0 1px 0 rgba(255,255,255,.04);transform:translateY(-1px)}
.panel h3{margin:0 0 4px;font-size:12px;letter-spacing:.08em;text-transform:uppercase;color:#bcd0ea}
.panel .hint{color:var(--muted);font-size:10.5px;margin-bottom:12px}
.kpi{position:relative;overflow:hidden}.kpi .k-num{font-size:27px;font-weight:800;letter-spacing:-.02em;margin-top:6px;text-shadow:0 0 20px rgba(76,194,255,.22)}
.kpi .k-label{font-size:10px;color:var(--muted);text-transform:uppercase;letter-spacing:.12em}
.kpi .k-bar{position:absolute;bottom:0;left:0;height:3px;width:100%;box-shadow:0 0 12px rgba(76,194,255,.35)}
.kpi .k-bar::after{content:"";position:absolute;inset-inline-end:0;top:0;bottom:0;width:24px;background:linear-gradient(90deg,transparent,rgba(255,255,255,.55))}
.kpi.crit .k-num{color:var(--crit)}.kpi.high .k-num{color:var(--warn)}.kpi.good .k-num{color:var(--good)}.kpi.info .k-num{color:var(--accent)}
table{width:100%;border-collapse:collapse;font-size:11.5px}th{text-align:start;color:#6f85a6;font-size:9.5px;letter-spacing:.1em;text-transform:uppercase;padding:8px 7px;border-bottom:1px solid var(--border)}td{padding:8px 7px;border-bottom:1px solid rgba(30,43,66,.5);vertical-align:top}tr:hover td{background:rgba(76,194,255,.035);transition:background .15s}
th{position:sticky;top:0;z-index:1;background:linear-gradient(180deg,#111b2c,#0e1726)}
.mono{font-family:ui-monospace,Consolas,monospace;font-size:10.5px}.muted{color:var(--muted)}.small{font-size:10.5px}.ellip{max-width:320px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap}
.badge{display:inline-block;padding:2px 8px;border-radius:999px;font-size:9.5px;font-weight:800;letter-spacing:.05em;text-transform:uppercase;border:1px solid;box-shadow:0 0 10px rgba(76,194,255,.08)}
.b-critical{color:#ff8aa7;border-color:rgba(255,61,110,.4);background:rgba(255,61,110,.12)}.b-high{color:#ffd08a;border-color:rgba(255,176,32,.35);background:rgba(255,176,32,.1)}.b-medium{color:#9fd8ff;border-color:rgba(76,194,255,.32);background:rgba(76,194,255,.08)}.b-low{color:#8de7c8;border-color:rgba(34,211,166,.3);background:rgba(34,211,166,.08)}
.b-open,.b-in_review{color:#9fd8ff;border-color:rgba(76,194,255,.3);background:rgba(76,194,255,.08)}.b-approved,.b-closed,.b-resolved{color:#8de7c8;border-color:rgba(34,211,166,.3);background:rgba(34,211,166,.08)}.b-rejected{color:#ff8aa7;border-color:rgba(255,61,110,.35);background:rgba(255,61,110,.1)}
.btn{border:1px solid var(--border);background:#142039;color:var(--text);padding:7px 11px;border-radius:7px;cursor:pointer;font-size:11px;font-weight:700}
.btn:hover{border-color:var(--accent);color:#fff}.btn.primary{background:linear-gradient(135deg,#1a80b8,#6549d6);border-color:transparent;color:#fff}
.btn.good{background:rgba(34,211,166,.14);border-color:rgba(34,211,166,.4);color:#a9f4dc}.btn.danger{background:rgba(255,93,108,.12);border-color:rgba(255,93,108,.35);color:#ffb3bc}
.btn.warn{background:rgba(255,176,32,.12);border-color:rgba(255,176,32,.35);color:#ffd89b}.btn.ghost{background:transparent}.btn:disabled{opacity:.5;cursor:not-allowed}
input,select,textarea{background:#0a1120;border:1px solid var(--border);color:var(--text);border-radius:7px;padding:7px 9px;font-size:11.5px;font-family:inherit}
input:focus,select:focus,textarea:focus{outline:none;border-color:var(--accent)}
.toolbar{display:flex;gap:7px;flex-wrap:wrap;align-items:center;margin-bottom:12px}.toolbar input{flex:1;min-width:120px}
.row{display:flex;gap:8px;align-items:center;flex-wrap:wrap}
.err{color:#ffb3bc;background:rgba(255,93,108,.1);border:1px solid rgba(255,93,108,.3);padding:8px 10px;border-radius:7px;font-size:11px;margin:8px 0}
.loading,.empty{color:var(--muted);padding:18px;text-align:center;font-size:11.5px}
.loading{border-radius:8px;background:linear-gradient(90deg,transparent,rgba(76,194,255,.10),transparent);background-size:200% 100%;animation:shimmer 1.4s linear infinite}
@keyframes shimmer{to{background-position:-200% 0}}
.toast{position:fixed;bottom:94px;inset-inline-end:18px;background:#142039;border:1px solid var(--accent);padding:9px 13px;border-radius:8px;font-size:11px;opacity:0;pointer-events:none;transform:translateY(10px);transition:opacity .25s,transform .25s;z-index:30;overflow:hidden}.toast.on{opacity:1;transform:translateY(0)}
.toast::after{content:"";position:absolute;inset-inline-start:0;bottom:0;height:2px;width:100%;background:linear-gradient(90deg,var(--accent),var(--violet));opacity:.6}
.bars{display:flex;flex-direction:column;gap:7px}.bar-row{display:flex;gap:8px;align-items:center;font-size:10.5px}.bar-label{width:120px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap;color:var(--muted)}
.bar-track{flex:1;height:8px;border-radius:5px;background:#0a1120;overflow:hidden}.bar-fill{height:100%;border-radius:5px;background:var(--accent);box-shadow:0 0 10px rgba(76,194,255,.35);position:relative}.bar-fill::after{content:"";position:absolute;inset-inline-end:0;top:0;bottom:0;width:12px;background:linear-gradient(90deg,transparent,rgba(255,255,255,.5))}.bar-row b{width:34px;text-align:end;color:#cfe1f8}
.chart{width:100%;height:130px;display:block;filter:drop-shadow(0 0 5px rgba(76,194,255,.28))}.legend{display:flex;gap:12px;font-size:10px;color:var(--muted);margin-top:6px}
.chat-wrap{display:flex;flex-direction:column;height:calc(100vh - 175px);min-height:420px}
.chat-log{flex:1;min-height:0;overflow:auto;display:flex;flex-direction:column;gap:10px;padding:6px 4px}
.chat-log>.msg{flex:0 0 auto;overflow-wrap:anywhere}
.msg{max-width:88%;border:1px solid var(--border);border-radius:12px;padding:10px 12px;background:#0e1726;font-size:12px;line-height:1.6;position:relative;box-shadow:0 6px 18px rgba(0,0,0,.24)}
.msg.q{align-self:flex-end;background:rgba(139,108,255,.14);border-color:rgba(139,108,255,.36)}
.msg.a{align-self:flex-start;width:88%;padding-inline-start:48px;min-height:56px}.msg .meta{color:var(--muted);font-size:9.5px;margin-top:8px;display:flex;gap:8px;align-items:center;flex-wrap:wrap}
.msg h4{margin:9px 0 4px;color:#bcd0ea;font-size:11.5px}.msg pre{background:#070c16;border:1px solid var(--border);padding:9px;border-radius:7px;overflow:auto}
.msg code{background:#070c16;padding:1px 4px;border-radius:4px;font-family:ui-monospace,Consolas,monospace}.msg table{margin:7px 0}
.refs{display:flex;gap:5px;flex-wrap:wrap;margin-top:7px}.ref{cursor:pointer;font-size:9.5px;padding:3px 7px;border-radius:999px;border:1px solid rgba(76,194,255,.32);background:rgba(76,194,255,.08);color:#a9e2ff;transition:background .15s,box-shadow .15s}.ref:hover{background:rgba(76,194,255,.2);box-shadow:0 0 12px rgba(76,194,255,.3)}
.suggest{display:flex;gap:6px;flex-wrap:wrap;margin:9px 0}.suggest button{font-size:10px;padding:5px 9px;border-radius:999px;border:1px solid var(--border);background:transparent;color:var(--muted);cursor:pointer}
.suggest button:hover{color:#fff;border-color:var(--accent)}
.mode{font-size:9px;padding:2px 7px;border-radius:999px;border:1px solid var(--border)}.mode.ai{color:#a9f4dc;border-color:rgba(34,211,166,.4)}.mode.evidence-only{color:#ffd08a;border-color:rgba(255,176,32,.35)}
.chat-head{display:flex;gap:11px;align-items:center;margin-bottom:9px}.chat-head h3{margin:0}.chat-head .hint{margin:3px 0 0}
.bot{position:relative;display:inline-block;width:34px;height:30px;border-radius:9px;background:linear-gradient(145deg,#1c2b46,#0d1628);border:1px solid rgba(76,194,255,.5);box-shadow:0 0 18px rgba(76,194,255,.3),inset 0 1px 0 rgba(255,255,255,.08);animation:botFloat 3.5s ease-in-out infinite}
.bot::before{content:"";position:absolute;top:-6px;left:50%;transform:translateX(-50%);width:2px;height:6px;background:var(--accent);box-shadow:0 0 8px var(--accent)}
.bot::after{content:"";position:absolute;bottom:-5px;left:50%;transform:translateX(-50%);width:14px;height:4px;border-radius:0 0 8px 8px;border:1px solid rgba(76,194,255,.4);border-top:0}
.bot-eye{position:absolute;top:11px;width:7px;height:7px;border-radius:50%;background:var(--accent);box-shadow:0 0 10px var(--accent);animation:botBlink 4s infinite}
.bot-eye:first-of-type{left:7px}.bot-eye:last-of-type{right:7px}
@keyframes botBlink{0%,92%,100%{opacity:1;transform:scaleY(1)}95%{opacity:.25;transform:scaleY(.15)}}
@keyframes botFloat{50%{transform:translateY(-4px)}}
.bot-lg{width:44px;height:38px;border-radius:12px;flex:0 0 44px}.bot-lg .bot-eye{top:14px;width:9px;height:9px}.bot-lg .bot-eye:first-of-type{left:9px}.bot-lg .bot-eye:last-of-type{right:9px}
.bot-msg{position:absolute;inset-inline-start:10px;top:10px;width:28px;height:24px;border-radius:8px}.bot-msg .bot-eye{top:8px;width:5px;height:5px}.bot-msg .bot-eye:first-of-type{left:5px}.bot-msg .bot-eye:last-of-type{right:5px}
.bot-spark{color:var(--violet);text-shadow:0 0 12px var(--violet)}
.bot-dock{position:fixed;bottom:22px;inset-inline-end:22px;z-index:28;display:grid;place-items:center;width:58px;height:58px;border-radius:18px;background:linear-gradient(145deg,rgba(76,194,255,.18),rgba(139,108,255,.18));border:1px solid rgba(76,194,255,.45);box-shadow:0 10px 30px rgba(0,0,0,.45),0 0 24px rgba(76,194,255,.25);text-decoration:none;animation:botFloat 3.5s ease-in-out infinite}
.bot-dock:hover{border-color:var(--accent);box-shadow:0 10px 34px rgba(0,0,0,.5),0 0 34px rgba(76,194,255,.4)}
.bot-dock .bot{width:34px;height:30px;animation:none}
#chatErr .loading::after{content:"";display:inline-block;width:6px;height:6px;margin-inline-start:8px;border-radius:50%;background:var(--accent);box-shadow:12px 0 0 var(--violet),24px 0 0 var(--accent);animation:botBlink 1.1s infinite}
.note{border-inline-start:2px solid var(--accent);padding:5px 10px;color:#c5d7ef;font-size:11px;line-height:1.6}
.kv{display:grid;grid-template-columns:minmax(120px,210px) 1fr;gap:7px 14px;font-size:11.5px}
.kv>div:nth-child(odd){color:var(--muted)}
.status-dot{display:inline-block;width:7px;height:7px;border-radius:50%;margin-inline-end:6px;background:var(--muted)}.status-dot.ok{background:var(--good)}.status-dot.bad{background:var(--bad)}.status-dot.warn{background:var(--warn)}
@media(max-width:1100px){.g4{grid-template-columns:repeat(2,minmax(0,1fr))}.g3,.g2{grid-template-columns:1fr}}
@media(max-width:760px){.side{width:60px;flex-basis:60px}.brand-name,.brand-sub,.nav-item span:not(.ic),.nav-group,.side-foot{display:none}.nav-item{justify-content:center}.view{padding:14px}.g4{grid-template-columns:1fr}}
html[dir=rtl] .side{border-right:none;border-inline-start:1px solid var(--border)}html[dir=rtl] .nav-item .dot{margin-inline-start:auto}
html[dir=rtl] .nav-item:hover{transform:translateX(-2px)}
html[dir=rtl] .kpi .k-bar::after,html[dir=rtl] .bar-fill::after{background:linear-gradient(270deg,transparent,rgba(255,255,255,.5))}
@media(prefers-reduced-motion:reduce){body::before,.mark,.loading,.bot,.bot-eye,.bot-dock{animation:none!important}.panel,.nav-item,.toast,.btn,.ref{transition:none!important}.nav-item:hover,.panel:hover{transform:none}}
/* light theme: original dark values below are explicitly overridden */
body::before{opacity:.4}
.side{background:linear-gradient(180deg,#eef2f8,#e6ecf5)}
.mark{color:#fff;box-shadow:0 2px 10px rgba(15,23,42,.15)}
.nav-group{color:#64748b}
.nav-item:hover{background:#e2e8f0}
.nav-item.active{background:linear-gradient(90deg,#e0f2fe,#ede9fe);border-color:#bae6fd;color:#0c4a6e}
.nav-item .dot{background:#dbeafe}
.top{background:rgba(255,255,255,.92)}
.pill{background:#f1f5f9}
.panel:hover{border-color:#7dd3fc;box-shadow:0 6px 18px rgba(15,23,42,.08)}
.panel h3{color:#334155}
.kpi .k-num{text-shadow:none}.kpi .k-bar{box-shadow:none}
th{color:#64748b;background:linear-gradient(180deg,#f8fafc,#f1f5f9)}
td{border-bottom-color:rgba(148,163,184,.35)}
.b-critical,.b-rejected{color:#be123c}.b-high{color:#b45309}
.b-medium,.b-open,.b-in_review{color:#0284c7}.b-low,.b-approved,.b-closed,.b-resolved{color:#059669}
.btn{background:#fff}.btn:hover{color:var(--accent)}
.btn.good{color:#047857}.btn.danger{color:#be123c}.btn.warn{color:#b45309}
input,select,textarea{background:#fff}
.err{color:#be123c}
.toast{background:#fff;box-shadow:0 6px 20px rgba(15,23,42,.15)}
.bar-track{background:#e2e8f0}.bar-row b{color:#334155}
.chart{filter:none}svg.chart line{stroke:#cbd5e1}svg.chart text{fill:#64748b}
.msg{background:#fff;box-shadow:0 6px 18px rgba(15,23,42,.08)}
.msg h4{color:#334155}.msg pre,.msg code{background:#f1f5f9}
.ref{color:#0284c7}.suggest button:hover{color:var(--accent)}
.mode.ai{color:#059669}.mode.evidence-only{color:#b45309}
.bot{background:linear-gradient(145deg,#f8fafc,#e2e8f0)}
.bot-dock{box-shadow:0 10px 30px rgba(15,23,42,.18),0 0 24px rgba(2,132,199,.2)}
.note{color:#475569}
/* UX polish (same palette) */
:root{color-scheme:light}
html{scroll-behavior:smooth}
.top{box-shadow:0 1px 0 rgba(203,213,225,.8)}
.panel{box-shadow:0 1px 2px rgba(15,23,42,.04)}
.panel h3{letter-spacing:.06em}
.btn{transition:background .15s,border-color .15s,color .15s,box-shadow .15s}
.btn:focus-visible,input:focus-visible,select:focus-visible,textarea:focus-visible{outline:2px solid rgba(2,132,199,.35);outline-offset:1px}
.btn.ghost{color:var(--muted)}.btn.ghost:hover{color:var(--accent);background:#f8fafc}
table{min-width:100%}
th{white-space:nowrap}
.nav-item.active::before{box-shadow:none}
.kv>div:nth-child(even){word-break:break-word}
#view{animation:fadeIn .18s ease-out}
@keyframes fadeIn{from{opacity:.6;transform:translateY(2px)}to{opacity:1;transform:none}}
@media(max-width:760px){.top{height:auto;padding:12px 14px;gap:8px;flex-wrap:wrap}.top-right{width:100%;justify-content:flex-start}.view{padding:12px}.chat-wrap{height:calc(100vh - 220px)}}
'''

JS = r'''
'use strict';
const S={csrf:'',user:'',role:'',lang:'en',view:'overview',cache:{},boot:null,suggest:[],conv:null,answers:[],loading:false,filter:{},vtResult:null,vtInput:'',vtLookups:0,reportId:'',reportSource:'reports'};
const NAV=[
 {id:'overview',en:'SOC Overview',ar:'نظرة عامة',ic:'◎',g:'operations'},
 {id:'monitoring',en:'Security Monitoring',ar:'المراقبة الأمنية',ic:'◉',g:'operations'},
 {id:'events',en:'Events Explorer',ar:'مستكشف الأحداث',ic:'▤',g:'operations'},
 {id:'incidents',en:'Incidents Management',ar:'إدارة الحوادث',ic:'⚑',g:'operations'},
 {id:'analytics',en:'Security Analytics',ar:'التحليلات الأمنية',ic:'⌁',g:'operations'},
 {id:'ti',en:'Threat Intelligence',ar:'استخبارات التهديدات',ic:'◇',g:'intelligence'},
 {id:'endpoints',en:'Endpoint Security',ar:'أمن نقاط النهاية',ic:'▣',g:'intelligence'},
 {id:'network',en:'Network Security',ar:'أمن الشبكة',ic:'⇄',g:'intelligence'},
 {id:'web',en:'Web Application Security',ar:'أمن تطبيقات الويب',ic:'▥',g:'intelligence'},
 {id:'chat',en:'AI SOC Assistant',ar:'مساعد SOC الذكي',ic:'✦',g:'ai'},
 {id:'ail1',en:'AI L1 Analyst',ar:'محلل الذكاء الاصطناعي L1',ic:'◈',g:'ai'},
 {id:'soar',en:'SOAR & Automation',ar:'الأتمتة والاستجابة',ic:'⚙',g:'ai'},
 {id:'reports',en:'Reports',ar:'التقارير',ic:'▧',g:'governance'},
 {id:'audit',en:'Audit Logs',ar:'سجلات التدقيق',ic:'☷',g:'governance'},
 {id:'health',en:'System Health',ar:'صحة النظام',ic:'♥',g:'governance'},
 {id:'settings',en:'Settings',ar:'الإعدادات',ic:'⚒',g:'governance'}
];
const L={en:{operations:'OPERATIONS',intelligence:'INTELLIGENCE',ai:'AI & AUTOMATION',governance:'GOVERNANCE',
 overview:'SOC Overview',monitoring:'Security Monitoring',events:'Events Explorer',incidents:'Incidents Management',analytics:'Security Analytics',ti:'Threat Intelligence',endpoints:'Endpoint Security',network:'Network Security',web:'Web Application Security',chat:'AI SOC Assistant',ail1:'AI L1 Analyst',soar:'SOAR & Automation',reports:'Reports',report:'SOC L1 Report',audit:'Audit Logs',health:'System Health',settings:'Settings',
 sub:'Live evidence from authoritative AegisSOC stores'},
ar:{operations:'العمليات',intelligence:'الاستخبارات',ai:'الذكاء والأتمتة',governance:'الحوكمة',
 overview:'نظرة عامة',monitoring:'المراقبة الأمنية',events:'مستكشف الأحداث',incidents:'إدارة الحوادث',analytics:'التحليلات الأمنية',ti:'استخبارات التهديدات',endpoints:'أمن نقاط النهاية',network:'أمن الشبكة',web:'أمن تطبيقات الويب',chat:'مساعد SOC الذكي',ail1:'محلل الذكاء الاصطناعي L1',soar:'SOAR والأتمتة',reports:'التقارير',report:'تقرير SOC L1',audit:'سجلات التدقيق',health:'صحة النظام',settings:'الإعدادات',
 sub:'أدلة مباشرة من مخزنات AegisSOC الموثوقة'}};
const t=k=>(L[S.lang]||L.en)[k]||k;
const $=s=>document.querySelector(s);
function esc(v){return String(v==null?'':v).replace(/[&<>"']/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));}
function toast(m){const e=$('#toast');e.textContent=m;e.classList.add('on');setTimeout(()=>e.classList.remove('on'),2200);}
async function api(path,opts){const o=Object.assign({},opts||{});o.headers=Object.assign({'Content-Type':'application/json','X-CSRF-Token':S.csrf},o.headers||{});
 const r=await fetch(path,o);let d;try{d=await r.json()}catch{d={error:'invalid response'}}
 if(!r.ok){const e=new Error(d.error||('HTTP '+r.status));e.status=r.status;throw e}return d;}
function sev(s){return '<span class="badge b-'+esc(s||'low')+'">'+esc(s||'low')+'</span>';}
function num(n){return Number(n||0).toLocaleString();}
function when(s){if(!s)return '—';const d=new Date(s);if(isNaN(d))return String(s);
 const p=n=>String(n).padStart(2,'0');
 return d.getFullYear()+'-'+p(d.getMonth()+1)+'-'+p(d.getDate())+' '+p(d.getHours())+':'+p(d.getMinutes())+':'+p(d.getSeconds());}
function disp(v){return (typeof v==='string'&&/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}/.test(v))?when(v):v;}
function empty(m){return '<div class="empty">'+esc(m||'No data available.')+'</div>';}
function panel(title,hint,body,extra){return '<section class="panel"><h3>'+esc(title)+'</h3>'+(hint?'<div class="hint">'+esc(hint)+'</div>':'')+body+'</section>';}
function kpi(label,value,cls,color){return '<section class="panel kpi '+(cls||'')+'"><div class="k-label">'+esc(label)+'</div><div class="k-num">'+num(value)+'</div><div class="k-bar" data-style="background:'+(color||'var(--accent)')+'"></div></section>';}
function cell(r,c){if(c.html)return c.html(r);const v=r[c.k];return (v&&typeof v.html==='function')?v.html(r):esc(disp(v));}
// CSP forbids inline style attributes; apply them through the CSSOM after insertion.
new MutationObserver(ms=>{for(const m of ms)for(const n of m.addedNodes){if(n.nodeType!==1)continue;
  const els=[...(n.matches&&n.matches('[data-style]')?[n]:[]),...n.querySelectorAll('[data-style]')];
  for(const el of els){el.style.cssText=el.getAttribute('data-style');el.removeAttribute('data-style');}}})
  .observe(document.documentElement,{subtree:true,childList:true});
function table(cols,rows,emptyMsg){if(!rows||!rows.length)return empty(emptyMsg);
 return '<table><thead><tr>'+cols.map(c=>'<th>'+esc(c.label)+'</th>').join('')+'</tr></thead><tbody>'+rows.map(r=>'<tr>'+cols.map(c=>'<td>'+cell(r,c)+'</td>').join('')+'</tr>').join('')+'</tbody></table>';}
function bars(data,color){data=data||[];if(!data.length)return empty('No records to chart.');const max=Math.max(1,...data.map(x=>+x.value||0));
 return '<div class="bars">'+data.map(x=>'<div class="bar-row"><span class="bar-label" title="'+esc(x.label)+'">'+esc(String(x.label).slice(0,22))+'</span><div class="bar-track"><div class="bar-fill" data-style="width:'+((x.value/max*100).toFixed(1))+'%;background:'+(color||'var(--accent)')+'"></div></div><b>'+num(x.value)+'</b></div>').join('')+'</div>';}
function line(data,key,color){data=data||[];if(!data.length)return empty('No time series available.');const vals=data.map(x=>+(x[key]||0));const max=Math.max(1,...vals);
 const pts=vals.map((v,i)=>((i/Math.max(1,vals.length-1))*580+10).toFixed(1)+','+(118-(v/max*100)).toFixed(1)).join(' ');
 return '<svg class="chart" viewBox="0 0 600 130" preserveAspectRatio="none"><defs><linearGradient id="grad" x1="0" y1="0" x2="0" y2="1"><stop offset="0" stop-color="'+(color||'#0284c7')+'" stop-opacity=".35"/><stop offset="1" stop-color="'+(color||'#0284c7')+'" stop-opacity="0"/></linearGradient></defs><line x1="10" y1="120" x2="590" y2="120" stroke="#1e2b42"/><polygon points="10,120 '+pts+' 590,120" fill="url(#grad)"/><polyline points="'+pts+'" fill="none" stroke="'+(color||'#0284c7')+'" stroke-width="2"/>'+data.map((d,i)=>'<text x="'+(i/Math.max(1,data.length-1)*580+10).toFixed(1)+'" y="129" fill="#5e7391" font-size="8" text-anchor="middle">'+esc(String(d.day||'').slice(5))+'</text>').join('')+'</svg>';}
function md(src){let s=esc(String(src||''));const code=[];
 s=s.replace(/```([\s\S]*?)```/g,(m,c)=>{code.push(c.replace(/^\n|\n$/g,''));return '\u0000C'+(code.length-1)+'\u0000';});
 s=s.replace(/^###\s+(.+)$/gm,'<h4>$1</h4>').replace(/^##\s+(.+)$/gm,'<h4>$1</h4>').replace(/^#\s+(.+)$/gm,'<h4>$1</h4>');
 s=s.replace(/`([^`]+)`/g,'<code>$1</code>').replace(/\*\*([^*]+)\*\*/g,'<strong>$1</strong>');
 s=s.replace(/\[([^\]]+)\]\((https?:\/\/[^)\s]+)\)/g,'<a href="$2" target="_blank" rel="noopener noreferrer">$1</a>');
 s=s.replace(/^- (.+)$/gm,'• $1');s=s.replace(/\n/g,'<br>');
 s=s.replace(/\u0000C(\d+)\u0000/g,(m,i)=>'<pre><code>'+code[+i]+'</code></pre>');return s;}
function renderNav(){$('#nav').innerHTML=['operations','intelligence','ai','governance'].map(g=>'<div class="nav-group">'+esc(t(g))+'</div>'+NAV.filter(n=>n.g===g).map(n=>'<div class="nav-item '+(S.view===n.id||(S.view==='report'&&n.id==='reports')?'active':'')+'" data-view="'+n.id+'"><span class="ic">'+n.ic+'</span><span>'+esc(t(n.id))+'</span></div>').join('')).join('');
 document.querySelectorAll('.nav-item').forEach(e=>e.onclick=()=>go(e.dataset.view));}
function go(id){S.view=id;location.hash=id==='report'?'report/'+encodeURIComponent(S.reportId||''):id;renderNav();$('#title').textContent=t(id);$('#subtitle').textContent=t('sub');renderCurrent();}
function openReport(id,source){S.reportId=id;S.reportSource=source||'reports';go('report');}
const APIS={overview:'/api/v2/overview',monitoring:'/api/v2/overview',events:'/api/v2/events?limit=50',incidents:'/api/v2/incidents',analytics:'/api/v2/analytics',ti:'/api/v2/threat-intel',endpoints:'/api/v2/endpoints',network:'/api/v2/network',web:'/api/v2/web',ail1:'/api/v2/ai-l1/status',soar:'/api/v2/soar',reports:'/api/v2/reports',audit:'/api/v2/audit',health:'/api/v2/health',settings:'/api/v2/settings'};
function eventsUrl(offset){const f=new URLSearchParams();Object.entries(S.filter||{}).forEach(([k,v])=>{if(v)f.set(k,String(v))});f.set('limit','50');f.set('offset',String(offset||0));return '/api/v2/events?'+f.toString();}
async function load(id){if(!APIS[id])return null;const url=id==='events'?eventsUrl(S.eventOffset||0):APIS[id];if(!S.cache[id])S.cache[id]=await api(url);return S.cache[id];}
function renderView(id,d){const f={overview:vOverview,monitoring:vMonitoring,events:vEvents,incidents:vIncidents,analytics:vAnalytics,ti:vTI,endpoints:vEndpoints,network:vNetwork,web:vWeb,ail1:vAIL1,soar:vSoar,reports:vReports,report:vReport,audit:vAudit,health:vHealth,settings:vSettings}[id];$('#view').innerHTML=f?f(d):empty('Unknown view');bindView();}
async function renderCurrent(){const id=S.view;$('#view').innerHTML='<div class="loading">Loading…</div>';
 try{if(id==='chat'){renderChat();return;}if(id==='report'){renderView('report',await api('/api/v2/reports/'+encodeURIComponent(S.reportId)));return;}renderView(id,await load(id));}
 catch(e){$('#view').innerHTML='<div class="err">'+esc(e.message)+'</div>';}}
function bindView(){const r=$('#refreshBtn');if(r)r.onclick=async()=>{const id=S.view;if(id==='chat'){toast('Nothing to refresh');return;}const url=id==='events'?eventsUrl(S.eventOffset||0):id==='report'?'/api/v2/reports/'+encodeURIComponent(S.reportId||''):APIS[id];if(!url)return;r.disabled=true;const old=r.textContent;r.textContent='…';try{const d=await api(url);S.cache[id]=d;const y=window.scrollY;renderView(id,d);window.scrollTo(0,y);toast('Updated in place');}catch(e){toast(e.message);}finally{if(r.isConnected){r.disabled=false;r.textContent=old;}}};const v=$('#vtLookup');if(v)v.onclick=async()=>{const inp=$('#vtIndicator');S.vtInput=inp?inp.value.trim():'';if(!S.vtInput){toast('Enter an indicator');return;}v.disabled=true;try{S.vtResult=await api('/api/v2/threat-intel/lookup',{method:'POST',body:JSON.stringify({indicator:S.vtInput})});S.vtLookups++;}catch(e){S.vtResult={status:'failed',error:e.message,indicator:S.vtInput,source:'virustotal'};}finally{v.disabled=false;await renderCurrent();}};const rb=$('#repBack');if(rb)rb.onclick=()=>go(S.reportSource||'reports');bindEventDetail();bindSoar();}
function bindEventDetail(){document.querySelectorAll('[data-ev]').forEach(b=>b.onclick=async()=>{let out=$('#evDetail');if(!out){out=document.createElement('div');out.id='evDetail';const view=$('#view');if(!view)return;view.appendChild(out);}out.innerHTML='<div class="note">Loading detail…</div>';try{const d=await api('/api/v2/events/'+encodeURIComponent(b.dataset.ev));out.innerHTML=vEventDetail(d);bindTrace(b.dataset.ev);bindAiDecision(b.dataset.ev);}catch(err){out.innerHTML='<div class="err">'+esc(err.message)+'</div>';}});}
function bindSoar(){const b=$('#soarRun');if(!b)return;b.onclick=async()=>{const id=($('#soarAction')?.value||'').trim();if(!id){toast('Enter an action id');return;}
 const dry=$('#soarDry')?$('#soarDry').checked:true;b.disabled=true;$('#soarResult').innerHTML='<div class="loading">Submitting…</div>';
 try{const r=await api('/api/v2/soar/execute',{method:'POST',body:JSON.stringify({action_id:id,dry_run:dry})});
  $('#soarResult').innerHTML='<div class="note">Response received; containment is proven only by verification_result and the audit chain.</div><pre>'+esc(JSON.stringify(r,null,2))+'</pre>';toast(dry?'Dry run recorded':'Execution response received');S.cache.soar=null;}
 catch(e){$('#soarResult').innerHTML='<div class="err">'+esc(e.message)+'</div>';}finally{b.disabled=false;}};}
function bindTrace(id){const b=$('#traceBtn');if(!b)return;b.onclick=async()=>{const out=$('#traceOut');out.innerHTML='<div class="loading">Following stored references…</div>';try{out.innerHTML=vTrace(await api('/api/v2/events/'+encodeURIComponent(id)+'/trace'));}catch(e){out.innerHTML='<div class="err">'+esc(e.message)+'</div>';}};}
function bindAiDecision(id){const b=$('#aiDecisionBtn');if(!b)return;b.onclick=async()=>{const out=$('#aiDecisionOut');out.innerHTML='<div class="loading">Reading stored AI assessment…</div>';try{const r=await api('/api/v2/events/'+encodeURIComponent(id)+'/ai-decision',{method:'POST',body:'{}'});const rows=[['Decision',(r.decision||'—').toUpperCase()],['Verdict',r.verdict||'—'],['Confidence',r.confidence==null?'—':r.confidence],['Reason',r.reason||'—'],['Engine',r.engine||'—'],['Model',r.model||'—'],['Source',r.source||'—']];out.innerHTML='<div class="note">'+esc(r.status||'')+(r.advisory_only?' · advisory only':'')+'</div><div class="kv">'+rows.map(x=>'<div>'+x[0]+'</div><div>'+esc(x[1])+'</div>').join('')+'</div>';}catch(e){out.innerHTML='<div class="err">'+esc(e.message)+'</div>';}};}
function vTrace(d){if(!d)return empty('Trace unavailable.');const x=d.trace||{},l=x.links||{},tick=ok=>'<span class="status-dot '+(ok?'ok':'bad')+'"></span>';
 const ti=(x.threat_intelligence||[]).map(i=>({indicator:i.indicator,type:i.type,enrichment:(i.enrichment||[]).join(', '),refs:(i.refs||[]).length,last_seen:i.last_seen}));
 const ai=(x.ai||[]).map(a=>({ts:a.ts,by:a.by,mode:a.mode,question:a.question,answer:a.answer,references:(a.references||[]).join(', ')}));
 const so=x.soar||{},engine=so.engine||[],recorded=so.recorded||[],audit=so.audit||[];
 const links=panel('Single-ID trace '+esc(d.event_id),'Only stored references are followed; missing links are gaps.',
   '<div class="kv"><div>Threat intelligence</div><div>'+tick(l.threat_intel)+(l.threat_intel?'linked':'no stored link')+'</div><div>AI answers</div><div>'+tick(l.ai)+(l.ai?'linked':'no stored link')+'</div><div>SOAR</div><div>'+tick(l.soar)+(l.soar?'linked':'no stored link')+'</div></div>'
   +((x.gaps||[]).length?'<div class="note" data-style="margin-top:10px">'+x.gaps.map(g=>'• '+esc(g)).join('<br>')+'</div>':''));
 const tiPanel=panel('Threat intelligence matches','Indicators whose refs include this event.',table([{k:'indicator',label:'Indicator'},{k:'type',label:'Type'},{k:'enrichment',label:'Sources'},{k:'refs',label:'Event refs'},{k:'last_seen',label:'Last seen'}],ti,'No TI record references this event.'));
 const aiPanel=panel('AI answers referencing this event','Stored reference matches only.',table([{k:'ts',label:'Time'},{k:'by',label:'By'},{k:'mode',label:'Mode'},{k:'question',label:'Question'},{k:'answer',label:'Answer'},{k:'references',label:'Refs'}],ai,'No stored AI answer references this event.'));
 const soPanel=panel('SOAR engine actions','Linked through the incident event id.',table([{k:'action_id',label:'Action'},{k:'action',label:'Type'},{k:'target',label:'Target'},{k:'state',label:'State'},{k:'verification_result',label:'Verification'},{k:'rollback_status',label:'Rollback'}],engine,'No engine action linked to this event.'));
 const auditPanel=panel('SOAR audit tail','Hash-chained audit entries referencing this event.',table([{k:'timestamp',label:'Time'},{k:'state',label:'State'},{k:'actor',label:'Actor'},{k:'event',label:'Event'},{k:'verification_result',label:'Verification'}],audit,'No audit entry references this event.'));
 const recPanel=recorded.length?panel('Legacy response records','Read-only history from the unverified control path.',table([{k:'ts',label:'Time'},{k:'action',label:'Action'},{k:'target',label:'Target'},{k:'status',label:'Status'}],recorded,'') ):'';
 return links+'<div class="grid g2" data-style="margin-top:14px">'+tiPanel+aiPanel+soPanel+auditPanel+recPanel+'</div>';}
function agentChips(list){list=list||[];if(!list.length)return empty('No endpoints in the scanned window.');
 return '<div data-style="display:flex;flex-wrap:wrap;gap:8px">'+list.map(a=>{
  const active=S.filter.host===a.agent;
  return '<button class="btn '+(active?'primary':'ghost')+'" data-agent="'+esc(a.agent)+'" title="'+esc(num(a.count)+' events · critical '+num(a.critical)+' · high '+num(a.high)+' · last '+when(a.last_ts))+'">'+esc(a.agent)+' · '+num(a.count)+(a.critical?' · '+num(a.critical)+' crit':'')+(a.high?' · '+num(a.high)+' high':'')+' · '+esc(when(a.last_ts))+'</button>';
 }).join('')+'</div>';}
function eventRows(events,full){return (events||[]).map(e=>({event_id:e.event_id,ts:e.ts,severity:e.severity,rule_id:e.rule_id,description:e.description,agent:e.agent,src_ip:e.src_ip,dst_ip:e.dst_ip,category:e.category,
  _id:{html:()=>'<button class="btn ghost" data-ev="'+esc(e.event_id)+'">'+esc(String(e.event_id).slice(0,12))+'</button>'},
  _sev:{html:()=>sev(e.severity)},_desc:{html:()=>'<span title="'+esc(e.description)+'" class="ellip">'+esc(e.description)+'</span>'}}));}
const EVT_COLS=[{k:'_id',label:'Event'},{k:'_sev',label:'Sev'},{k:'ts',label:'Time'},{k:'_desc',label:'Detection'},{k:'rule_id',label:'Rule'},{k:'agent',label:'Endpoint'},{k:'src_ip',label:'Source IP'},{k:'category',label:'Category'}];
function vEventDetail(d){const e=d.event||{},t=d.triage||{},r=d.raw||{};const kv=(o,ks)=>ks.map(k=>'<div>'+esc(k)+'</div><div>'+esc(o[k]==null?'—':disp(o[k]))+'</div>').join('');
  const decision=String(t.ai_decision||'').toLowerCase();
  const aiBadge=decision==='fp'?'<span class="pill">FALSE POSITIVE</span>':decision==='tp'?'<span class="pill">TRUE POSITIVE</span>':decision==='review'?'<span class="pill">NEEDS INVESTIGATION</span>':'<span class="pill">NO STORED DECISION</span>';
  return panel('Event detail '+String(e.event_id||''),'Authoritative record and linked triage assessment','<div class="kv">'+kv(e,['event_id','ts','severity','rule_id','description','agent','agent_id','src_ip','dst_ip','username','category','incident_key'])+'</div>')
   +panel('AI decision (stored triage log)','Advisory only; read from triage.jsonl, not a live model call.','<div class="row">'+aiBadge+'</div><div class="kv" data-style="margin-top:10px">'+kv(t,['verdict_label','confidence','engine','model','scored_at','triage_reason','advisory_only','source'])+'</div>'
    +'<div class="row" data-style="margin-top:10px"><button class="btn" id="aiDecisionBtn">Read stored AI decision</button></div><div id="aiDecisionOut"></div>'
   +'<pre data-style="white-space:pre-wrap;margin-top:10px">'+esc(JSON.stringify(r,null,2).slice(0,6000))+'</pre>'
   +'<div class="row" data-style="margin-top:10px"><button class="btn primary" id="traceBtn">Trace across TI / AI / SOAR</button></div><div id="traceOut"></div>');}

function vOverview(d){if(!d)return empty('No snapshot available.');const x=d.totals||{},c=d.charts||{};
 return '<div class="grid g4">'+kpi('Total security events',x.events,'info','#0284c7')+kpi('Critical alerts',x.critical,'crit','#be123c')+kpi('High alerts',x.high,'high','#b45309')+kpi('Active incidents',x.incidents_active,'good','#059669')+'</div>'
 +'<div class="grid g4" data-style="margin-top:14px">'+kpi('Medium alerts',x.medium,'info','#0284c7')+kpi('Low alerts',x.low,'info','#0284c7')+kpi('Endpoints observed',x.endpoints,'info','#6d28d9')+kpi('TI matches',x.ti_matches,'high','#b45309')+'</div>'
 +'<div class="grid g2" data-style="margin-top:14px">'+panel('Events over time',d.scan_note||'',line(c.events_over_time,'events'))+panel('Severity distribution','From real event levels',bars(c.severity_distribution,'#dc2626'))+'</div>'
 +'<div class="grid g3" data-style="margin-top:14px">'+panel('Top event categories','Rule group classification',bars(c.top_categories,'#6d28d9'))+panel('Top source IPs','Observed in collected telemetry',bars(c.top_sources,'#0284c7'))+panel('Endpoint alert volume','Real Wazuh agent names',bars(c.endpoint_status,'#059669'))+'</div>'
 +'<div class="grid g2" data-style="margin-top:14px">'+panel('Recent security events',(d.scan_note||'')+' '+(d.data_status||''),table(EVT_COLS,eventRows(d.recent_events),'No events in bounded scan.')).replace('<section class="panel">','<section class="panel" data-style="overflow:auto">')+panel('Detection posture','Triage verdicts and incidents', '<div class="kv"><div>Triage verdicts</div><div>'+esc(JSON.stringify(Object.fromEntries(d.verdict_distribution||[])))+'</div><div>Incidents total / resolved</div><div>'+num(x.incidents)+' / '+num(x.incidents_resolved)+'</div><div>High-risk endpoints</div><div>'+num(x.high_risk_endpoints)+'</div><div>Endpoints observed</div><div>'+num((d.agent_summary||[]).length)+'</div></div>'+ '<div data-style="margin-top:12px">'+agentChips(d.agent_summary)+'</div><div data-style="margin-top:12px">'+line(c.incident_trends,'incidents','#6d28d9')+'</div>')+'</div>';}
function vMonitoring(d){const ev=d.high_severity_events||(d.recent_events||[]).filter(e=>e.severity==='critical'||e.severity==='high');const w=(S.boot&&S.boot.wazuh)||{};
 return '<div class="grid g4">'+kpi('Critical',d.totals?.critical,'crit','#be123c')+kpi('High',d.totals?.high,'high','#b45309')+kpi('Events scanned',d.totals?.events,'info','#0284c7')+kpi('Data status',d.data_status==='available'?1:0,'good','#059669')+'</div>'
 +'<div data-style="margin-top:14px">'+panel('Wazuh connection',esc(w.source||'stored-jsonl-only'),'<div class="kv"><div>Authentication</div><div>'+(w.authenticated?'authenticated':'not authenticated')+'</div><div>Manager</div><div>'+(w.manager&&w.manager.available?'available':'unavailable')+'</div><div>Agents</div><div>'+num(w.agents_total)+(w.agents_available?'':' (unavailable)')+'</div><div>Live alerts'+(w.alerts&&w.alerts.source?' ('+esc(w.alerts.source)+')':'')+'</div><div>'+(w.alerts?(w.alerts.available?num(w.alerts.count)+' retrieved':'unavailable'):'not checked')+'</div><div>Data source</div><div>'+esc(w.source||'stored-jsonl-only')+'</div><div>Diagnostic</div><div>'+esc(w.note||w.alerts?.note||'')+'</div></div>')+'</div>'
  +'<div data-style="margin-top:14px">'+panel('High-severity detections','Live tail of authoritative feed; refresh to update',table(EVT_COLS,eventRows(ev),'No high-severity events in the current bounded window.').replace('<section class="panel">','<section class="panel" data-style="overflow:auto">'))+'</div>';}
function vEvents(d){const r=d||{},list=r.events||[];
 return panel('Endpoints in this window','All agents recorded in the bounded scan · times in your local timezone. Click one to filter.',agentChips(r.agents))
 +panel('Search and filter','Bounded query — the whole store is never loaded.','<div class="toolbar"><input id="fq" placeholder="Search text, rule, IP, host" value="'+esc(S.filter.q||'')+'"><select id="fsev"><option value="">All severities</option>'+['critical','high','medium','low'].map(v=>'<option '+(S.filter.severity===v?'selected':'')+'>'+v+'</option>').join('')+'</select><input id="fhost" placeholder="Hostname" value="'+esc(S.filter.host||'')+'"><input id="fsrc" placeholder="Source IP" value="'+esc(S.filter.src||'')+'"><input id="fdst" placeholder="Dest IP" value="'+esc(S.filter.dst||'')+'"><input id="fuser" placeholder="Username" value="'+esc(S.filter.user||'')+'"><select id="fcat"><option value="">All categories</option>'+(r.categories||[]).map(c=>'<option>'+esc(c)+'</option>').join('')+'</select><button class="btn primary" id="fgo">Apply</button></div>')
 +'<div class="small muted" data-style="margin:8px 0">'+num(r.total)+' matching / '+num(r.scanned)+' scanned'+(r.truncated_scan?' (scan truncated)':'')+'</div>'
 +'<div data-style="overflow:auto">'+table(EVT_COLS,eventRows(list),'No events match these filters.')+'</div>'
 +'<div class="row" data-style="margin-top:12px"><button class="btn" id="prev">Previous</button><span class="small muted">Offset '+num(r.offset)+' / '+num(r.limit)+'</span><button class="btn" id="next">Next</button></div><div id="evDetail"></div>'
 +'<div id="eventHost"></div>';}
function vIncidents(list){const rows=(list||[]).map(i=>({incident:i.incident_id,title:i.title,sev:i.severity,status:i.status,evidence:(i.evidence_refs||[]).length,by:i.created_by||'—',
 _sev:{html:()=>sev(i.severity)},_st:{html:()=>'<span class="badge b-'+esc(i.status)+'">'+esc(i.status)+'</span>'},
 _open:{html:()=>'<button class="btn" data-inc="'+esc(i.incident_id)+'">Open</button>'+(i.legacy?' <span class="pill">read-only legacy</span>':'')}}));
 return '<div class="grid g2">'+panel('Create incident from evidence','Derives a dedup key from event IDs; no existing record is overwritten.',
  '<div class="toolbar"><input id="incEv" placeholder="event_id, event_id" data-style="flex:2"><input id="incTitle" placeholder="Title"><select id="incSev"><option>medium</option><option>high</option><option>critical</option><option>low</option></select><button class="btn primary" id="incCreate">Create</button></div><div id="incOut"></div>')
 +panel('Incident lifecycle','States are append-only and identity-bound through the SOC service.','<div class="kv"><div>New</div><div>open → in_review</div><div>Human review</div><div>approve / reject / request_investigation</div><div>Escalation</div><div>L2 role only → escalated</div><div>AI identities</div><div>cannot approve or escalate</div></div><div class="note" data-style="margin-top:10px">No response action is executed by this service.</div>')+'</div>'
 +'<div data-style="margin-top:14px">'+panel('Incidents',(list||[]).length+' records, including read-only legacy history',table([{k:'incident',label:'Incident'},{k:'_sev',label:'Severity'},{k:'_st',label:'Status'},{k:'evidence',label:'Evidence'},{k:'by',label:'Created by'},{k:'_open',label:'Actions'}],rows,'No incidents recorded.'))+'</div><div id="incDetail"></div>';}
function vAnalytics(d){if(!d)return empty('Analytics unavailable.');const f=d.findings||{};
 return '<div class="grid g4">'+kpi('Events analysed',d.total_events,'info')+kpi('Distinct sources',(d.top_sources||[]).length,'info','#6d28d9')+kpi('Verdict classes',(d.verdicts||[]).length,'good')+kpi('Data status',d.data_status==='available'?1:0,'good')+'</div>'
 +'<div class="grid g2" data-style="margin-top:14px">'+panel('Event trend','Last 14 days from real timestamps',line(d.event_trend,'events'))+panel('Severity & verdicts','Computed from stored records',bars((d.severity||[]).map(v=>({label:v[0],value:v[1]})),'#0284c7')+'<div data-style="margin-top:12px">'+bars((d.verdicts||[]).map(v=>({label:v[0],value:v[1]})),'#059669')+'</div>')+'</div>'
 +'<div class="grid g3" data-style="margin-top:14px">'+Object.keys(f).map(k=>panel(k.replace(/_/g,' '),(f[k].status||'')+' · '+num(f[k].count),
  '<div class="small muted">Top rules: '+esc((f[k].top_rules||[]).map(r=>r[0]+' ('+r[1]+')').join(', ')||'none')+'</div>'+(f[k].sample||[]).map(s=>'<div class="note" data-style="margin-top:6px">'+esc(s.description)+' <span class="mono">'+esc(String(s.event_id).slice(0,10))+'</span></div>').join('')||empty('No matching records.'))).join('')+'</div>';}
function vTI(d){if(!d)return empty('Threat intelligence unavailable.');const flags=d.provider_flags||{};const r=S.vtResult;const vtState=x=>!x?'Not checked':x.status==='success'?(x.cached?'Cached result':'Lookup successful'):x.status==='rate_limited'?'Rate limited':x.status==='not_found'?'No reputation data available':x.status==='not_configured'?'Integration unavailable':'Lookup failed';const vtStats=x=>x&&x.stats?'<div class="kv"><div>Malicious</div><div>'+num(x.stats.malicious)+'</div><div>Suspicious</div><div>'+num(x.stats.suspicious)+'</div><div>Harmless</div><div>'+num(x.stats.harmless)+'</div><div>Undetected</div><div>'+num(x.stats.undetected)+'</div><div>Threat score</div><div>'+(x.threat_score==null?'unavailable':x.threat_score+'%')+'</div><div>Reputation</div><div>'+(x.reputation==null?'unavailable':x.reputation)+'</div><div>Last analysis</div><div>'+esc(x.last_analysis_date?when(x.last_analysis_date):'unavailable')+'</div><div>Verdict</div><div>'+esc(x.verdict||'unknown')+'</div><div>Report</div><div>'+(x.report_url?'<a href="'+esc(x.report_url)+'" target="_blank" rel="noopener noreferrer">VirusTotal report</a>':'unavailable')+'</div></div>':(x?'<div class="note">'+esc(x.error||x.note||'No reputation data available.')+'</div>':'');
 return '<div class="grid g4">'+kpi('Unique IOCs',d.total_indicators,'info','#6d28d9')+kpi('Events enriched',d.events_with_enrichment,'good')+kpi('Providers active',Object.values(flags).filter(Boolean).length,'high','#b45309')+kpi('Live lookups in V2',S.vtLookups||0,'info')+'</div>'
 +'<div data-style="margin-top:14px">'+panel('Live VirusTotal lookup','Read-only lookups only — no files or URLs are submitted for scanning','<div class="toolbar"><input id="vtIndicator" placeholder="IP, domain, URL or SHA-256/1/MD5" value="'+esc(S.vtInput||'')+'"><button class="btn primary" id="vtLookup">Look up</button></div><div class="note" data-style="margin:8px 0">State: '+vtState(r)+' · '+(r?'status='+esc(r.status||'')+' · source='+esc(r.source||'virustotal')+' · '+esc(r.lookup_at||''):'no lookup performed')+'</div>'+(r?'<div data-style="margin-top:8px"><b>'+esc(r.indicator||'')+'</b> <span class="mono">'+esc(r.type||'')+'</span>'+vtStats(r)+'</div>':'')+'</div>')
  +'<div data-style="margin-top:14px">'+panel('Provider configuration',d.note,'<div class="kv">'+Object.keys(flags).map(k=>'<div>'+esc(k)+'</div><div><span class="status-dot '+(flags[k]?'ok':'warn')+'"></span>'+(flags[k]?'key present in V2 process':'not configured in V2 process')+'</div>').join('')+'</div><div class="note" data-style="margin-top:10px">VirusTotal lookups run live in V2. Other providers are status-only unless configured. Indicators below come from collected telemetry.</div>')
 +panel('Observed indicators','From indicators.ip / domain / hash on real events',table([{k:'indicator',label:'Indicator'},{k:'type',label:'Type'},{k:'refs_n',label:'Events',html:r=>num((r.refs||[]).length)},{k:'first_seen',label:'First seen'},{k:'last_seen',label:'Last seen'},{k:'enrichment',label:'Enrichment',html:r=>esc((r.enrichment||[]).join(', ')||'none')}],d.indicators,'No indicators in collected events.'))+'</div>';}
function vEndpoints(d){const rows=(d||[]).map(e=>({hostname:e.hostname,id:e.agent_id,ip:e.ip||'—',os:e.os,last:e.last_seen,alerts:e.alerts,high:e.high_alerts,
 _risk:{html:()=>'<span class="badge b-'+(e.risk==='high'?'critical':e.risk==='medium'?'medium':'low')+'">'+esc(e.risk)+'</span>'}}));
 return panel('Connected endpoints','Agent names and alert counts derived from real Wazuh-sourced events; "risk" is a heuristic on observed high-severity counts, not a certified assessment.',
  table([{k:'hostname',label:'Hostname'},{k:'id',label:'Agent ID'},{k:'ip',label:'IP'},{k:'os',label:'OS'},{k:'last',label:'Last activity'},{k:'alerts',label:'Alerts'},{k:'high',label:'High+'},{k:'_risk',label:'Heuristic risk'}],rows,'No endpoints present in the bounded scan.'));}
function vNetwork(d){return panel('Network security telemetry','Suricata/Zeek/firewall groups and events with observed source and destination addresses.',table(EVT_COLS,eventRows(d),'No network telemetry in the current window.').replace('<section class="panel">','<section class="panel" data-style="overflow:auto">'));}
function vWeb(d){return panel('Web application security','Apache/web rule groups and HTTP attack indicators from collected telemetry.',table(EVT_COLS,eventRows(d),'No web telemetry in the current window.').replace('<section class="panel">','<section class="panel" data-style="overflow:auto">'));}
function vAIL1(d){if(!d)return empty('AI L1 status unavailable.');const q=d.queue||{},by=q.by_status||{},p=d.policy||{},prov=d.provider||{},s=d.provider_status||d,jobs=d.jobs||[],reps=d.reports||[];
 const done=(by.completed||0)+(by.completed_with_review||0)+(by.completed_with_fallback||0);
 return '<div class="grid g4">'+kpi('Queue total',q.total,'info')+kpi('Pending',by.pending||0,'high','#b45309')+kpi('Analysed',done,'good')+kpi('Failed after retries',q.failed_after_retries||0,'crit')+'</div>'
 +'<div class="grid g2" data-style="margin-top:14px">'+panel('Autonomous L1 policy','No human approval and no response execution.',
  '<div class="kv"><div>Report threshold</div><div>'+esc(p.report_threshold||'—')+'</div><div>Final priority</div><div>'+esc(p.final_priority||'—')+'</div><div>Report status</div><div>'+esc(p.report_status||'—')+'</div><div>Human approval</div><div>'+esc(String(p.human_approval))+'</div><div>L2 accepted</div><div>'+esc(String(p.l2_accepted))+'</div><div>Automated response</div><div>'+esc(String(p.automated_response))+'</div></div>')
  +panel('AI provider state',aiStateText(s.provider_mode),
  '<div class="kv"><div>Mode</div><div>'+esc(s.provider_mode||'offline')+'</div><div>Selected</div><div>'+esc(s.selected||'offline')+'</div><div>Provider</div><div>'+esc(s.provider_name||prov.provider||'offline')+'</div><div>Model</div><div>'+esc(prov.model||'none')+'</div><div>Configured</div><div>'+esc(String(!!s.configured))+'</div><div>Authorized</div><div>'+esc(String(!!s.authorized))+'</div><div>Live inference</div><div>'+esc(s.live_inference_enabled?'enabled':'disabled')+'</div><div>Available</div><div>'+esc(String(!!s.available))+'</div><div>Verified</div><div>'+esc(String(!!s.verified))+'</div><div>Worker running</div><div>'+esc(String(!!s.worker_running))+'</div><div>Processing</div><div>'+esc(String(!!s.processing))+'</div><div>Degraded</div><div>'+esc(String(!!s.degraded))+'</div><div>Fallback</div><div>'+esc(String(!!s.fallback_active))+'</div><div>Last success</div><div>'+esc(s.last_success_at||'none')+'</div><div>Last failure</div><div>'+esc(s.last_failure_at||'none')+'</div><div>Error code</div><div>'+esc(s.last_error_code||'none')+'</div><div>Provider error</div><div>'+esc(d.provider_error||'none')+'</div><div>Queue path</div><div class="mono">'+esc(q.path||'—')+'</div><div>Max attempts</div><div>'+num(q.max_attempts)+'</div></div>')+'</div>'
 +'<div data-style="margin-top:14px">'+panel('Durable queue','Restart-recoverable jobs keyed by original Wazuh event_id.',table([{k:'event_id',label:'Event'},{k:'status',label:'Status'},{k:'level',label:'Level'},{k:'severity',label:'Wazuh display'},{k:'attempts',label:'Attempts'},{k:'final_priority',label:'Final priority'},{k:'verdict',label:'Verdict'},{k:'updated_at',label:'Updated'}],jobs,'No queued Wazuh alerts yet.'))+'</div>'
 +'<div data-style="margin-top:14px">'+panel('L1→L2 handoff reports','Generated for High/Critical alerts, including inconclusive results.',table([{k:'report_id',label:'Report'},{k:'incident_id',label:'Incident'},{k:'final_priority',label:'Priority'},{k:'verdict',label:'Verdict'},{k:'status',label:'Status'},{k:'created_by',label:'Author'},{k:'created_at',label:'Created'},{k:'_view',label:'Actions',html:r=>'<button class="btn" data-ail1="'+esc(r.report_id)+'">View</button>'}],reps,'No L1→L2 reports generated yet.')+'<div id="ail1Detail"></div></div>');}
function vSoar(d){if(!d)return empty('SOAR status unavailable.');const s=d.safety_requirements||{};
 return '<div class="grid g2">'+panel(d.adapter_present?'Executor adapter ready':'Executor adapter not deployed',
  d.adapter_present?'An authorized local fwctl socket is present.':'No authorized fwctl socket — real execution fails closed and is audited.',
  '<div class="kv">'+Object.keys(s).map(k=>'<div>'+esc(k.replace(/_/g,' '))+'</div><div><span class="status-dot '+(s[k]?'ok':'bad')+'"></span>'+(s[k]?'enforced':'not enforced')+'</div>').join('')+'</div>')
 +panel('Execution model','Admin-only, CSRF-gated, dry-run by default, read-back before success',
  '<div class="note">'+d.readonly_reason.map(r=>'• '+esc(r)).join('<br>')+'</div>'
  +'<div class="kv" data-style="margin-top:10px"><div>Engine store</div><div>'+esc(d.db_status)+'</div><div>Action states</div><div><pre>'+esc(JSON.stringify(d.engine_states,null,2))+'</pre></div></div>')+'</div>'
 +'<div data-style="margin-top:14px">'+panel('Execute an approved action',d.adapter_present?'Dry run is preselected. A real effect needs an explicit opt-in and a distinct approver. The HTTP response is not proof of containment — read verification_result and the audit chain.':'Dry run only: no authorized fwctl socket is present, so real execution fails closed. The HTTP response is not proof of containment.',
  S.role==='admin'?('<div class="row"><input id="soarAction" data-style="flex:1" placeholder="action id (act-…)"><label><input type="checkbox" id="soarDry" checked'+(d.adapter_present?'':' disabled')+'> dry run</label><button class="btn primary" id="soarRun">Dry-run</button></div><div id="soarResult"></div>')
   :('<div class="note">Admin role required. Current role: '+esc(S.role||'unknown')+'.</div>'))+'</div>'
 +'<div class="grid g2" data-style="margin-top:14px">'+panel('Recorded response actions','Historical records only; nothing is executed from V2.',table([{k:'ts',label:'Time'},{k:'action',label:'Action'},{k:'target',label:'Target'},{k:'status',label:'Status'},{k:'result',label:'Result',html:r=>esc(JSON.stringify(r.result||{}))}],d.actions,'No recorded actions.'))
 +panel('SOAR audit tail','Hash-chained records produced by the offline engine.',table([{k:'timestamp',label:'Time'},{k:'state',label:'State'},{k:'actor',label:'Actor'},{k:'proposed_action',label:'Action',html:r=>esc(JSON.stringify(r.proposed_action||{}))},{k:'verification_result',label:'Verification',html:r=>esc(JSON.stringify(r.verification_result||{}))}],d.audit_tail,'No audit entries.'))+'</div>';}
function vReports(d){const rows=(d?.reports||[]).map(r=>({id:r.report_id,incident:r.incident_id,v:r.version,status:r.status,by:r.created_by,ts:r.created_at,
 _view:{html:()=>'<button class="btn" data-rep="'+esc(r.report_id)+'">View</button>'}}));
 return panel('Investigation reports','Evidence-linked, versioned reports generated from incidents by authenticated analysts.',table([{k:'id',label:'Report'},{k:'incident',label:'Incident'},{k:'v',label:'Version'},{k:'status',label:'Status'},{k:'by',label:'Author'},{k:'ts',label:'Created'},{k:'_view',label:'Actions'}],rows,'No reports generated yet. Create one from an incident.')+'<div id="repDetail"></div>');}
function vReport(d){if(!d||d.error)return empty('Report not found.');const f=d.source_fields||{};const val=v=>esc(v||'unavailable');
 return '<div class="row" data-style="margin-bottom:12px"><button class="btn" id="repBack">&larr; '+esc(t(S.reportSource||'reports'))+'</button></div>'
 +panel('SOC L1 report '+(d.report_id||''),(d.incident_id||'')+' · version '+esc(d.version)+' · '+esc(d.status||''),
  '<div class="kv"><div>Date</div><div>'+val(f.date)+'</div><div>Source IP</div><div class="mono">'+val(f.src_ip)+'</div><div>Source port</div><div class="mono">'+val(f.src_port)+'</div><div>Destination IP</div><div class="mono">'+val(f.dst_ip)+'</div><div>Destination port</div><div class="mono">'+val(f.dst_port)+'</div><div>Reason</div><div>'+val(f.reason)+'</div><div>Severity</div><div>'+sev(f.severity||d.final_priority)+'</div><div>Final priority</div><div>'+esc(d.final_priority||'—')+'</div><div>Verdict</div><div>'+esc(d.verdict||'—')+'</div><div>Status</div><div>'+esc(d.status||'—')+'</div><div>Author</div><div>'+esc(d.created_by||'—')+'</div><div>Created</div><div>'+esc(d.created_at||'—')+'</div></div>')
 +'<div data-style="margin-top:14px">'+panel('Report body','Evidence-linked; pending L2 review','<pre data-style="white-space:pre-wrap">'+esc(d.body||'')+'</pre>')+'</div>';}
function vAudit(d){const i=S.boot&&S.boot.integrity;
 return '<div class="grid g2">'+panel('Runtime integrity',i?('Fingerprint '+esc(i.fingerprint||'')):'Unavailable',
  '<div class="kv"><div>Startup verification</div><div>'+(i&&i.verified?'<span class="badge b-approved">VERIFIED</span>':'<span class="badge b-rejected">CHECK HEALTH</span>')+'</div><div>Scope</div><div>V2 source modules loaded by this process</div><div>PID 4732 / :8099</div><div>Not verifiable from V2</div></div>')
 +panel('SOC audit chain','Hash-chained analyst actions recorded by the SOC service.', '<div class="kv"><div>Chain verification</div><div>'+(d&&d.verified?'<span class="badge b-approved">VERIFIED</span>':'<span class="badge b-rejected">TAMPER DETECTED</span>')+'</div><div>Entries</div><div>'+num((d?.entries||[]).length)+'</div></div>')+'</div>'
 +'<div data-style="margin-top:14px">'+panel('Audit entries','Newest first',table([{k:'ts',label:'Time'},{k:'actor',label:'Actor'},{k:'role',label:'Role'},{k:'action',label:'Action'},{k:'target',label:'Target'},{k:'line_hash',label:'Hash',html:r=>'<span class="mono">'+esc(String(r.line_hash||'').slice(0,16))+'</span>'}],d?.entries,'No audit entries.'))+'</div>';}
function vHealth(d){if(!d)return empty('Health unavailable.');const i=d.integrity||{},f=d.data?.files||{};
 const dot=ok=>'<span class="status-dot '+(ok?'ok':'bad')+'"></span>';
 return '<div class="grid g4">'+kpi('V2 process',d.ok?1:0,d.ok?'good':'crit')+kpi('Uptime (s)',d.uptime_seconds,'info')+kpi('Integrity mismatches',(i.mismatches||[]).length,(i.mismatches||[]).length?'crit':'good')+kpi('Application errors',(d.application_errors||[]).length,'info')+'</div>'
 +'<div class="grid g2" data-style="margin-top:14px">'+panel('Services', '',
  '<div class="kv"><div>Dashboard V2</div><div>'+dot(d.ok)+'running on '+esc(d.bind)+'</div><div>Backend :8099</div><div><span class="small muted">not contacted by V2 — status unverified</span></div><div>Wazuh API</div><div>'+dot(d.wazuh?.live)+esc(d.wazuh?.source||'stored-jsonl-only')+' · '+esc(d.wazuh?.note||(d.wazuh?.last_successful_sync?'last success '+when(d.wazuh.last_successful_sync):'not configured'))+'</div><div>AI provider</div><div>'+dot(d.ai?.available)+esc(aiStateText(d.ai?.provider_mode))+(d.ai?.last_error_code?' · '+esc(d.ai.last_error_code):'')+'</div><div>SOAR execution</div><div>'+dot(d.soar?.execution_enabled)+esc(d.soar?.mode||'read-only')+'</div></div>')
 +panel('Runtime integrity',i.scope||'', '<div class="kv"><div>Verified</div><div>'+(i.verified?'<span class="badge b-approved">YES</span>':'<span class="badge b-rejected">NO</span>')+'</div><div>Fingerprint</div><div class="mono">'+esc(i.fingerprint||'')+'</div><div>Matches release manifest</div><div>'+esc(i.matches_release_manifest===null?'no manifest':String(i.matches_release_manifest))+'</div><div>Files hashed</div><div>'+num(i.files_hashed)+'</div><div>Checked at</div><div>'+esc(i.checked_at||'')+'</div></div>'+((i.mismatches||[]).length?'<div class="err" data-style="display:block">'+i.mismatches.map(m=>esc(m.file)+': '+esc(m.startup||'missing')+' → '+esc(m.disk||'missing')).join('<br>')+'</div>':'')+'</div>')
 +'<div class="grid g2" data-style="margin-top:14px">'+panel('Data sources','Bounded reads only',
  '<div class="kv">'+Object.keys(f).map(k=>'<div>'+esc(k)+'</div><div>'+dot(f[k].available)+esc(f[k].available?num(f[k].bytes)+' bytes, '+when(f[k].modified):'unavailable')+'</div>').join('')+'<div>Telemetry source</div><div>'+esc((d.telemetry_source?.kind||'stored JSONL')+(d.telemetry_source?.live?' (live)':'')+(d.telemetry_source?.note?' — '+d.telemetry_source.note:''))+'</div><div>Last event</div><div>'+esc(d.data?.last_event_ts||'unknown')+'</div><div>Ingestion</div><div>'+esc(d.data?.ingestion_status||'unknown')+'</div></div>')
 +panel('Application errors','Most recent errors, no secrets included',(d.application_errors||[]).length?table([{k:'ts',label:'Time'},{k:'type',label:'Type'},{k:'path',label:'Path'}],d.application_errors,'No errors.') : empty('No application errors recorded.'))+'</div>';}
function vSettings(d){if(!d)return empty('Settings unavailable.');
 return '<div class="grid g2">'+panel('Effective security configuration',d.note,
  '<div class="kv"><div>Bind address</div><div class="mono">'+esc(d.bind)+'</div><div>Authentication</div><div>'+esc(d.auth.hash)+' · configured: '+d.auth.configured+'</div><div>CSRF + rate limit</div><div>'+d.auth.session_csrf+' / '+d.auth.rate_limit+'</div><div>Release fingerprint</div><div class="mono">'+esc(d.integrity.fingerprint)+'</div><div>Manifest present</div><div>'+d.integrity.release_manifest+'</div></div>')
 +panel('Configuration presence','Only booleans are shown; values and secrets are never returned.',
  '<div class="kv">'+Object.keys(d.config_presence).map(k=>'<div class="mono">'+esc(k)+'</div><div>'+dot(d.config_presence[k])+esc(d.config_presence[k]?'present':'absent')+'</div>').join('')+'</div>')+'</div>'
 +'<div data-style="margin-top:14px">'+panel('Documented limitations','These are facts, not pending UI work.','<div class="note">'+d.limitations.map(l=>'• '+esc(l)).join('<br>')+'</div>')+'</div>';}
function dot(ok){return '<span class="status-dot '+(ok?'ok':'warn')+'"></span>';}
function aiStateText(mode){return mode==='available'?'AVAILABLE · verified by a successful provider response':mode==='processing'?'PROCESSING · no availability claim':mode==='degraded'?'DEGRADED · provider or fallback failure observed':mode==='failed'?'FAILED · no successful provider response observed':mode==='configured'?'CONFIGURED · not verified':mode==='disabled'?'DISABLED · AI L1 worker not attached':'OFFLINE · no live AI inference';}

function renderChat(){const sug=(S.suggest||[]).map(q=>'<button data-q="'+esc(q)+'">'+esc(q)+'</button>').join('');
 $('#view').innerHTML='<section class="panel chat-wrap"><div class="chat-head"><span class="bot bot-lg"><i class="bot-eye"></i><i class="bot-eye"></i></span><div><h3>AegisSOC Copilot <span class="bot-spark">✦</span></h3><div class="hint">Gemini-powered, grounded in AegisSOC records. Answers use retrieved evidence only; questions outside the stored data return "unavailable". Evidence refs are clickable.</div></div></div>'
 +'<div class="row"><select id="convSel"><option value="">New conversation</option></select><button class="btn" id="convNew">New</button><button class="btn" id="convClear">Clear</button><span class="pill" id="chatMode">evidence-grounded</span></div>'
 +'<div class="suggest">'+sug+'</div><div class="chat-log" id="chatLog"></div><div id="chatErr"></div>'
 +'<div class="row"><input id="chatQ" data-style="flex:1" placeholder="Ask about events, incidents, IOCs, timelines…"><button class="btn primary" id="chatSend">Ask</button></div></section>';
 drawChat();const send=async(q)=>{q=String(q||$('#chatQ').value||'').trim();if(!q||S.loading)return;$('#chatQ').value='';S.loading=true;$('#chatErr').innerHTML='<div class="loading">Retrieving evidence…</div>';
  try{const a=await api('/api/v2/chat',{method:'POST',body:JSON.stringify({question:q,conversation_id:S.conv,language:S.lang==='ar'?'ar':'auto'})});S.conv=a.conversation_id;S.answers.unshift(a);S.loading=false;drawChat();loadConversations();}
  catch(e){S.loading=false;$('#chatErr').innerHTML='<div class="err">'+esc(e.message)+'</div>';}};
 $('#chatSend').onclick=()=>send();$('#chatQ').onkeydown=e=>{if(e.key==='Enter')send();};
 document.querySelectorAll('.suggest button').forEach(b=>b.onclick=()=>send(b.dataset.q));
 $('#convNew').onclick=()=>{S.conv=null;S.answers=[];drawChat();};$('#convClear').onclick=()=>{S.answers=[];drawChat();};
 $('#convSel').onchange=e=>{const id=e.target.value;S.conv=id||null;S.answers=[];if(id)loadConversation(id);else drawChat();};loadConversations();}
function drawChat(){const el=$('#chatLog');if(!el)return;
 const badge=a=>a.provider_status==='success'?'LIVE AI · evidence-grounded':a.provider_status==='failed'?'AI FAILED · '+esc(String(a.provider_error||'error'))+(a.provider_http_status?' · HTTP '+a.provider_http_status:''):'EVIDENCE-ONLY · offline';
 const pinfo=a=>a.provider_status==='success'?esc(a.provider||'')+' / '+esc(a.model||'')+(a.provider_latency_ms!=null?' · '+a.provider_latency_ms+'ms':''):a.provider_status==='failed'?'attempted '+esc(a.provider||'')+' · model unavailable · '+esc(a.provider_error||'failed'):'provider not attempted';
 el.innerHTML=S.answers.length?S.answers.map(a=>'<div class="msg q"><div>'+esc(a.question)+'</div><div class="meta">'+esc(a.language==='ar'?'العربية':'English')+'</div></div><div class="msg a"><span class="bot bot-msg"><i class="bot-eye"></i><i class="bot-eye"></i></span><span class="mode '+esc(a.mode)+'">'+badge(a)+'</span><div data-style="margin-top:7px">'+md(a.answer)+'</div><div class="refs">'+((a.references||[]).slice(0,12).map(r=>'<span class="ref" data-ref="'+esc(r)+'">'+esc(String(r).slice(0,22))+'</span>')).join('')+'</div><div class="meta"><span>'+pinfo(a)+'</span><span>'+esc(a.at||'')+'</span><button class="btn ghost" data-copy="'+esc(a.conversation_id)+'">Copy</button></div></div>').join(''):empty('No conversation yet. Ask a question or choose a suggested prompt.');
 el.querySelectorAll('[data-ref]').forEach(x=>x.onclick=()=>{S.filter={q:x.dataset.ref};S.eventOffset=0;S.cache.events=null;go('events');});
 el.querySelectorAll('[data-copy]').forEach(b=>b.onclick=async()=>{const i=S.answers.find(a=>a.conversation_id===b.dataset.copy);try{await navigator.clipboard.writeText(i?i.answer:'');toast('Copied');}catch{toast('Copy unavailable');}});}
async function loadConversations(){try{const list=await api('/api/v2/chat/conversations');const sel=$('#convSel');if(!sel)return;sel.innerHTML='<option value="">New conversation</option>'+list.map(c=>'<option value="'+esc(c.conversation_id)+'" '+(S.conv===c.conversation_id?'selected':'')+'>'+esc(c.conversation_id)+' ('+((c.messages||[]).length)+')</option>').join('');}catch{}}
async function loadConversation(id){try{const list=await api('/api/v2/chat/conversations');const c=(list||[]).find(x=>x.conversation_id===id);if(!c)return;S.answers=(c.messages||[]).map(m=>({question:m.question,answer:m.answer,mode:m.mode,references:m.references,provider:'',model:'',provider_status:m.mode==='ai'?'success':'not_attempted',at:m.ts,conversation_id:id,language:'auto'}));drawChat();}catch{}}
async function bindActions(){document.addEventListener('click',async e=>{
  const dock=e.target.closest('#botDock');if(dock){e.preventDefault();go('chat');return;}
  const ag=e.target.closest('[data-agent]');if(ag){const host=ag.dataset.agent;const f=Object.assign({},S.filter);if(f.host===host)delete f.host;else f.host=host;S.filter=f;S.eventOffset=0;S.cache.events=null;await go('events');return;}
 const inc=e.target.closest('[data-inc]');if(inc){const id=inc.dataset.inc;try{const d=await api('/api/v2/incidents/'+encodeURIComponent(id));S.incident=d;showIncident(d);}catch(err){toast(err.message);}return;}
  const rep=e.target.closest('[data-rep]');if(rep){openReport(rep.dataset.rep,'reports');return;}
  const l1=e.target.closest('[data-ail1]');if(l1){openReport(l1.dataset.ail1,'ail1');return;}
 const goBtn=e.target.closest('#fgo');if(goBtn){S.filter={q:$('#fq').value,severity:$('#fsev').value,host:$('#fhost').value,src:$('#fsrc').value,dst:$('#fdst').value,user:$('#fuser').value,category:$('#fcat').value};S.eventOffset=0;S.cache.events=null;await renderCurrent();return;}
 const prev=e.target.closest('#prev'),next=e.target.closest('#next');if(prev||next){const base=Number(S.eventOffset||0);S.eventOffset=Math.max(0,base+(next?50:-50));S.cache.events=null;const d=await api(eventsUrl(S.eventOffset));$('#view').innerHTML=vEvents(d);bindView();return;}
 const cr=e.target.closest('#incCreate');if(cr){const ids=$('#incEv').value.split(/[,;\s]+/).filter(Boolean);try{const r=await api('/api/v2/incidents',{method:'POST',body:JSON.stringify({event_ids:ids,title:$('#incTitle').value,severity:$('#incSev').value})});$('#incOut').innerHTML='<div class="note">'+esc(r.duplicate?'Existing incident returned (duplicate prevented).':'Created '+r.incident.incident_id)+'</div>';S.cache.incidents=null;}catch(err){$('#incOut').innerHTML='<div class="err">'+esc(err.message)+'</div>';}return;}
 });}
function showIncident(d){const canReview=['analyst','l2','admin'].includes(S.role);const canEscalate=['l2','admin'].includes(S.role);
 $('#incDetail').innerHTML=panel('Incident '+esc(d.incident_id),(d.title||'')+' · '+esc(d.status)+' · '+(d.legacy?'read-only legacy record':'V2 managed'),
  '<div class="kv"><div>Severity</div><div>'+sev(d.severity)+'</div><div>Evidence refs</div><div class="mono small">'+esc((d.evidence_refs||[]).join(', ')||'none')+'</div><div>Reports</div><div>'+esc((d.reports||[]).length)+'</div><div>Notes</div><div>'+esc((d.notes||[]).length)+'</div><div>Reviews</div><div>'+esc((d.reviews||[]).map(r=>r.action+' by '+r.by).join(', ')||'none')+'</div></div>'
 +(d.legacy?'<div class="note" data-style="margin-top:10px">This historical record is read-only; V2 does not overwrite it.</div>':
  '<div class="row" data-style="margin-top:12px"><button class="btn" id="genRep">Generate report</button><input id="noteText" placeholder="Investigation note" data-style="flex:1"><button class="btn" id="addNote">Add note</button></div>'
 +'<div class="toolbar" data-style="margin-top:10px"><input id="just" placeholder="Review justification (min 5 chars)" data-style="flex:1">'
 +['approve','reject','request_investigation'].concat(canEscalate?['escalate']:[]).map(a=>'<button class="btn '+(a==='approve'?'good':a==='reject'?'danger':'warn')+'" data-review="'+a+'" '+(canReview?'':'disabled')+'>'+a.replace('_',' ')+'</button>').join('')+'</div><div id="incAct"></div><div class="note" data-style="margin-top:10px">'+(d.notes||[]).map(n=>esc(n.by)+': '+esc(n.text)).join('<br>')||'No notes.'+'</div>')+'<div id="l2Panel"></div>');
 const act=$('#incAct'),id=d.incident_id;
 loadL2(id);
 const post=async(path,body)=>{try{const r=await api(path,{method:'POST',body:JSON.stringify(body)});act.innerHTML='<div class="note">'+esc(JSON.stringify(r).slice(0,600))+'</div>';S.cache.incidents=null;}catch(e){act.innerHTML='<div class="err">'+esc(e.message)+'</div>';}};
 const g=$('#genRep');if(g)g.onclick=()=>post('/api/v2/incidents/'+encodeURIComponent(id)+'/reports',{});
 const n=$('#addNote');if(n)n.onclick=()=>post('/api/v2/incidents/'+encodeURIComponent(id)+'/notes',{text:$('#noteText').value});
 document.querySelectorAll('[data-review]').forEach(b=>b.onclick=()=>post('/api/v2/incidents/'+encodeURIComponent(id)+'/review',{action:b.dataset.review,justification:$('#just').value}));}
async function loadL2(id){const out=$('#l2Panel');if(!out)return;out.innerHTML='<div class="loading">Loading L2 investigation…</div>';
 try{const d=await api('/api/v2/incidents/'+encodeURIComponent(id)+'/l2');out.innerHTML=vL2(d,id);bindL2(id,d);}
 catch(e){out.innerHTML='<div class="err">'+esc(e.message)+'</div>';}}
function vL2(d,id){const active=d.status==='active',legacy=!!(S.incident&&S.incident.legacy),can=['analyst','l2','admin'].includes(S.role);
 const state=panel('L2 investigation '+esc(id),(active?'version '+d.version:'not started')+' · evidence-backed and advisory only',
  '<div class="kv"><div>State</div><div>'+esc(d.state||'not_started')+'</div><div>Classification</div><div>'+esc(d.classification||'Needs Review')+'</div><div>Analysis version</div><div class="mono">'+esc(d.analysis_version||'unknown')+'</div><div>Updated</div><div>'+esc(d.updated_at||'—')+'</div></div>'
  +(legacy?'<div class="note" data-style="margin-top:10px">Legacy record is read-only; L2 workflow is unavailable.</div>':
   !can?'<div class="note" data-style="margin-top:10px">Your role can read this investigation but cannot record decisions.</div>':
   !active?'<div class="row" data-style="margin-top:10px"><button class="btn primary" id="l2Start">Start L2 investigation</button></div>':
   '<div class="row" data-style="margin-top:10px"><input id="l2Rationale" placeholder="Decision rationale (min 5 chars)" data-style="flex:1">'+((d.allowed_decisions||[]).map(x=>'<button class="btn" data-l2-decision="'+esc(x)+'">'+esc(x.replace(/_/g,' '))+'</button>').join('')||'<span class="muted">No decision available in this state.</span>')+'</div>')
  +(active?'<div class="note" data-style="margin-top:10px">Allowed transitions: '+esc((d.allowed_transitions||[]).join(', ')||'none')+' · AI cannot close or approve.</div>':''));
 if(!active)return state+empty('No L2 investigation has been started for this incident.');
 const hyp=table([{k:'rank',label:'#'},{k:'id',label:'Hypothesis'},{k:'title',label:'Explanation'},{k:'status',label:'Status'},{k:'support',label:'Supporting IDs'},{k:'against',label:'Contradicting IDs'},{k:'missing',label:'Missing evidence'},{k:'why',label:'Qualitative rationale'}],
  (d.hypotheses||[]).map(h=>({rank:h.rank,id:h.hypothesis_id,title:h.title,status:h.status,support:(h.supporting_evidence_ids||[]).join(', ')||'none',against:(h.contradicting_evidence_ids||[]).join(', ')||'none',missing:(h.missing_evidence||[]).join(', ')||'none',why:h.confidence_rationale})),'No hypotheses stored.');
 const timeline=table([{k:'ts',label:'Time (UTC)'},{k:'event',label:'Event ID'},{k:'kind',label:'Relationship'},{k:'source',label:'Timestamp source'},{k:'why',label:'Rationale'},{k:'causal',label:'Causal claim'}],
  (d.timeline||[]).map(r=>({ts:r.timestamp_utc||'—',event:r.event_id||'—',kind:r.relationship_kind,source:r.timestamp_source,why:r.relationship_rationale||'—',causal:r.causal_claim?'yes':'no'})),'No P1.1 timeline rows stored.');
 const cats=table([{k:'category',label:'Category'},{k:'count',label:'Count'},{k:'refs',label:'Evidence IDs'}],
  (d.evidence_categories||[]).map(r=>({category:r.category,count:r.count,refs:(r.evidence_ids||[]).join(', ')})),'No stored evidence categories.');
 const refOpts=(d.evidence_refs||[]).map(r=>'<option value="'+esc(r)+'">'+esc(r)+'</option>').join('');
 const req=table([{k:'request_id',label:'Request'},{k:'priority',label:'Priority'},{k:'type',label:'Type'},{k:'hypothesis',label:'Hypothesis'},{k:'reason',label:'Reason'},{k:'status',label:'Status'},{k:'ref',label:'Stored ref'},{k:'fulfill',label:'Fulfill from stored evidence'}],
  (d.evidence_requests||[]).map(r=>({request_id:r.request_id,priority:r.priority,type:r.type,hypothesis:r.related_hypothesis,reason:r.reason,status:r.status,ref:r.evidence_ref||'—',
   fulfill:{html:()=>r.status==='open'&&can?'<select id="l2Ref-'+esc(r.request_id)+'">'+refOpts+'</select><button class="btn" data-l2-fulfill="'+esc(r.request_id)+'">Link ref</button>':esc(r.evidence_ref||'—')}})),'No evidence requests recorded.');
 const audit=table([{k:'ts',label:'Time'},{k:'actor',label:'Actor'},{k:'actor_type',label:'Actor type'},{k:'action',label:'Action'},{k:'states',label:'Transition'},{k:'version',label:'Investigation version'},{k:'refs',label:'Evidence refs'},{k:'why',label:'Rationale'}],
  (d.audit||[]).map(a=>({ts:a.ts,actor:a.actor,actor_type:a.actor_type,action:a.action,states:a.from_state+' → '+a.to_state,version:a.investigation_version,refs:(a.evidence_refs||[]).join(', ')||'none',why:a.rationale||'—'})),'No audit entries stored.');
 const types=(d.evidence_type_catalog||[]).map(x=>'<option>'+esc(x)+'</option>').join(''),prios=(d.priority_catalog||[]).map(x=>'<option>'+esc(x)+'</option>').join(''),hyps=(d.hypotheses||[]).map(h=>'<option value="'+esc(h.hypothesis_id)+'">'+esc(h.hypothesis_id)+' '+esc(h.title)+'</option>').join('');
 const reqForm=can?panel('Request additional evidence','Creates a local request only; no external retrieval or command execution.',
  '<div class="toolbar"><select id="l2EvType">'+types+'</select><select id="l2Priority">'+prios+'</select><select id="l2Hyp">'+hyps+'</select><input id="l2Reason" placeholder="Reason (min 5 chars)" data-style="flex:2"><input id="l2Expected" placeholder="Expected stored value" data-style="flex:1"><button class="btn primary" id="l2Request">Request evidence</button></div>'):'';
 const ai=d.ai_assessment||{};
 return state+panel('L2 report','Generated from the stored snapshot; no calibrated probability or response order.','<pre data-style="white-space:pre-wrap">'+esc(d.report||'')+'</pre>')
  +'<div class="grid g2" data-style="margin-top:14px">'+panel('Ranked hypotheses','All six competing explanations are shown; none is asserted without a stored evidence ID.',hyp)+panel('P1.1 timeline','Observed order only; timestamp provenance is preserved.',timeline)+'</div>'
  +'<div class="grid g2" data-style="margin-top:14px">'+panel('Evidence categories','Stored references are grouped by source; gaps stay explicit.',cats)+panel('AI assessment','Advisory L1 output only; human disposition is recorded below.',
   '<div class="kv"><div>Advisory verdict</div><div>'+esc(ai.advisory_verdict||'—')+'</div><div>Analysis version</div><div class="mono">'+esc(ai.analysis_version||'—')+'</div><div>Human disposition</div><div>'+esc(ai.human_disposition||'none')+'</div><div>Reports</div><div class="mono">'+esc((ai.reports||[]).join(', ')||'none')+'</div></div>')+'</div>'
  +'<div data-style="margin-top:14px">'+panel('Evidence requests',(d.evidence_requests||[]).length+' local requests',req)+'</div>'+reqForm
  +'<div class="grid g2" data-style="margin-top:14px">'+panel('Investigation gaps & semantics','Legacy and unknown semantics are displayed as stored, never revalidated.',
   '<div class="kv"><div>Gaps</div><div>'+esc((d.investigation_gaps||[]).join(', ')||'none')+'</div><div>Semantics</div><div>'+esc(d.semantics_note||'unknown')+'</div></div>')+panel('Append-only audit','Local audit; append-only only, not tamper-proof.',audit)+'</div>';}
function bindL2(id,d){const post=async(suffix,body)=>{try{const r=await api('/api/v2/incidents/'+encodeURIComponent(id)+'/l2'+suffix,{method:'POST',body:JSON.stringify(body)});toast('L2 state: '+r.state);await loadL2(id);}catch(e){toast(e.message);}};
 const start=$('#l2Start');if(start)start.onclick=()=>post('/start',{});
 document.querySelectorAll('[data-l2-decision]').forEach(b=>b.onclick=()=>post('/decisions',{decision:b.dataset.l2Decision,rationale:($('#l2Rationale')||{}).value||''}));
 const req=$('#l2Request');if(req)req.onclick=()=>post('/evidence-requests',{type:($('#l2EvType')||{}).value||'',reason:($('#l2Reason')||{}).value||'',related_hypothesis:($('#l2Hyp')||{}).value||'',expected_value:($('#l2Expected')||{}).value||'',priority:($('#l2Priority')||{}).value||'medium'});
 document.querySelectorAll('[data-l2-fulfill]').forEach(b=>b.onclick=()=>{const rid=b.dataset.l2Fulfill,sel=$('#l2Ref-'+rid);post('/evidence-requests/'+encodeURIComponent(rid)+'/fulfill',{evidence_ref:sel?sel.value:'',rationale:($('#l2Rationale')||{}).value||''});});}
async function boot(){try{const s=await api('/api/v2/session');S.csrf=s.csrf_token;S.user=s.user;S.role=s.role;S.boot=await api('/api/v2/bootstrap');S.csrf=S.boot.session.csrf_token;S.suggest=S.boot.suggested||[];
  $('#rolePill').textContent=S.user+' · '+S.role;$('#langBtn').textContent=S.lang==='en'?'العربية':'English';
  const h=(location.hash||'#overview').slice(1).split('/');const id=h[0];
  if(id==='report'&&h[1]){S.reportId=decodeURIComponent(h[1]);S.reportSource=NAV.some(n=>n.id===S.reportSource)?S.reportSource:'reports';S.view='report';}
  else S.view=NAV.some(n=>n.id===id)?id:'overview';
  renderNav();$('#title').textContent=t(S.view);$('#subtitle').textContent=t('sub');renderCurrent();bindActions();
  const tickClock=()=>{$('#clock').textContent=when(new Date());}; tickClock(); setInterval(tickClock,1000);
  $('#langBtn').onclick=()=>{S.lang=S.lang==='en'?'ar':'en';document.documentElement.lang=S.lang;document.documentElement.dir=S.lang==='ar'?'rtl':'ltr';$('#langBtn').textContent=S.lang==='en'?'العربية':'English';$('#title').textContent=t(S.view);$('#subtitle').textContent=t('sub');renderNav();renderCurrent();};
 }catch(e){$('#view').innerHTML='<div class="err">'+esc(e.message)+'</div>';}}
boot();
'''
