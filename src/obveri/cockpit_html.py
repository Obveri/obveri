"""Self-contained HTML/CSS/JS for the live Obveri Black Box Cockpit (`obveri ui`).

Follows docs/DESIGN_SYSTEM_PROMPT.md:
- Aviation Flight Recorder ("Black Box") x Swiss Editorial Instrument Panel
- Zero external CDNs, zero WebGL bloat, instant localhost load
- Bilingual EN / TH switcher ("The Black Box for AI Agents" / "กล่องดำแห่งโลก Agent")
- Strict DOM escaping (textContent / escapeHtml) — never injects raw DB strings as HTML
"""

from __future__ import annotations

COCKPIT_HTML = r"""<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>Obveri — The Black Box for AI Agents</title>
<style>
:root{
  color-scheme:dark;
  --bg:#050708;
  --panel:#0c100f;
  --panel-2:#111715;
  --panel-3:#161e1b;
  --ink:#f5f2eb;
  --muted:#98a39b;
  --quiet:#77827a;
  --line:rgba(245,242,235,.09);
  --line-soft:rgba(245,242,235,.055);
  --green:#83fa78;
  --green-soft:rgba(131,250,120,.10);
  --green-line:rgba(131,250,120,.28);
  --orange:#ff8a4c;
  --orange-soft:rgba(255,138,76,.11);
  --orange-line:rgba(255,138,76,.32);
  --red:#ff5a52;
  --red-soft:rgba(255,90,82,.12);
  --red-line:rgba(255,90,82,.34);
  --radius:10px;
  --sans:Inter,"Noto Sans Thai","Leelawadee UI",system-ui,-apple-system,"Segoe UI",sans-serif;
  --mono:ui-monospace,SFMono-Regular,Consolas,"Liberation Mono",monospace;
}
*{box-sizing:border-box}
html{background:var(--bg);scroll-behavior:smooth}
body{
  margin:0;
  min-height:100vh;
  color:var(--ink);
  font-family:var(--sans);
  line-height:1.5;
  -webkit-font-smoothing:antialiased;
  background:
    radial-gradient(960px 460px at 82% -8%,rgba(255,138,76,.07),transparent 60%),
    radial-gradient(760px 420px at 14% -12%,rgba(131,250,120,.055),transparent 58%),
    var(--bg);
}
button,input,textarea{font:inherit;color:inherit}
button:focus-visible,input:focus-visible,[tabindex]:focus-visible{
  outline:2px solid var(--green);
  outline-offset:2px;
}
.mono{font-family:var(--mono);font-variant-numeric:tabular-nums}

/* Topbar */
.topbar{
  position:sticky;
  top:0;
  z-index:20;
  min-height:66px;
  padding:10px 26px;
  display:flex;
  align-items:center;
  justify-content:space-between;
  gap:16px;
  border-bottom:1px solid var(--line);
  background:rgba(5,7,8,.86);
  backdrop-filter:blur(16px);
}
.brand-group{display:flex;align-items:center;gap:14px;min-width:0}
.brand{display:flex;align-items:center;gap:11px;font-weight:750;font-size:18px;letter-spacing:-.04em}
.brand svg{width:30px;height:30px;flex:0 0 auto}
.blackbox-tag{
  display:inline-flex;
  align-items:center;
  gap:7px;
  padding:5px 10px;
  border-radius:6px;
  border:1px solid var(--orange-line);
  background:var(--orange-soft);
  color:#ffc5a5;
  font:700 10px/1 var(--mono);
  letter-spacing:.1em;
  text-transform:uppercase;
  white-space:nowrap;
}
.blackbox-tag i{
  width:6px;height:6px;border-radius:50%;
  background:var(--orange);
  box-shadow:0 0 10px var(--orange);
}
.top-controls{display:flex;align-items:center;gap:8px;flex-wrap:wrap;justify-content:flex-end}
.pill{
  display:inline-flex;
  align-items:center;
  gap:7px;
  min-height:36px;
  padding:0 12px;
  border-radius:7px;
  border:1px solid var(--line);
  background:var(--panel);
  color:var(--muted);
  font:11px/1 var(--mono);
}
.pill.ok{border-color:var(--green-line);background:var(--green-soft);color:var(--green)}
.pill.warn{border-color:var(--orange-line);background:var(--orange-soft);color:#ffc5a5}
.pill.bad{border-color:var(--red-line);background:var(--red-soft);color:#ff9b95}
.pill-dot{width:7px;height:7px;border-radius:50%;background:currentColor}
.btn{
  display:inline-flex;
  align-items:center;
  justify-content:center;
  gap:7px;
  min-height:38px;
  padding:0 14px;
  border-radius:7px;
  border:1px solid var(--line);
  background:var(--panel-2);
  color:var(--ink);
  font-size:12px;
  font-weight:600;
  cursor:pointer;
  transition:border-color .18s,background .18s,transform .12s;
}
.btn:hover{border-color:rgba(245,242,235,.22);background:var(--panel-3)}
.btn:active{transform:translateY(1px)}
.btn.primary{
  background:var(--green);
  border-color:var(--green);
  color:#061006;
  font-weight:750;
}
.btn.primary:hover{background:#9bfb92;border-color:#9bfb92}
.btn.ghost{background:transparent;color:var(--muted)}
.btn.ghost[aria-pressed="true"]{
  border-color:var(--green-line);
  background:var(--green-soft);
  color:var(--green);
}

/* Container & Hero */
.wrap{max-width:1420px;margin:0 auto;padding:28px 26px 64px}
.hero{
  display:grid;
  grid-template-columns:minmax(0,1fr) auto;
  gap:24px;
  align-items:end;
  padding-bottom:24px;
  border-bottom:1px solid var(--line-soft);
  margin-bottom:22px;
}
.eyebrow{
  font:700 11px/1 var(--mono);
  letter-spacing:.14em;
  text-transform:uppercase;
  color:var(--orange);
  margin-bottom:10px;
}
.hero h1{
  margin:0;
  font-size:clamp(28px,3.6vw,44px);
  font-weight:680;
  line-height:1.05;
  letter-spacing:-.04em;
}
.hero h1 em{color:var(--green);font-style:normal}
.hero p{
  margin:10px 0 0;
  color:var(--muted);
  font-size:14px;
  max-width:66ch;
}
.registry-badge{
  text-align:right;
  padding:12px 14px;
  border:1px solid var(--line);
  border-radius:9px;
  background:var(--panel);
  max-width:440px;
}
.registry-badge small{
  display:block;
  font:10px/1 var(--mono);
  letter-spacing:.1em;
  text-transform:uppercase;
  color:var(--quiet);
  margin-bottom:6px;
}
.registry-badge code{
  display:block;
  font:11px/1.45 var(--mono);
  color:var(--ink);
  word-break:break-all;
}

/* Telemetry KPI strip */
.kpis{
  display:grid;
  grid-template-columns:repeat(4,minmax(0,1fr));
  gap:12px;
  margin-bottom:20px;
}
.kpi{
  padding:16px 18px;
  border:1px solid var(--line);
  border-radius:var(--radius);
  background:var(--panel);
  position:relative;
  overflow:hidden;
}
.kpi::before{
  content:"";
  position:absolute;
  left:0;top:0;right:0;height:2px;
  background:linear-gradient(90deg,var(--line),transparent);
}
.kpi.ok::before{background:linear-gradient(90deg,var(--green),transparent 75%)}
.kpi.warn::before{background:linear-gradient(90deg,var(--orange),transparent 75%)}
.kpi.bad::before{background:linear-gradient(90deg,var(--red),transparent 75%)}
.kpi-label{
  font:10px/1 var(--mono);
  letter-spacing:.11em;
  text-transform:uppercase;
  color:var(--quiet);
  margin-bottom:10px;
}
.kpi-value{
  font-size:24px;
  font-weight:700;
  letter-spacing:-.03em;
  line-height:1.1;
}
.kpi-sub{
  margin-top:6px;
  font:11px/1.45 var(--mono);
  color:var(--muted);
}

/* Main dual-column workspace */
.workspace{
  display:grid;
  grid-template-columns:minmax(0,1.45fr) minmax(340px,.95fr);
  gap:18px;
  align-items:start;
}
.stack{display:grid;gap:18px;min-width:0}
.panel{
  border:1px solid var(--line);
  border-radius:var(--radius);
  background:var(--panel);
  overflow:hidden;
  min-width:0;
}
.panel-head{
  min-height:54px;
  padding:12px 18px;
  display:flex;
  align-items:center;
  justify-content:space-between;
  gap:12px;
  border-bottom:1px solid var(--line-soft);
  background:rgba(255,255,255,.012);
}
.panel-title{font-size:14px;font-weight:650;letter-spacing:-.01em}
.panel-kicker{
  font:10px/1 var(--mono);
  letter-spacing:.1em;
  text-transform:uppercase;
  color:var(--quiet);
}
.panel-body{padding:18px}

/* Filter bar & Lease Table */
.toolbar{
  padding:12px 18px;
  display:flex;
  gap:10px;
  flex-wrap:wrap;
  align-items:center;
  justify-content:space-between;
  border-bottom:1px solid var(--line-soft);
}
.search{
  flex:1 1 200px;
  min-height:38px;
  padding:0 12px;
  border-radius:7px;
  border:1px solid var(--line);
  background:var(--bg);
  font-size:13px;
}
.chips{display:flex;gap:6px;flex-wrap:wrap}
.chip{
  min-height:32px;
  padding:0 10px;
  border-radius:6px;
  border:1px solid var(--line);
  background:transparent;
  color:var(--muted);
  font:10px/1 var(--mono);
  letter-spacing:.06em;
  text-transform:uppercase;
  cursor:pointer;
}
.chip[aria-pressed="true"]{
  border-color:var(--green-line);
  background:var(--green-soft);
  color:var(--green);
}
.lease-list{display:grid}
.lease-item{
  width:100%;
  text-align:left;
  border:0;
  border-bottom:1px solid var(--line-soft);
  background:transparent;
  padding:14px 18px;
  display:grid;
  grid-template-columns:minmax(0,1.3fr) auto auto;
  gap:12px 16px;
  align-items:center;
  cursor:pointer;
  transition:background .15s;
}
.lease-item:last-child{border-bottom:0}
.lease-item:hover{background:rgba(255,255,255,.025)}
.lease-item.selected{
  background:rgba(131,250,120,.05);
  box-shadow:inset 3px 0 0 var(--green);
}
.lease-id{font:600 13px/1.3 var(--mono);color:var(--ink)}
.lease-path{
  margin-top:4px;
  font:11px/1.4 var(--mono);
  color:var(--muted);
  overflow:hidden;
  text-overflow:ellipsis;
  white-space:nowrap;
}
.state-badge{
  display:inline-flex;
  align-items:center;
  gap:6px;
  padding:5px 9px;
  border-radius:5px;
  border:1px solid var(--line);
  font:700 10px/1 var(--mono);
  letter-spacing:.06em;
  text-transform:uppercase;
  white-space:nowrap;
}
.state-badge.active{border-color:var(--green-line);background:var(--green-soft);color:var(--green)}
.state-badge.blocking{border-color:var(--orange-line);background:var(--orange-soft);color:#ffc5a5}
.state-badge.danger{border-color:var(--red-line);background:var(--red-soft);color:#ff9b95}
.state-badge.terminal{color:var(--muted);background:rgba(255,255,255,.03)}
.lease-meta{text-align:right;font:11px/1.5 var(--mono);color:var(--quiet)}

/* Inspector */
.kv-grid{
  display:grid;
  grid-template-columns:repeat(2,minmax(0,1fr));
  gap:10px 16px;
  margin-bottom:16px;
}
.kv{
  padding:10px 12px;
  border:1px solid var(--line-soft);
  border-radius:7px;
  background:var(--panel-2);
  min-width:0;
}
.kv small{
  display:block;
  font:10px/1 var(--mono);
  letter-spacing:.08em;
  text-transform:uppercase;
  color:var(--quiet);
  margin-bottom:5px;
}
.kv div{
  font:12px/1.45 var(--mono);
  color:var(--ink);
  word-break:break-all;
}
.copyable{cursor:pointer;text-decoration:underline;text-decoration-style:dotted;text-underline-offset:3px}
.section-sub{
  margin:18px 0 10px;
  font:700 10px/1 var(--mono);
  letter-spacing:.12em;
  text-transform:uppercase;
  color:var(--orange);
}
.timeline{display:grid;gap:8px}
.tape-row{
  display:grid;
  grid-template-columns:46px 1fr auto;
  gap:10px;
  align-items:center;
  padding:10px 12px;
  border:1px solid var(--line-soft);
  border-radius:7px;
  background:rgba(255,255,255,.014);
  font-size:12px;
}
.tape-seq{font:700 11px/1 var(--mono);color:var(--green)}
.tape-ev strong{font:600 12px/1.3 var(--mono);color:var(--ink)}
.tape-ev span{display:block;color:var(--muted);font-size:11px;margin-top:2px}
.tape-time{font:10px/1 var(--mono);color:var(--quiet);white-space:nowrap}

/* Preflight Form & Result */
.form-grid{display:grid;gap:12px}
.field label{
  display:block;
  font:11px/1 var(--mono);
  letter-spacing:.06em;
  text-transform:uppercase;
  color:var(--muted);
  margin-bottom:6px;
}
.field input{
  width:100%;
  min-height:42px;
  padding:0 12px;
  border-radius:7px;
  border:1px solid var(--line);
  background:var(--bg);
  font:12px/1.4 var(--mono);
}
.field small{display:block;margin-top:5px;font-size:11px;color:var(--quiet)}
.two-col{display:grid;grid-template-columns:1fr 1fr;gap:10px}
.decision-box{
  margin-top:16px;
  padding:16px;
  border-radius:9px;
  border:1px solid var(--line);
  background:var(--panel-2);
}
.decision-box.allow{border-color:var(--green-line);background:var(--green-soft)}
.decision-box.block{border-color:var(--red-line);background:var(--red-soft)}
.decision-head{display:flex;align-items:center;justify-content:space-between;gap:10px}
.decision-verdict{font:800 15px/1 var(--mono);letter-spacing:.08em}
.decision-box.allow .decision-verdict{color:var(--green)}
.decision-box.block .decision-verdict{color:#ff9b95}
.blocker-list{margin:12px 0 0;padding:0;list-style:none;display:grid;gap:8px}
.blocker-list li{
  padding:10px 12px;
  border-radius:7px;
  border:1px solid var(--red-line);
  background:rgba(5,7,8,.55);
  font:11px/1.5 var(--mono);
}
.blocker-list strong{display:block;color:#ff9b95;margin-bottom:3px}

/* Doctor & MCP */
.check-row{
  display:grid;
  grid-template-columns:56px 1fr;
  gap:10px;
  padding:10px 0;
  border-bottom:1px solid var(--line-soft);
  font-size:12px;
}
.check-row:last-child{border-bottom:0}
.check-tag{
  display:inline-flex;align-items:center;justify-content:center;
  height:22px;border-radius:4px;font:700 10px/1 var(--mono);
}
.check-tag.PASS{background:var(--green-soft);color:var(--green);border:1px solid var(--green-line)}
.check-tag.WARN{background:var(--orange-soft);color:#ffc5a5;border:1px solid var(--orange-line)}
.check-tag.BLOCK{background:var(--red-soft);color:#ff9b95;border:1px solid var(--red-line)}
.code-box{
  position:relative;
  margin-top:10px;
  padding:12px 14px;
  border-radius:8px;
  border:1px solid var(--line);
  background:var(--bg);
  font:11px/1.55 var(--mono);
  color:#d9e2dc;
  overflow:auto;
  white-space:pre;
}
.empty{
  padding:28px 20px;
  text-align:center;
  color:var(--muted);
}
.empty h3{margin:0 0 8px;color:var(--ink);font-size:16px}
.empty p{margin:0 auto 14px;max-width:48ch;font-size:13px}
.empty code{
  display:inline-block;
  margin:4px 0;
  padding:8px 12px;
  border-radius:6px;
  border:1px solid var(--line);
  background:var(--bg);
  font:11px/1.4 var(--mono);
  color:var(--green);
}
.toast{
  position:fixed;
  right:20px;
  bottom:20px;
  padding:10px 14px;
  border-radius:8px;
  border:1px solid var(--green-line);
  background:#0a150c;
  color:var(--green);
  font:12px/1 var(--mono);
  opacity:0;
  transform:translateY(8px);
  pointer-events:none;
  transition:opacity .2s,transform .2s;
  z-index:40;
}
.toast.show{opacity:1;transform:none}

@media(max-width:1080px){
  .kpis{grid-template-columns:repeat(2,minmax(0,1fr))}
  .workspace{grid-template-columns:1fr}
  .hero{grid-template-columns:1fr;align-items:start}
  .registry-badge{text-align:left;max-width:100%}
}
@media(max-width:640px){
  .topbar{padding:10px 14px}
  .wrap{padding:18px 14px 48px}
  .kpis{grid-template-columns:1fr}
  .kv-grid,.two-col{grid-template-columns:1fr}
  .lease-item{grid-template-columns:1fr auto}
  .lease-meta{grid-column:1/-1;text-align:left}
  .tape-row{grid-template-columns:42px 1fr}
  .tape-time{grid-column:2}
}
@media(prefers-reduced-motion:reduce){
  *{transition:none!important;animation:none!important}
}
</style>
</head>
<body>
<header class="topbar">
  <div class="brand-group">
    <div class="brand">
      <svg viewBox="180 90 894 894" aria-hidden="true">
        <rect x="180" y="90" width="894" height="894" rx="140" fill="#0d1115" stroke="rgba(131,250,120,.28)" stroke-width="28"/>
        <path d="M699 268H556Q514 268 485 298L390 395Q365 421 365 458V550Q365 588 392 615L493 716Q520 743 558 743H697Q735 743 762 716L862 616Q889 589 889 551V458Q889 420 862 393L806 337" fill="none" stroke="#83fa78" stroke-width="110" stroke-linecap="round" stroke-linejoin="round"/>
      </svg>
      <span>Obveri</span>
    </div>
    <span class="blackbox-tag"><i aria-hidden="true"></i><span data-i18n="tag">BLACK BOX · FLIGHT RECORDER</span></span>
  </div>
  <div class="top-controls">
    <span id="sealPill" class="pill"><span class="pill-dot"></span><span id="sealText">CONNECTING…</span></span>
    <button id="autoRefreshBtn" class="btn ghost" aria-pressed="true" data-i18n="autoRefresh">Auto 5s</button>
    <button id="refreshBtn" class="btn" data-i18n="refresh">Refresh</button>
    <button id="langBtn" class="btn">ไทย / EN</button>
  </div>
</header>

<main class="wrap">
  <section class="hero">
    <div>
      <div class="eyebrow" data-i18n="eyebrow">Observe · Verify · Proceed</div>
      <h1 data-i18n-html="heroTitle">The <em>Black Box</em> for AI Agents.</h1>
      <p data-i18n="heroSub">Live flight recorder for local coding agents: inspect who owns every port and worktree, verify tamper-evident audit chains, and run safe preflight checks before starting work.</p>
    </div>
    <div class="registry-badge">
      <small data-i18n="activeRegistry">Active Local Registry</small>
      <code id="registryPath">Loading…</code>
    </div>
  </section>

  <section class="kpis" aria-label="Telemetry summary">
    <article id="kpiChain" class="kpi">
      <div class="kpi-label" data-i18n="kpiIntegrity">Recorder Integrity</div>
      <div id="kpiChainVal" class="kpi-value mono">—</div>
      <div id="kpiChainSub" class="kpi-sub">Hash-chained SQLite audit</div>
    </article>
    <article id="kpiLeases" class="kpi">
      <div class="kpi-label" data-i18n="kpiScopes">Recorded Scopes</div>
      <div id="kpiLeasesVal" class="kpi-value mono">—</div>
      <div id="kpiLeasesSub" class="kpi-sub">Total / blocking leases</div>
    </article>
    <article id="kpiDoctor" class="kpi">
      <div class="kpi-label" data-i18n="kpiDoctor">Environment Doctor</div>
      <div id="kpiDoctorVal" class="kpi-value mono">—</div>
      <div id="kpiDoctorSub" class="kpi-sub">Read-only host check</div>
    </article>
    <article class="kpi ok">
      <div class="kpi-label" data-i18n="kpiBoundary">Safety Contract</div>
      <div class="kpi-value mono">NO KILL</div>
      <div class="kpi-sub" data-i18n="kpiBoundarySub">Observe &amp; preflight only · loopback</div>
    </article>
  </section>

  <div class="workspace">
    <div class="stack">
      <section class="panel" aria-label="Live lease ledger">
        <div class="panel-head">
          <div>
            <div class="panel-title" data-i18n="ledgerTitle">Flight Recorder Ledger</div>
          </div>
          <span id="ledgerCount" class="panel-kicker">0 LEASES</span>
        </div>
        <div class="toolbar">
          <input id="searchInput" class="search" type="search" placeholder="Filter by lease ID, project, port, or SHA-256…">
          <div class="chips" role="group" aria-label="Filter leases by state">
            <button class="chip" data-filter="ALL" aria-pressed="true">ALL</button>
            <button class="chip" data-filter="BLOCKING" aria-pressed="false">BLOCKING</button>
            <button class="chip" data-filter="ACTIVE" aria-pressed="false">ACTIVE</button>
            <button class="chip" data-filter="CLOSED" aria-pressed="false">CLOSED</button>
            <button class="chip" data-filter="QUARANTINED" aria-pressed="false">QUARANTINED</button>
          </div>
        </div>
        <div id="leaseList" class="lease-list"></div>
      </section>

      <section id="inspectorPanel" class="panel" aria-label="Lease evidence inspector">
        <div class="panel-head">
          <div class="panel-title" data-i18n="inspectorTitle">Black Box Evidence Inspector</div>
          <span id="inspectorMeta" class="panel-kicker">SELECT A LEASE</span>
        </div>
        <div id="inspectorBody" class="panel-body">
          <div class="empty">
            <h3 data-i18n="inspectorEmptyTitle">No lease selected</h3>
            <p data-i18n="inspectorEmptySub">Click any lease in the ledger above to inspect its exact runtime identity, observations, and hash-chained audit tape.</p>
          </div>
        </div>
      </section>
    </div>

    <div class="stack">
      <section class="panel" aria-label="Live admission preflight">
        <div class="panel-head">
          <div class="panel-title" data-i18n="preflightTitle">Live Safety Brake (Preflight)</div>
          <span class="panel-kicker">READ-ONLY CHECK</span>
        </div>
        <div class="panel-body">
          <form id="preflightForm" class="form-grid">
            <div class="field">
              <label for="pfProject" data-i18n="pfProjectLabel">Project Path</label>
              <input id="pfProject" name="project_path" required placeholder="/path/to/project">
            </div>
            <div class="two-col">
              <div class="field">
                <label for="pfPorts" data-i18n="pfPortsLabel">Ports (comma-separated)</label>
                <input id="pfPorts" name="ports" placeholder="3000, 8080">
              </div>
              <div class="field">
                <label for="pfCandidate" data-i18n="pfCandidateLabel">Candidate SHA-256</label>
                <input id="pfCandidate" name="candidate_digest" placeholder="auto (Git worktree)">
              </div>
            </div>
            <button type="submit" class="btn primary" id="pfSubmit" data-i18n="pfRunBtn">Run Admission Preflight</button>
          </form>
          <div id="pfResult" aria-live="polite"></div>
        </div>
      </section>

      <section class="panel" aria-label="Environment doctor">
        <div class="panel-head">
          <div class="panel-title" data-i18n="doctorTitle">Host Readiness (Doctor)</div>
          <span id="doctorSummary" class="panel-kicker">—</span>
        </div>
        <div id="doctorBody" class="panel-body"></div>
      </section>

      <section class="panel" aria-label="MCP quick connect">
        <div class="panel-head">
          <div class="panel-title" data-i18n="mcpTitle">Connect Any AI Agent (MCP)</div>
          <button id="copyMcpBtn" class="btn" style="min-height:30px;padding:0 10px" data-i18n="copyJson">Copy JSON</button>
        </div>
        <div class="panel-body">
          <p style="margin:0 0 8px;font-size:12px;color:var(--muted)" data-i18n="mcpSub">Paste into Claude Code, Cursor, Codex, or Antigravity so your agent checks the Black Box before running servers or touching ports.</p>
          <pre id="mcpCode" class="code-box">{}</pre>
        </div>
      </section>
    </div>
  </div>
</main>

<div id="toast" class="toast" role="status" aria-live="polite"></div>

<script>
const I18N = {
  en: {
    tag: "BLACK BOX · FLIGHT RECORDER",
    autoRefresh: "Auto 5s",
    refresh: "Refresh",
    eyebrow: "Observe · Verify · Proceed",
    heroTitle: "The <em>Black Box</em> for AI Agents.",
    heroSub: "Live flight recorder for local coding agents: inspect who owns every port and worktree, verify tamper-evident audit chains, and run safe preflight checks before starting work.",
    activeRegistry: "Active Local Registry",
    kpiIntegrity: "Recorder Integrity",
    kpiScopes: "Recorded Scopes",
    kpiDoctor: "Environment Doctor",
    kpiBoundary: "Safety Contract",
    kpiBoundarySub: "Observe & preflight only · loopback",
    ledgerTitle: "Flight Recorder Ledger",
    inspectorTitle: "Black Box Evidence Inspector",
    inspectorEmptyTitle: "No lease selected",
    inspectorEmptySub: "Click any lease in the ledger above to inspect its exact runtime identity, observations, and hash-chained audit tape.",
    preflightTitle: "Live Safety Brake (Preflight)",
    pfProjectLabel: "Project Path",
    pfPortsLabel: "Ports (comma-separated)",
    pfCandidateLabel: "Candidate SHA-256",
    pfRunBtn: "Run Admission Preflight",
    doctorTitle: "Host Readiness (Doctor)",
    mcpTitle: "Connect Any AI Agent (MCP)",
    copyJson: "Copy JSON",
    mcpSub: "Paste into Claude Code, Cursor, Codex, or Antigravity so your agent checks the Black Box before running servers or touching ports.",
  },
  th: {
    tag: "กล่องดำ · BLACK BOX RECORDER",
    autoRefresh: "รีเฟรชอัตโนมัติ 5 วิ",
    refresh: "รีเฟรช",
    eyebrow: "สังเกต · พิสูจน์ · ค่อยไปต่อ",
    heroTitle: "<em>กล่องดำ</em> แห่งโลก AI Agent",
    heroSub: "เครื่องบันทึกหลักฐานสดสำหรับ AI Coding Agent บนเครื่อง: เช็กได้ทันทีว่าใครถือพอร์ตและ worktree ไหนอยู่ ตรวจห่วงโซ่หลักฐาน และเบรกก่อนเริ่มงานชนกัน",
    activeRegistry: "ฐานข้อมูลกล่องดำบนเครื่อง",
    kpiIntegrity: "ความสมบูรณ์ของห่วงโซ่",
    kpiScopes: "รายการที่บันทึกไว้",
    kpiDoctor: "ความพร้อมของเครื่อง",
    kpiBoundary: "ขอบเขตความปลอดภัย",
    kpiBoundarySub: "อ่านและตรวจก่อนเริ่มงานเท่านั้น · ไม่สั่งฆ่าโปรเซส",
    ledgerTitle: "สมุดบันทึกกล่องดำ (Leases)",
    inspectorTitle: "ตัวตรวจหลักฐานรายรายการ",
    inspectorEmptyTitle: "ยังไม่ได้เลือกรายการ",
    inspectorEmptySub: "คลิกรายการด้านบนเพื่อดูตัวตนโปรเซสจริง ผลการสังเกตจาก OS และเทปประวัติที่ล็อกด้วยแฮช SHA-256",
    preflightTitle: "ระบบเบรกนิรภัยสด (Preflight)",
    pfProjectLabel: "พาธโปรเจกต์",
    pfPortsLabel: "พอร์ตที่ต้องการเช็ก (คั่นด้วยลูกน้ำ)",
    pfCandidateLabel: "รหัสแฮชโค้ด SHA-256",
    pfRunBtn: "ตรวจความปลอดภัยก่อนเริ่มงาน",
    doctorTitle: "ผลตรวจเครื่อง (Doctor)",
    mcpTitle: "เชื่อมต่อ AI Agent ผ่าน MCP",
    copyJson: "คัดลอก JSON",
    mcpSub: "นำไปวางใน Claude Code, Cursor, Codex หรือ Antigravity เพื่อให้ AI เช็กกล่องดำก่อนเปิดเซิร์ฟเวอร์หรือแตะพอร์ตทุกครั้ง",
  },
};

const TERMINAL = new Set(["CLOSED", "MISSING", "EXPIRED", "CANCELLED"]);
const state = {
  lang: "en",
  filter: "ALL",
  query: "",
  leases: [],
  selectedId: null,
  auto: true,
  timer: null,
  mcpText: "{}",
  defaultProjectSet: false,
};

const $ = (id) => document.getElementById(id);
function esc(v){
  return String(v ?? "").replace(/[&<>"']/g,(c)=>({"&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;","'":"&#39;"}[c]));
}
function toast(msg){
  const el = $("toast");
  el.textContent = msg;
  el.classList.add("show");
  clearTimeout(el._t);
  el._t = setTimeout(()=>el.classList.remove("show"), 1800);
}
async function copyText(text, label){
  try {
    await navigator.clipboard.writeText(text);
    toast(label || "Copied");
  } catch {
    toast("Copy unavailable");
  }
}

function applyLang(){
  document.documentElement.lang = state.lang;
  const dict = I18N[state.lang];
  document.querySelectorAll("[data-i18n]").forEach((el)=>{
    const key = el.getAttribute("data-i18n");
    if (dict[key]) el.textContent = dict[key];
  });
  document.querySelectorAll("[data-i18n-html]").forEach((el)=>{
    const key = el.getAttribute("data-i18n-html");
    if (dict[key]) el.innerHTML = dict[key];
  });
}

function badgeClass(s){
  if (s === "ACTIVE") return "active";
  if (s === "QUARANTINED" || s === "CLEANUP_BLOCKED") return "danger";
  if (TERMINAL.has(s)) return "terminal";
  return "blocking";
}

function renderLeases(){
  const root = $("leaseList");
  const q = state.query.trim().toLowerCase();
  const filtered = state.leases.filter((l)=>{
    if (state.filter === "BLOCKING" && TERMINAL.has(l.state)) return false;
    if (state.filter !== "ALL" && state.filter !== "BLOCKING" && l.state !== state.filter) return false;
    if (!q) return true;
    const hay = [l.lease_id, l.state, l.project_path, l.worktree_path, l.candidate_digest, (l.declared_ports||[]).join(",")].join(" ").toLowerCase();
    return hay.includes(q);
  });
  $("ledgerCount").textContent = `${filtered.length} / ${state.leases.length} LEASES`;

  if (filtered.length === 0) {
    root.innerHTML = `<div class="empty">
      <h3>${state.leases.length === 0 ? "Black Box is clean and standing by" : "No matching leases"}</h3>
      <p>${state.leases.length === 0
        ? "No active or historical leases are recorded in this registry yet. Start a bounded run or connect your agent via MCP."
        : "Try clearing the search query or switching the state filter."}</p>
      ${state.leases.length === 0 ? "<code>obveri init --format table</code><br><code>obveri run --port 8080 -- python.exe -m http.server 8080</code>" : ""}
    </div>`;
    return;
  }

  root.innerHTML = filtered.map((l)=>{
    const ports = (l.declared_ports && l.declared_ports.length) ? `:${l.declared_ports.join(", :")}` : "no ports";
    const cand = (l.candidate_digest || "").slice(0, 12);
    const sel = l.lease_id === state.selectedId ? " selected" : "";
    return `<button class="lease-item${sel}" data-lease="${esc(l.lease_id)}">
      <div style="min-width:0">
        <div class="lease-id">${esc(l.lease_id)}</div>
        <div class="lease-path">${esc(l.worktree_path || l.project_path || "-")}</div>
      </div>
      <span class="state-badge ${badgeClass(l.state)}">${esc(l.state)}</span>
      <div class="lease-meta">${esc(ports)}<br>${esc(cand)} · G${esc(l.fence_generation)}</div>
    </button>`;
  }).join("");

  root.querySelectorAll("[data-lease]").forEach((btn)=>{
    btn.addEventListener("click", ()=>selectLease(btn.getAttribute("data-lease")));
  });
}

async function selectLease(leaseId){
  state.selectedId = leaseId;
  renderLeases();
  $("inspectorMeta").textContent = leaseId;
  try {
    const res = await fetch(`/api/leases/${encodeURIComponent(leaseId)}`);
    const data = await res.json();
    if (!res.ok) throw new Error(data.error || "Failed to load lease");
    renderInspector(data);
  } catch (err) {
    $("inspectorBody").innerHTML = `<div class="empty"><h3>Unable to inspect lease</h3><p>${esc(err.message)}</p></div>`;
  }
}

function renderInspector(data){
  const l = data.lease;
  const obs = data.observations || [];
  const audit = data.audit || [];
  const idObj = l.resource_identity || {};
  const ports = (l.declared_ports && l.declared_ports.length) ? l.declared_ports.join(", ") : "-";
  $("inspectorBody").innerHTML = `
    <div class="kv-grid">
      <div class="kv"><small>Lease / State</small><div>${esc(l.lease_id)} · <span class="state-badge ${badgeClass(l.state)}">${esc(l.state)}</span></div></div>
      <div class="kv"><small>Owner / Fence</small><div>${esc(l.owner_actor_id)} (${esc(l.owner_session_id)}) · G${esc(l.fence_generation)}</div></div>
      <div class="kv"><small>Worktree</small><div>${esc(l.worktree_path || l.project_path)}</div></div>
      <div class="kv"><small>Declared Ports &amp; PID</small><div>ports: ${esc(ports)} · pid: ${esc(idObj.pid ?? "-")} · ${esc(idObj.containment_id || "-")}</div></div>
      <div class="kv" style="grid-column:1/-1"><small>Candidate SHA-256 (click to copy)</small><div class="copyable" id="copyCand">${esc(l.candidate_digest)}</div></div>
    </div>
    <div class="section-sub">Hash-Chained Audit Tape (${audit.length})</div>
    <div class="timeline">
      ${audit.length ? audit.slice().reverse().slice(0, 12).map((ev)=>{
        const p = ev.payload || {};
        const step = (p.from_state && p.to_state) ? `${p.from_state} → ${p.to_state}` : (p.to_state || p.state || "");
        const detail = [step, p.reason || ev.reason || ""].filter(Boolean).join(" · ");
        const seqNum = ev.sequence ?? ev.seq ?? "-";
        const ts = (ev.occurred_at || ev.created_at || "").replace("T", " ").slice(0, 19);
        return `
        <div class="tape-row">
          <span class="tape-seq">#${esc(seqNum)}</span>
          <div class="tape-ev"><strong>${esc(ev.event_type)}</strong><span>${esc(detail)}</span></div>
          <span class="tape-time">${esc(ts)}</span>
        </div>`;
      }).join("") : `<div class="empty"><p>No audit events recorded.</p></div>`}
    </div>
    <div class="section-sub">OS Observations (${obs.length})</div>
    <div class="timeline">
      ${obs.length ? obs.slice().reverse().slice(0, 6).map((o)=>`
        <div class="tape-row">
          <span class="tape-seq">${esc(o.classification || "OBS")}</span>
          <div class="tape-ev"><strong>${esc(o.source || "observer")}</strong><span>${esc(o.summary || JSON.stringify(o.observed_identity || {}))}</span></div>
          <span class="tape-time">${esc((o.observed_at || "").replace("T"," ").slice(0,19))}</span>
        </div>`).join("") : `<div style="font-size:12px;color:var(--quiet)">No separate OS observation records stored yet.</div>`}
    </div>`;
  const candEl = $("copyCand");
  if (candEl) candEl.addEventListener("click", ()=>copyText(l.candidate_digest, "Candidate SHA-256 copied"));
}

function renderDoctor(doc){
  const summary = doc.summary || {};
  $("doctorSummary").textContent = `${summary.pass || 0} PASS · ${summary.warn || 0} WARN · ${summary.block || 0} BLOCK`;
  const kpi = $("kpiDoctor");
  kpi.className = "kpi " + (doc.ok ? (summary.warn ? "warn" : "ok") : "bad");
  $("kpiDoctorVal").textContent = doc.ok ? "READY" : "BLOCKED";
  $("kpiDoctorSub").textContent = `${summary.pass || 0} pass · ${summary.warn || 0} warn · ${summary.block || 0} block`;
  $("doctorBody").innerHTML = (doc.checks || []).map((c)=>`
    <div class="check-row">
      <span class="check-tag ${esc(c.status)}">${esc(c.status)}</span>
      <div><strong class="mono">${esc(c.name)}</strong><div style="color:var(--muted);margin-top:2px">${esc(c.detail)}</div></div>
    </div>`).join("");
}

async function refreshAll(){
  try {
    const [ovRes, docRes, mcpRes] = await Promise.all([
      fetch("/api/overview"),
      fetch("/api/doctor"),
      fetch("/api/mcp-config"),
    ]);
    const ov = await ovRes.json();
    const doc = await docRes.json();
    const mcp = await mcpRes.json();

    $("registryPath").textContent = ov.registry_path || "-";
    if (!state.defaultProjectSet && ov.cwd) {
      $("pfProject").value = ov.cwd;
      state.defaultProjectSet = true;
    }

    const seal = $("sealPill");
    const kpiChain = $("kpiChain");
    if (ov.status === "VERIFIED") {
      seal.className = "pill ok";
      $("sealText").textContent = "CHAIN VERIFIED";
      kpiChain.className = "kpi ok";
      $("kpiChainVal").textContent = "VERIFIED";
      $("kpiChainSub").textContent = "Hash-chained audit intact";
    } else if (ov.status === "UNINITIALIZED") {
      seal.className = "pill warn";
      $("sealText").textContent = "UNINITIALIZED";
      kpiChain.className = "kpi warn";
      $("kpiChainVal").textContent = "NOT INIT";
      $("kpiChainSub").textContent = "Run `obveri init` to create registry";
    } else {
      seal.className = "pill bad";
      $("sealText").textContent = "FAIL-CLOSED";
      kpiChain.className = "kpi bad";
      $("kpiChainVal").textContent = "BLOCKED";
      $("kpiChainSub").textContent = ov.error || "Integrity verification failed";
    }

    state.leases = ov.leases || [];
    const blocking = ov.summary ? ov.summary.blocking : 0;
    const total = ov.summary ? ov.summary.total : 0;
    $("kpiLeases").className = "kpi " + (blocking > 0 ? "warn" : "ok");
    $("kpiLeasesVal").textContent = `${total} / ${blocking}`;
    $("kpiLeasesSub").textContent = `${total} total · ${blocking} blocking`;

    renderLeases();
    if (!state.selectedId && state.leases.length > 0) {
      const preferred = state.leases.find((l)=>!TERMINAL.has(l.state)) || state.leases[0];
      state.selectedId = preferred.lease_id;
    }
    if (state.selectedId && state.leases.some((l)=>l.lease_id === state.selectedId)) {
      selectLease(state.selectedId);
    }

    renderDoctor(doc);
    state.mcpText = JSON.stringify(mcp, null, 2);
    $("mcpCode").textContent = state.mcpText;
  } catch (err) {
    $("sealPill").className = "pill bad";
    $("sealText").textContent = "OFFLINE";
  }
}

$("preflightForm").addEventListener("submit", async (e)=>{
  e.preventDefault();
  const btn = $("pfSubmit");
  btn.disabled = true;
  const rawPorts = $("pfPorts").value.split(",").map((s)=>s.trim()).filter(Boolean).map(Number);
  const body = {
    project_path: $("pfProject").value.trim(),
    candidate_digest: $("pfCandidate").value.trim() || "auto",
    ports: rawPorts,
  };
  try {
    const res = await fetch("/api/preflight", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(body),
    });
    const data = await res.json();
    if (!res.ok) {
      $("pfResult").innerHTML = `<div class="decision-box block"><div class="decision-head"><span class="decision-verdict">BLOCK · ERROR</span></div><p style="margin:8px 0 0;font-size:12px">${esc(data.error || "Preflight failed")}</p></div>`;
      return;
    }
    const ok = Boolean(data.allowed);
    const blockers = data.blockers || [];
    $("pfResult").innerHTML = `<div class="decision-box ${ok ? "allow" : "block"}">
      <div class="decision-head">
        <span class="decision-verdict">${ok ? "ALLOW · CLEAR TO PROCEED" : "BLOCK · BRAKE ENGAGED"}</span>
        <span class="mono" style="font-size:11px;color:var(--muted)">${esc((data.scope?.candidate_digest || "").slice(0, 12))}…</span>
      </div>
      <div class="mono" style="margin-top:8px;font-size:11px;color:var(--muted)">${esc(data.policy || "")}</div>
      ${blockers.length ? `<ul class="blocker-list">${blockers.map((b)=>`<li><strong>${esc(b.code)}</strong>${esc(b.message || b.reason || JSON.stringify(b))}</li>`).join("")}</ul>` : ""}
    </div>`;
  } catch (err) {
    $("pfResult").innerHTML = `<div class="decision-box block"><span class="decision-verdict">ERROR</span><p style="font-size:12px">${esc(err.message)}</p></div>`;
  } finally {
    btn.disabled = false;
  }
});

$("searchInput").addEventListener("input", (e)=>{ state.query = e.target.value; renderLeases(); });
document.querySelectorAll(".chip").forEach((chip)=>{
  chip.addEventListener("click", ()=>{
    state.filter = chip.getAttribute("data-filter");
    document.querySelectorAll(".chip").forEach((c)=>c.setAttribute("aria-pressed", String(c === chip)));
    renderLeases();
  });
});
$("refreshBtn").addEventListener("click", ()=>{ refreshAll(); toast("Refreshed"); });
$("copyMcpBtn").addEventListener("click", ()=>copyText(state.mcpText, "MCP config copied"));
$("langBtn").addEventListener("click", ()=>{
  state.lang = state.lang === "en" ? "th" : "en";
  applyLang();
});
$("autoRefreshBtn").addEventListener("click", ()=>{
  state.auto = !state.auto;
  $("autoRefreshBtn").setAttribute("aria-pressed", String(state.auto));
  if (state.auto) startPolling(); else clearInterval(state.timer);
});
function startPolling(){
  clearInterval(state.timer);
  state.timer = setInterval(()=>{ if (state.auto && !document.hidden) refreshAll(); }, 5000);
}

applyLang();
refreshAll();
startPolling();
</script>
</body>
</html>
"""
