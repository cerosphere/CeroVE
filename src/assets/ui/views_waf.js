import { api, esc, flash, formatTime, state, uiAlert, uiConfirm } from "./core.js";
import { renderContextNav } from "./tree.js";

const BUILTIN_RULES = [
  ["sqli", "SQL Injection", "UNION SELECT, OR 1=1, SLEEP(), INFORMATION_SCHEMA, OUTFILE"],
  ["xss", "Cross-Site Scripting", "<script, javascript:, event handlers, document.cookie, <iframe"],
  ["lfi", "Path Traversal / LFI", "../, ..\\, /etc/passwd, /proc/self/environ, php://filter"],
  ["rce", "Command Injection", "; id, && whoami, | bash, /bin/sh -c, nc -e, powershell -enc"],
  ["ssrf", "SSRF Metadata", "169.254.169.254, metadata.google.internal, 100.100.100.200"],
  ["scanner_ua", "Scanner User-Agent", "sqlmap, nikto, acunetix, nessus, masscan, nuclei, wpscan"],
  ["bad_methods", "Dangerous Methods", "TRACE, TRACK, DEBUG (returns HTTP 405)"],
  ["cc_limit", "CC / Rate Limit", "Per-site requests/minute per client IP (returns HTTP 429)"],
];

const LIST_DEFS = [
  ["ip_white", "IP Whitelist", "IP or CIDR (e.g. 172.16.1.0/24)", "Always bypass WAF rules"],
  ["ip_black", "IP Blacklist", "IP or CIDR (e.g. 203.0.113.5/32)", "Block in WAF and optionally sync to nftables +waf_ban"],
  ["ua_white", "UA Whitelist", "Substring or * wildcard", "Bypass WAF for matching User-Agent"],
  ["ua_black", "UA Blacklist", "Substring or * wildcard", "Match abusive User-Agent patterns"],
  ["url_white", "URL Whitelist", "Path or * wildcard (e.g. /health*)", "Bypass WAF for matching request paths"],
  ["url_black", "URL Blacklist", "Path or * wildcard (e.g. /*.env)", "Match restricted request paths"],
];

// Minimal offline world landmass silhouettes (equirectangular 0..360 x 0..180)
const WORLD_POLYS = [
  "35,38 55,22 108,20 120,38 106,56 92,72 80,68 72,56 58,52 44,44",
  "94,96 112,92 126,108 122,130 108,154 100,152 96,126 88,112",
  "168,26 196,22 212,30 206,46 184,50 170,42",
  "166,56 194,54 214,68 220,96 206,126 194,128 184,96 168,82",
  "204,24 272,22 308,32 302,52 284,68 262,72 246,84 232,76 218,56 204,44",
  "278,108 308,106 324,124 318,142 290,140 278,124",
];

function fmtCount(n) {
  return Number(n || 0).toLocaleString();
}

function renderStatusStrip(cfg, status) {
  const running = Boolean(status?.running);
  const enabled = Boolean(cfg?.enabled);
  const err = status?.last_error || "";
  const stateCls = err ? "status-error" : running ? "status-running" : "status-stopped";
  const stateLbl = err ? "Bind Error" : running ? "Running" : enabled ? "Starting" : "Disabled";
  const geoLbl = (status?.geoip_loaded || 0) > 0
    ? `${fmtCount(status.geoip_loaded)} GeoIP CIDRs`
    : "No offline GeoIP CSV";
  return `<div class="waf-status-strip">
    <div class="waf-status-meta">
      <span class="status-tag ${stateCls}">${esc(stateLbl)}</span>
      <span>Listen: <code>${esc(status?.listen_addr || cfg?.listen_addr || "0.0.0.0:8088")}</code></span>
      <span>Default: <code>${esc((cfg?.default_mode || "log").toUpperCase())}</code></span>
      <span class="muted-text">${esc(geoLbl)}</span>
      ${err ? `<span class="waf-inline-err">${esc(err)}</span>` : ""}
    </div>
    <div class="action-row">
      <button type="button" class="btn-secondary btn-sm" data-waf-refresh="1">Refresh</button>
      <button type="button" class="${enabled ? "btn-danger" : "btn-primary"} btn-sm" data-waf-toggle-engine="${enabled ? "0" : "1"}">${enabled ? "Disable Engine" : "Enable Engine"}</button>
    </div>
  </div>`;
}

function renderHourlyChart(hourly) {
  const items = Array.isArray(hourly) && hourly.length ? hourly : [];
  const maxVal = Math.max(1, ...items.map((d) => Number(d.count || 0)));
  const w = 600;
  const h = 156;
  const padL = 32;
  const padB = 24;
  const plotW = w - padL - 8;
  const plotH = h - padB - 10;
  const barW = items.length ? Math.max(6, Math.floor(plotW / items.length) - 4) : 12;
  const bars = items.map((d, i) => {
    const val = Number(d.count || 0);
    const bh = val > 0 ? Math.max(3, Math.round((val / maxVal) * plotH)) : 1;
    const x = padL + Math.round((i / Math.max(1, items.length)) * plotW) + 2;
    const y = 10 + (plotH - bh);
    const label = i % 4 === 0 || i === items.length - 1
      ? `<text x="${x + Math.floor(barW / 2)}" y="${h - 6}" text-anchor="middle" class="waf-axis-txt">${esc(d.key)}</text>`
      : "";
    return `<g><rect x="${x}" y="${y}" width="${barW}" height="${bh}" rx="2" class="${val > 0 ? "waf-bar-hit" : "waf-bar-zero"}"><title>${esc(d.key)}: ${val} events</title></rect>${label}</g>`;
  }).join("");
  const total24 = items.reduce((acc, d) => acc + Number(d.count || 0), 0);
  return `<section class="panel waf-card">
    <div class="panel-head"><h2>24h Attack Activity (UTC)</h2><span class="muted-text">${fmtCount(total24)} events</span></div>
    <svg viewBox="0 0 ${w} ${h}" class="waf-chart-svg" role="img" aria-label="24-hour WAF attack activity bar chart">
      <line x1="${padL}" y1="10" x2="${padL}" y2="${10 + plotH}" class="waf-axis-line" />
      <line x1="${padL}" y1="${10 + plotH}" x2="${w - 8}" y2="${10 + plotH}" class="waf-axis-line" />
      <text x="${padL - 4}" y="16" text-anchor="end" class="waf-axis-txt">${maxVal}</text>
      <text x="${padL - 4}" y="${10 + plotH}" text-anchor="end" class="waf-axis-txt">0</text>
      ${bars}
    </svg>
  </section>`;
}

function renderGeoMap(ov, cfg) {
  const pts = ov?.geo_points || [];
  const countries = ov?.countries || [];
  const maxC = Math.max(1, ...countries.map((c) => Number(c.count || 0)));
  const dots = pts.map((p) => {
    const cx = Math.max(4, Math.min(356, ((Number(p.lon) + 180) / 360) * 360));
    const cy = Math.max(4, Math.min(176, ((90 - Number(p.lat)) / 180) * 180));
    const r = Math.min(11, 3.5 + Math.sqrt(Number(p.count || 1)) * 1.4);
    return `<circle cx="${cx.toFixed(1)}" cy="${cy.toFixed(1)}" r="${r.toFixed(1)}" class="waf-map-dot"><title>${esc(p.country_name || p.country)}: ${p.count}</title></circle>`;
  }).join("");
  const polys = WORLD_POLYS.map((pt) => `<polygon points="${pt}" class="waf-map-land" />`).join("");
  const hasCsv = Boolean(cfg?.geoip_csv_path) && (ov?.status?.geoip_loaded || 0) > 0;
  return `<section class="panel waf-card">
    <div class="panel-head"><h2>Attack Origin Map</h2><span class="muted-text">${hasCsv ? "Offline GeoIP CSV" : "GeoIP not configured"}</span></div>
    <svg viewBox="0 0 360 180" class="waf-map-svg" role="img" aria-label="Equirectangular map of WAF event origins">
      <rect x="0" y="0" width="360" height="180" class="waf-map-sea" />
      ${polys}
      ${dots}
    </svg>
    ${countries.length
      ? `<div class="waf-rank-list" style="margin-top:8px;">${countries.slice(0, 5).map((c) => `<div class="waf-rank-row"><span class="waf-rank-key"><code>${esc(c.key)}</code> ${esc(c.extra || "")}</span><span class="waf-rank-bar"><span style="width:${Math.round((c.count / maxC) * 100)}%"></span></span><span class="waf-rank-num">${fmtCount(c.count)}</span></div>`).join("")}</div>`
      : `<p class="helper-text" style="margin:8px 0 0;">${hasCsv ? "No geo-located events recorded yet." : "Set an offline CSV path in Settings (cidr,country_code,country_name,lat,lon) to plot attack origins without external API calls."}</p>`}
  </section>`;
}

function renderTopIps(items) {
  const rows = items || [];
  return `<section class="panel waf-card">
    <div class="panel-head"><h2>Top Source IPs</h2></div>
    <div class="waf-rank-list">
      ${rows.map((r) => `<div class="waf-rank-row waf-rank-ip">
        <span class="waf-rank-key"><code>${esc(r.key)}</code>${r.extra ? ` <span class="muted-text">${esc(r.extra)}</span>` : ""}</span>
        <span class="waf-rank-num">${fmtCount(r.count)}</span>
        <button type="button" class="btn-danger btn-xs" data-waf-ban="${esc(r.key)}">Ban</button>
      </div>`).join("") || `<p class="helper-text">No attack events yet.</p>`}
    </div>
  </section>`;
}

function renderTopBars(title, items, emptyText) {
  const rows = items || [];
  const maxVal = Math.max(1, ...rows.map((r) => Number(r.count || 0)));
  return `<section class="panel waf-card">
    <div class="panel-head"><h2>${esc(title)}</h2></div>
    <div class="waf-rank-list">
      ${rows.map((r) => `<div class="waf-rank-row">
        <span class="waf-rank-key" title="${esc(r.extra ? `${r.extra}${r.key}` : r.key)}"><code>${esc(r.key)}</code></span>
        <span class="waf-rank-bar"><span style="width:${Math.round((r.count / maxVal) * 100)}%"></span></span>
        <span class="waf-rank-num">${fmtCount(r.count)}</span>
      </div>`).join("") || `<p class="helper-text">${esc(emptyText)}</p>`}
    </div>
  </section>`;
}

function renderOverviewTab(cfg, ov) {
  const status = ov?.status || state.wafStatus || { running: false, listen_addr: cfg?.listen_addr || "0.0.0.0:8088", last_error: "", geoip_loaded: 0 };
  const recent = ov?.recent_events || [];
  return `${renderStatusStrip(cfg, status)}
    <div class="waf-kpi-grid">
      <div class="metric-block"><div class="metric-label"><span>Total Requests</span></div><div class="metric-value">${fmtCount(ov?.total_requests)}</div></div>
      <div class="metric-block"><div class="metric-label"><span>Blocked</span></div><div class="metric-value waf-num-danger">${fmtCount(ov?.blocked_requests)}</div></div>
      <div class="metric-block"><div class="metric-label"><span>Logged (Dry-Run)</span></div><div class="metric-value waf-num-warn">${fmtCount(ov?.logged_requests)}</div></div>
      <div class="metric-block"><div class="metric-label"><span>Protected Sites</span></div><div class="metric-value">${fmtCount(ov?.active_sites)} / ${fmtCount(ov?.total_sites)}</div></div>
      <div class="metric-block"><div class="metric-label"><span>Banned IPs</span></div><div class="metric-value">${fmtCount(ov?.banned_ips)}</div></div>
    </div>
    <div class="waf-grid-2">
      ${renderHourlyChart(ov?.hourly_24h)}
      ${renderGeoMap(ov, cfg)}
    </div>
    <div class="waf-grid-3">
      ${renderTopIps(ov?.top_ips)}
      ${renderTopBars("Top Attack Types", ov?.top_types, "No detections recorded.")}
      ${renderTopBars("Top Target URIs", ov?.top_uris, "No targeted paths recorded.")}
    </div>
    <section class="panel">
      <div class="panel-head"><h2>Recent Events</h2><button type="button" class="btn-secondary btn-sm" data-waf-sub="logs">Open Attack Logs</button></div>
      ${renderEventsTable(recent.slice(0, 10))}
    </section>`;
}

function renderSitesTab(cfg) {
  const sites = cfg?.sites || [];
  const ed = state.wafEditSite;
  const stats = state.wafStats || { per_site_requests: {}, per_site_blocked: {} };
  return `<section class="panel">
      <div class="panel-head"><h2>${ed ? `Edit Site: ${esc(ed.name)}` : "Add Protected Site"}</h2>${ed ? `<button type="button" class="btn-secondary btn-sm" data-waf-site-cancel="1">Cancel Edit</button>` : ""}</div>
      <p class="helper-text">Point Cloudflare Tunnel or LAN traffic to the WAF listen port (<code>${esc(cfg?.listen_addr || "0.0.0.0:8088")}</code>). Host header routes requests to the HTTP upstream. Start in <code>Log-Only</code> mode before switching to <code>Block</code>.</p>
      <form id="waf-site-form" class="field-row" style="align-items:end;">
        <input type="hidden" name="id" value="${esc(ed?.id || "")}" />
        <div class="field-group" style="margin:0;"><label>Name</label><input name="name" required placeholder="cerosphere-web" value="${esc(ed?.name || "")}" /></div>
        <div class="field-group" style="margin:0;"><label>Domain (supports *.wildcard)</label><input name="domain" required placeholder="cerosphere.my.id" value="${esc(ed?.domain || "")}" /></div>
        <div class="field-group" style="margin:0;"><label>HTTP Upstream</label><input name="upstream" required placeholder="http://172.16.1.253:80" value="${esc(ed?.upstream || "")}" /></div>
        <div class="field-group" style="margin:0;"><label>Mode</label><select name="mode">
          <option value="log" ${(ed?.mode || cfg?.default_mode || "log") === "log" ? "selected" : ""}>Log-Only</option>
          <option value="block" ${ed?.mode === "block" ? "selected" : ""}>Block</option>
          <option value="off" ${ed?.mode === "off" ? "selected" : ""}>Off (Bypass)</option>
        </select></div>
        <div class="field-group" style="margin:0;"><label>Rate Limit (RPM)</label><input class="in-num" type="number" name="rate_limit_rpm" min="1" max="100000" value="${Number(ed?.rate_limit_rpm || cfg?.default_rate_limit_rpm || 120)}" /></div>
        <div class="field-group" style="margin:0;"><label>Max Body (MiB)</label><input class="in-num" type="number" name="max_body_mb" min="1" max="64" value="${Number(ed?.max_body_mb || cfg?.default_max_body_mb || 16)}" /></div>
        <div class="field-group" style="margin:0;"><label>Comment</label><input name="comment" placeholder="Optional note" value="${esc(ed?.comment || "")}" /></div>
        <label class="check-row" style="margin-bottom:8px;"><input type="checkbox" name="enabled" value="1" ${ed ? (ed.enabled ? "checked" : "") : "checked"} /> Enabled</label>
        <button type="submit" class="btn-primary">${ed ? "Update Site" : "Add Site"}</button>
      </form>
    </section>
    <section class="panel">
      <div class="panel-head"><h2>Protected Sites (${sites.length})</h2></div>
      <div class="table-wrap"><table><thead><tr><th>Name</th><th>Domain</th><th>Upstream</th><th>Mode</th><th>RPM</th><th>Requests / Blocked</th><th>Status</th><th>Actions</th></tr></thead>
      <tbody>${sites.map((s) => {
        const reqs = stats.per_site_requests?.[s.id] || 0;
        const blks = stats.per_site_blocked?.[s.id] || 0;
        const modeCls = s.mode === "block" ? "status-running" : s.mode === "log" ? "status-paused" : "status-stopped";
        return `<tr>
          <td><strong>${esc(s.name)}</strong>${s.comment ? `<br/><span class="muted-text">${esc(s.comment)}</span>` : ""}</td>
          <td><code>${esc(s.domain)}</code></td>
          <td><code>${esc(s.upstream)}</code></td>
          <td><span class="status-tag ${modeCls}">${esc(s.mode)}</span></td>
          <td>${fmtCount(s.rate_limit_rpm)}</td>
          <td>${fmtCount(reqs)} / ${fmtCount(blks)}</td>
          <td><span class="status-tag ${s.enabled ? "status-running" : "status-stopped"}">${s.enabled ? "on" : "off"}</span></td>
          <td><div class="action-row">
            <button type="button" class="btn-secondary btn-xs" data-waf-site-edit="${esc(s.id)}">Edit</button>
            <button type="button" class="btn-danger btn-xs" data-waf-site-del="${esc(s.id)}">Delete</button>
          </div></td>
        </tr>`;
      }).join("") || `<tr><td colspan="8">No sites configured yet. Add your first HTTP upstream above.</td></tr>`}</tbody></table></div>
    </section>`;
}

function renderRulesTab(cfg) {
  const toggles = cfg?.rules || {};
  const custom = cfg?.custom_rules || [];
  return `<section class="panel">
      <div class="panel-head"><h2>Built-in L7 Rule Engines</h2></div>
      <form id="waf-toggles-form">
        <div class="waf-rule-grid">
          ${BUILTIN_RULES.map(([key, title, desc]) => `<label class="waf-rule-card">
            <input type="checkbox" name="${esc(key)}" value="1" ${toggles[key] !== false ? "checked" : ""} />
            <div><strong>${esc(title)}</strong><div class="muted-text">${esc(desc)}</div></div>
          </label>`).join("")}
        </div>
        <div class="action-row" style="margin-top:12px;"><button type="submit" class="btn-primary">Save Built-in Rules</button></div>
      </form>
    </section>
    <section class="panel">
      <div class="panel-head"><h2>Custom Rules (${custom.length})</h2></div>
      <p class="helper-text">Substring or <code>*</code> wildcard match (no regex backtracking risk). Site <code>Log-Only</code> mode always downgrades action to log.</p>
      <form id="waf-custom-rule-form" class="field-row" style="margin-bottom:12px;align-items:end;">
        <div class="field-group" style="margin:0;"><label>Name</label><input name="name" required placeholder="Block wp-login brute" /></div>
        <div class="field-group" style="margin:0;"><label>Field</label><select name="field"><option value="uri">URI</option><option value="query">Query</option><option value="ua">User-Agent</option><option value="header">Header</option><option value="body">Body</option><option value="any">Any</option></select></div>
        <div class="field-group" style="margin:0;"><label>Pattern</label><input name="pattern" required placeholder="/xmlrpc.php" /></div>
        <div class="field-group" style="margin:0;"><label>Risk Label</label><input name="risk_type" value="custom" placeholder="custom" /></div>
        <div class="field-group" style="margin:0;"><label>Action</label><select name="action"><option value="block">Block</option><option value="log">Log</option></select></div>
        <button type="submit" class="btn-primary">Add Rule</button>
      </form>
      <div class="table-wrap"><table><thead><tr><th>Name</th><th>Field</th><th>Pattern</th><th>Risk</th><th>Action</th><th>Status</th><th>Delete</th></tr></thead>
      <tbody>${custom.map((r) => `<tr>
        <td><strong>${esc(r.name)}</strong></td>
        <td><code>${esc(r.field)}</code></td>
        <td><code>${esc(r.pattern)}</code></td>
        <td>${esc(r.risk_type)}</td>
        <td><span class="status-tag ${r.action === "block" ? "status-error" : "status-paused"}">${esc(r.action)}</span></td>
        <td>${r.enabled ? "enabled" : "disabled"}</td>
        <td><button type="button" class="btn-danger btn-xs" data-waf-rule-del="${esc(r.id)}">Delete</button></td>
      </tr>`).join("") || `<tr><td colspan="7">No custom rules defined.</td></tr>`}</tbody></table></div>
    </section>`;
}

function renderListsTab(cfg) {
  const lists = cfg?.lists || {};
  return `<div class="waf-grid-2">
    ${LIST_DEFS.map(([kind, title, placeholder, desc]) => {
      const entries = lists[kind] || [];
      return `<section class="panel waf-card">
        <div class="panel-head"><h2>${esc(title)} (${entries.length})</h2></div>
        <p class="helper-text">${esc(desc)}</p>
        <form class="waf-list-form field-row" data-waf-list-form="${esc(kind)}" style="margin-bottom:10px;align-items:end;">
          <div class="field-group" style="margin:0;flex:1;"><label>Value</label><input name="value" required placeholder="${esc(placeholder)}" /></div>
          <div class="field-group" style="margin:0;"><label>Comment</label><input name="comment" placeholder="Optional" /></div>
          ${kind === "ip_black" ? `<label class="check-row" style="margin-bottom:8px;"><input type="checkbox" name="sync_nft" value="1" checked /> Sync nftables</label>` : ""}
          <button type="submit" class="btn-secondary">Add</button>
        </form>
        <div class="table-wrap"><table><thead><tr><th>Value</th><th>Comment</th><th>Action</th></tr></thead>
        <tbody>${entries.map((e) => `<tr><td><code>${esc(e.value)}</code></td><td>${esc(e.comment || "-")}</td><td><button type="button" class="btn-danger btn-xs" data-waf-list-del="${esc(kind)}|${esc(e.id)}">Remove</button></td></tr>`).join("") || `<tr><td colspan="3">Empty.</td></tr>`}</tbody></table></div>
      </section>`;
    }).join("")}
  </div>`;
}

function renderEventsTable(events) {
  return `<div class="table-wrap"><table><thead><tr><th>Time</th><th>Action</th><th>Source IP</th><th>Country</th><th>Host</th><th>Request</th><th>Risk</th><th>Rule</th><th>Ban</th></tr></thead>
    <tbody>${(events || []).map((ev) => {
      const cls = ev.action === "blocked" ? "status-error" : "status-paused";
      return `<tr>
        <td>${esc(formatTime(ev.ts))}</td>
        <td><span class="status-tag ${cls}">${esc(ev.action)}</span></td>
        <td><code>${esc(ev.client_ip)}</code></td>
        <td>${ev.country ? `<code>${esc(ev.country)}</code>` : "-"}</td>
        <td>${esc(ev.host)}</td>
        <td class="wrap-cell"><code>${esc(ev.method)} ${esc(ev.uri)}</code></td>
        <td>${esc(ev.risk_type)}</td>
        <td class="wrap-cell">${esc(ev.rule_name)}</td>
        <td><button type="button" class="btn-danger btn-xs" data-waf-ban="${esc(ev.client_ip)}">Ban</button></td>
      </tr>`;
    }).join("") || `<tr><td colspan="9">No WAF attack events recorded.</td></tr>`}</tbody></table></div>`;
}

function renderLogsTab() {
  const f = state.wafLogFilter || { action: "all", risk: "all", q: "" };
  const events = state.wafEvents || [];
  return `<section class="panel">
    <div class="panel-head">
      <h2>Attack Logs (${events.length})</h2>
      <div class="action-row">
        <button type="button" class="btn-secondary btn-sm" data-waf-export="1">Export JSON</button>
        <button type="button" class="btn-danger btn-sm" data-waf-clear-logs="1">Clear Logs</button>
      </div>
    </div>
    <form id="waf-log-filter-form" class="field-row" style="margin-bottom:12px;align-items:end;">
      <div class="field-group" style="margin:0;"><label>Action</label><select name="action">
        <option value="all" ${f.action === "all" ? "selected" : ""}>All</option>
        <option value="blocked" ${f.action === "blocked" ? "selected" : ""}>Blocked</option>
        <option value="logged" ${f.action === "logged" ? "selected" : ""}>Logged</option>
      </select></div>
      <div class="field-group" style="margin:0;"><label>Risk Type</label><select name="risk">
        ${["all", "sqli", "xss", "lfi", "rce", "ssrf", "scanner", "method", "cc", "ip_blacklist", "ua_blacklist", "url_blacklist", "custom"].map((k) => `<option value="${k}" ${f.risk === k ? "selected" : ""}>${k}</option>`).join("")}
      </select></div>
      <div class="field-group" style="margin:0;flex:1;"><label>Search IP / Host / URI / Rule</label><input name="q" value="${esc(f.q || "")}" placeholder="Filter events..." /></div>
      <button type="submit" class="btn-primary">Apply Filter</button>
    </form>
    ${renderEventsTable(events)}
  </section>`;
}

function renderSettingsTab(cfg, status) {
  const proxies = (cfg?.trusted_proxies || []).join("\n");
  return `<section class="panel">
    <div class="panel-head"><h2>WAF Engine Settings</h2></div>
    <p class="helper-text">Hot-reloads listener without restarting <code>cero-daemon</code>. Trusted proxies control when <code>CF-Connecting-IP</code> / <code>X-Forwarded-For</code> headers override the peer IP.</p>
    <form id="waf-settings-form" class="waf-settings-grid">
      <label class="check-row" style="grid-column:1 / -1;"><input type="checkbox" name="enabled" value="1" ${cfg?.enabled ? "checked" : ""} /> Enable HTTP/1.1 Reverse Proxy WAF Listener</label>
      <div class="field-group"><label>Listen Address</label><input name="listen_addr" required value="${esc(cfg?.listen_addr || "0.0.0.0:8088")}" placeholder="0.0.0.0:8088" /></div>
      <div class="field-group"><label>Default Site Mode</label><select name="default_mode">
        <option value="log" ${(cfg?.default_mode || "log") === "log" ? "selected" : ""}>Log-Only (recommended initially)</option>
        <option value="block" ${cfg?.default_mode === "block" ? "selected" : ""}>Block</option>
      </select></div>
      <div class="field-group"><label>Default Rate Limit (RPM)</label><input type="number" name="default_rate_limit_rpm" min="1" max="100000" value="${Number(cfg?.default_rate_limit_rpm || 120)}" /></div>
      <div class="field-group"><label>Default Max Body (MiB)</label><input type="number" name="default_max_body_mb" min="1" max="64" value="${Number(cfg?.default_max_body_mb || 16)}" /></div>
      <div class="field-group"><label>Block HTTP Status</label><select name="block_status">
        ${[403, 400, 406, 429, 444].map((c) => `<option value="${c}" ${Number(cfg?.block_status || 403) === c ? "selected" : ""}>${c}${c === 444 ? " (Close Socket)" : ""}</option>`).join("")}
      </select></div>
      <div class="field-group"><label>Max Retained Events</label><input type="number" name="max_events" min="100" max="20000" value="${Number(cfg?.max_events || 2000)}" /></div>
      <div class="field-group" style="grid-column:1 / -1;"><label>Offline GeoIP CSV Path (optional, format: <code>cidr,country_code,country_name,lat,lon</code>)</label><input name="geoip_csv_path" value="${esc(cfg?.geoip_csv_path || "")}" placeholder="/var/lib/cero-ve/geoip.csv" /></div>
      <div class="field-group" style="grid-column:1 / -1;"><label>Trusted Proxy CIDRs (one per line)</label><textarea name="trusted_proxies" rows="5">${esc(proxies)}</textarea></div>
      <div class="action-row" style="grid-column:1 / -1;">
        <button type="submit" class="btn-primary">Save Settings</button>
        <span class="muted-text">${status?.geoip_loaded ? `Loaded ${fmtCount(status.geoip_loaded)} GeoIP rows` : "GeoIP offline CSV not loaded"}</span>
      </div>
    </form>
  </section>`;
}

export function renderWafView() {
  const sub = state.wafSubTab || "overview";
  const cfg = state.wafConfig;
  const ov = state.wafOverview;
  const status = ov?.status || state.wafStatus;
  if (!cfg && !ov) {
    return `<section class="panel"><p class="helper-text">Loading WAF configuration...</p></section>`;
  }
  const tabs = [
    ["overview", "Overview"],
    ["sites", `Sites (${(cfg?.sites || []).length})`],
    ["rules", "Rules"],
    ["lists", "IP / UA / URL"],
    ["logs", "Attack Logs"],
    ["settings", "Settings"],
  ];
  let body = "";
  if (sub === "overview") body = renderOverviewTab(cfg, ov);
  else if (sub === "sites") body = renderSitesTab(cfg);
  else if (sub === "rules") body = renderRulesTab(cfg);
  else if (sub === "lists") body = renderListsTab(cfg);
  else if (sub === "logs") body = renderLogsTab();
  else body = renderSettingsTab(cfg, status);
  return `<div class="sub-tabs">${tabs.map(([k, lbl]) => `<button type="button" class="sub-tab ${sub === k ? "active" : ""}" data-waf-sub="${k}">${esc(lbl)}</button>`).join("")}</div>${body}`;
}

async function reloadWafState(renderMain) {
  const f = state.wafLogFilter || { action: "all", risk: "all", q: "" };
  const qs = new URLSearchParams({ limit: "300", action: f.action || "all", risk: f.risk || "all", q: f.q || "" });
  const [ovR, cfgR, evR] = await Promise.all([
    api("/waf/overview").catch(() => null),
    api("/waf/config").catch(() => null),
    api(`/waf/events?${qs.toString()}`).catch(() => null),
  ]);
  if (ovR?.data) state.wafOverview = ovR.data;
  if (cfgR?.data) state.wafConfig = cfgR.data;
  if (cfgR?.status) state.wafStatus = cfgR.status;
  if (cfgR?.stats) state.wafStats = cfgR.stats;
  if (evR?.data) state.wafEvents = evR.data;
  renderContextNav();
  renderMain();
}

export async function handleWafClick(e, ctx) {
  const { renderMain } = ctx;
  const subBtn = e.target.closest("[data-waf-sub]");
  if (subBtn) {
    state.wafSubTab = subBtn.dataset.wafSub;
    await reloadWafState(renderMain);
    return true;
  }
  if (e.target.closest("[data-waf-refresh]")) {
    await reloadWafState(renderMain);
    flash("WAF data refreshed.");
    return true;
  }
  const togBtn = e.target.closest("[data-waf-toggle-engine]");
  if (togBtn) {
    const enabled = togBtn.dataset.wafToggleEngine === "1";
    try {
      await api("/waf/settings", "PUT", { enabled });
      flash(enabled ? "WAF engine enabled." : "WAF engine disabled.");
      await reloadWafState(renderMain);
    } catch (err) { await uiAlert("WAF Toggle Failed", err.message); }
    return true;
  }
  const banBtn = e.target.closest("[data-waf-ban]");
  if (banBtn) {
    const ip = banBtn.dataset.wafBan;
    if (!(await uiConfirm("Ban Source IP", `Add '${ip}' to WAF IP Blacklist and sync to nftables +waf_ban (web ports only)?`))) return true;
    try {
      const r = await api("/waf/ban", "POST", { ip, comment: "Banned from WAF UI", sync_nft: true });
      const msg = r.nft_synced
        ? `Banned ${ip} (synced to nftables +waf_ban).`
        : r.nft_error
          ? `Banned ${ip} in WAF (nftables sync failed: ${r.nft_error}).`
          : `Banned ${ip} in WAF.`;
      flash(msg);
      await reloadWafState(renderMain);
    } catch (err) { await uiAlert("Ban IP Failed", err.message); }
    return true;
  }
  const editSiteBtn = e.target.closest("[data-waf-site-edit]");
  if (editSiteBtn) {
    const site = (state.wafConfig?.sites || []).find((s) => s.id === editSiteBtn.dataset.wafSiteEdit);
    if (site) {
      state.wafEditSite = site;
      renderMain();
    }
    return true;
  }
  if (e.target.closest("[data-waf-site-cancel]")) {
    state.wafEditSite = null;
    renderMain();
    return true;
  }
  const delSiteBtn = e.target.closest("[data-waf-site-del]");
  if (delSiteBtn) {
    const id = delSiteBtn.dataset.wafSiteDel;
    if (!(await uiConfirm("Delete WAF Site", `Remove protected site '${id}'?`))) return true;
    try {
      await api(`/waf/sites/${encodeURIComponent(id)}`, "DELETE");
      if (state.wafEditSite?.id === id) state.wafEditSite = null;
      flash("WAF site removed.");
      await reloadWafState(renderMain);
    } catch (err) { await uiAlert("Delete Site Failed", err.message); }
    return true;
  }
  const delRuleBtn = e.target.closest("[data-waf-rule-del]");
  if (delRuleBtn) {
    const id = delRuleBtn.dataset.wafRuleDel;
    try {
      await api(`/waf/rules/custom/${encodeURIComponent(id)}`, "DELETE");
      flash("Custom rule deleted.");
      await reloadWafState(renderMain);
    } catch (err) { await uiAlert("Delete Rule Failed", err.message); }
    return true;
  }
  const delListBtn = e.target.closest("[data-waf-list-del]");
  if (delListBtn) {
    const [kind, id] = delListBtn.dataset.wafListDel.split("|");
    try {
      await api(`/waf/lists/${encodeURIComponent(kind)}/${encodeURIComponent(id)}`, "DELETE");
      flash("List entry removed.");
      await reloadWafState(renderMain);
    } catch (err) { await uiAlert("Remove Entry Failed", err.message); }
    return true;
  }
  if (e.target.closest("[data-waf-clear-logs]")) {
    if (!(await uiConfirm("Clear WAF Logs", "Delete all recorded WAF attack events and reset counters?"))) return true;
    try {
      await api("/waf/events", "DELETE");
      flash("WAF logs and counters cleared.");
      await reloadWafState(renderMain);
    } catch (err) { await uiAlert("Clear Logs Failed", err.message); }
    return true;
  }
  if (e.target.closest("[data-waf-export]")) {
    const blob = new Blob([JSON.stringify(state.wafEvents || [], null, 2)], { type: "application/json" });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = `cero-waf-events-${new Date().toISOString().slice(0, 10)}.json`;
    a.click();
    setTimeout(() => URL.revokeObjectURL(url), 1000);
    return true;
  }
  return false;
}

export async function handleWafSubmit(e, formId, ctx) {
  const { renderMain } = ctx;
  if (formId === "waf-site-form") {
    e.preventDefault();
    const fd = new FormData(e.target);
    try {
      await api("/waf/sites", "POST", {
        id: String(fd.get("id") || "").trim() || null,
        name: String(fd.get("name") || "").trim(),
        domain: String(fd.get("domain") || "").trim(),
        upstream: String(fd.get("upstream") || "").trim(),
        mode: String(fd.get("mode") || "log"),
        rate_limit_rpm: Number(fd.get("rate_limit_rpm") || 120),
        max_body_mb: Number(fd.get("max_body_mb") || 16),
        comment: String(fd.get("comment") || "").trim(),
        enabled: fd.get("enabled") === "1",
      });
      state.wafEditSite = null;
      flash("WAF site saved.");
      await reloadWafState(renderMain);
    } catch (err) { await uiAlert("Save Site Failed", err.message); }
    return true;
  }
  if (formId === "waf-toggles-form") {
    e.preventDefault();
    const fd = new FormData(e.target);
    const body = {};
    for (const [k] of BUILTIN_RULES) body[k] = fd.get(k) === "1";
    try {
      await api("/waf/rules/toggles", "PUT", body);
      flash("Built-in WAF rules saved.");
      await reloadWafState(renderMain);
    } catch (err) { await uiAlert("Save Rules Failed", err.message); }
    return true;
  }
  if (formId === "waf-custom-rule-form") {
    e.preventDefault();
    const fd = new FormData(e.target);
    try {
      await api("/waf/rules/custom", "POST", {
        name: String(fd.get("name") || "").trim(),
        field: String(fd.get("field") || "uri"),
        pattern: String(fd.get("pattern") || "").trim(),
        risk_type: String(fd.get("risk_type") || "custom").trim(),
        action: String(fd.get("action") || "block"),
        enabled: true,
      });
      e.target.reset();
      flash("Custom rule added.");
      await reloadWafState(renderMain);
    } catch (err) { await uiAlert("Add Rule Failed", err.message); }
    return true;
  }
  const listKind = e.target.dataset?.wafListForm;
  if (listKind) {
    e.preventDefault();
    const fd = new FormData(e.target);
    const value = String(fd.get("value") || "").trim();
    const comment = String(fd.get("comment") || "").trim();
    try {
      if (listKind === "ip_black" && fd.get("sync_nft") === "1") {
        const r = await api("/waf/ban", "POST", { ip: value, comment, sync_nft: true });
        flash(r.nft_synced ? `Added ${value} (synced to +waf_ban).` : `Added ${value}${r.nft_error ? ` (nftables: ${r.nft_error})` : ""}.`);
      } else {
        await api(`/waf/lists/${encodeURIComponent(listKind)}`, "POST", { value, comment });
        flash("List entry added.");
      }
      e.target.reset();
      await reloadWafState(renderMain);
    } catch (err) { await uiAlert("Add Entry Failed", err.message); }
    return true;
  }
  if (formId === "waf-log-filter-form") {
    e.preventDefault();
    const fd = new FormData(e.target);
    state.wafLogFilter = {
      action: String(fd.get("action") || "all"),
      risk: String(fd.get("risk") || "all"),
      q: String(fd.get("q") || "").trim(),
    };
    await reloadWafState(renderMain);
    return true;
  }
  if (formId === "waf-settings-form") {
    e.preventDefault();
    const fd = new FormData(e.target);
    const trusted = String(fd.get("trusted_proxies") || "")
      .split(/[\n,]/)
      .map((s) => s.trim())
      .filter(Boolean);
    try {
      await api("/waf/settings", "PUT", {
        enabled: fd.get("enabled") === "1",
        listen_addr: String(fd.get("listen_addr") || "0.0.0.0:8088").trim(),
        default_mode: String(fd.get("default_mode") || "log"),
        default_rate_limit_rpm: Number(fd.get("default_rate_limit_rpm") || 120),
        default_max_body_mb: Number(fd.get("default_max_body_mb") || 16),
        block_status: Number(fd.get("block_status") || 403),
        max_events: Number(fd.get("max_events") || 2000),
        geoip_csv_path: String(fd.get("geoip_csv_path") || "").trim(),
        trusted_proxies: trusted,
      });
      flash("WAF settings saved.");
      await reloadWafState(renderMain);
    } catch (err) { await uiAlert("Save Settings Failed", err.message); }
    return true;
  }
  return false;
}
