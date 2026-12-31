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
  ["cc_limit", "CC / Rate Limit", "Per-site sliding-window RPM per client IP (returns HTTP 429)"],
  ["response_leak_check", "Response Leak Check", "Block/log leaked SQLSTATE, PHP Fatal, tracebacks, private keys"],
];

const LIST_DEFS = [
  ["ip_white", "IP Whitelist", "IP or CIDR (e.g. 172.16.1.0/24)", "Always bypass WAF rules"],
  ["ip_black", "IP Blacklist", "IP or CIDR (e.g. 203.0.113.5/32)", "Block in WAF and optionally sync to nftables +waf_ban"],
  ["ua_white", "UA Whitelist", "Substring or * wildcard", "Bypass WAF for matching User-Agent"],
  ["ua_black", "UA Blacklist", "Substring or * wildcard", "Match abusive User-Agent patterns"],
  ["url_white", "URL Whitelist", "Path or * wildcard (e.g. /health*)", "Bypass WAF for matching request paths"],
  ["url_black", "URL Blacklist", "Path or * wildcard (e.g. /*.env)", "Match restricted request paths"],
];

// Natural Earth 110m land (CC0), equirectangular 720x300, lat 84..-58
const WORLD_LAND_D = "M224,291L230,293L222,295L211,289L218,292L221,288ZM243,285L244,287L238,287ZM501,282L497,283L498,280L501,281ZM651,264L657,264L656,269L652,269L649,264ZM706,264L708,265L705,269L706,270L703,271L699,276L693,275L694,273L701,268L704,264ZM709,254L714,257L717,257L716,260L714,260L710,266L709,265L710,262L708,261L709,256L705,250L709,252ZM694,224L691,223L688,220ZM460,206L461,211L459,211L455,228L454,230L451,232L448,230L447,226L449,219L448,214L449,212L455,208L458,203ZM647,207L651,209L653,218L658,221L659,225L661,225L666,233L667,237L666,244L660,257L653,260L650,259L650,258L647,259L641,258L639,254L636,253L636,250L634,252L636,247L632,251L629,246L623,244L612,246L607,249L600,249L596,252L590,250L591,244L587,233L588,234L587,232L588,233L587,229L588,223L588,225L593,221L602,219L606,212L608,214L607,213L611,208L614,207L619,209L621,204L625,203L624,201L625,201L631,203L633,203L634,204L631,209L640,215L643,212L645,200ZM609,199L607,199L608,197L615,195ZM577,192L582,191L591,195L589,196L571,192L572,190ZM664,189L660,191L657,190L660,188L662,189L663,186L665,187ZM621,184L622,186L616,185L616,183ZM628,180L629,183L631,185L633,182L637,181L649,186L655,190L654,193L661,200L656,199L649,194L645,197L638,195L635,195L637,193L636,189L627,185L626,186L624,183L627,182L624,182L621,179L625,178ZM610,174L607,177L600,177L602,180L607,179L603,181L606,189L604,189L605,187L603,187L602,183L601,184L601,189L599,189L599,185L598,183L600,176L602,175L606,176ZM617,175L616,179L615,175L616,173ZM572,190L569,190L565,186L551,166L555,166L568,177L567,179L572,184ZM596,174L598,176L596,176L592,186L580,184L578,175L586,171L593,163L598,166L595,171ZM613,160L613,162L612,164L612,162L611,163L611,166L608,164L607,161L604,162L607,159L608,160L611,158L611,157ZM522,164L521,165L520,163L520,157L524,162ZM608,156L606,158L605,157L606,154L607,154L607,156L608,154ZM611,152L612,154L610,154L610,156L609,151ZM603,138L604,138L605,141L603,144L603,147L608,148L608,151L606,149L601,148L602,147L600,146L600,143L601,144L601,138ZM215,135L220,136L223,138L219,139L217,140L211,139L215,138L213,136ZM581,138L577,138L577,137L582,135ZM201,129L211,135L204,136L206,134L203,132L196,130L190,131L195,128ZM602,129L601,131L600,128L603,124ZM629,105L628,107L625,108L626,106ZM391,97L390,100L385,98L385,97ZM378,90L379,95L378,95L376,91ZM642,99L641,103L634,104L632,107L630,104L622,106L624,107L623,111L620,111L621,109L619,107L625,103L631,102L633,99L635,100L639,97L640,92L643,90L644,95ZM648,84L651,84L651,86L646,89L643,87L642,90L640,90L640,88L643,86L644,81ZM113,75L109,74L103,70L108,71ZM248,70L246,72L253,73L252,75L254,75L255,77L254,79L252,79L252,77L249,78L247,77L241,77L245,70L249,68ZM95,63L97,63L96,66L98,67L94,65ZM647,70L649,74L646,73L645,76L647,80L645,79L644,80L643,65L645,63ZM346,67L340,68L342,66L341,64L347,61L349,62ZM54,57L52,58L51,56L56,56ZM354,54L352,56L356,56L354,59L356,59L361,66L363,66L363,69L350,72L348,71L353,69L349,68L352,67L351,64L354,65L354,63L350,62L350,60L349,61L348,57L350,54ZM190,39L200,43L194,42L189,44L186,43L188,39ZM331,37L331,38L333,40L323,43L314,42L316,41L312,40L316,39L311,39L316,37L319,39ZM208,36L206,35L210,34ZM10,37L16,36L20,38L15,39L14,42L3,39L3,38L0,38L1,39L0,40L0,32L10,35ZM169,31L160,31L164,29ZM179,31L179,33L182,31L185,35L189,32L189,30L195,30L197,31L196,34L197,35L193,37L188,37L185,41L174,46L171,53L174,53L175,57L195,61L196,65L200,69L203,66L200,62L207,58L203,53L205,51L204,46L212,46L217,48L221,48L221,53L225,54L231,50L237,57L236,58L245,62L248,65L249,67L240,71L227,71L218,79L230,73L232,74L230,76L231,80L237,81L239,78L240,80L229,85L228,85L228,84L231,82L226,82L219,87L220,89L213,91L216,91L212,91L210,95L209,94L210,96L208,99L207,95L207,97L206,97L209,102L197,111L200,121L199,124L197,123L194,116L192,114L190,115L187,113L182,113L182,116L180,116L172,115L167,118L165,120L164,130L167,137L171,139L176,138L178,137L179,133L186,132L182,144L190,144L193,145L192,154L197,159L201,157L206,159L210,154L216,151L218,152L216,153L217,158L218,157L217,154L220,152L224,155L230,156L236,155L235,155L235,156L238,158L246,165L252,165L257,169L260,174L259,178L263,178L263,180L264,179L270,181L271,183L280,184L289,188L291,193L290,196L283,205L281,215L278,224L276,226L271,227L265,230L262,238L252,250L248,251L243,249L246,255L242,259L235,259L236,263L235,264L230,264L230,266L233,267L230,269L229,273L225,274L225,275L229,277L228,279L222,285L224,288L218,289L218,291L210,288L209,280L212,277L209,276L211,271L214,271L215,267L213,266L213,269L211,269L214,260L213,256L217,246L220,219L217,214L208,208L200,193L198,190L197,187L200,183L198,182L198,180L206,169L204,160L201,159L199,160L200,162L198,162L189,156L189,154L185,149L178,148L171,143L167,144L153,139L149,135L148,129L136,116L134,112L130,110L131,114L141,128L140,129L136,125L135,123L130,119L132,117L129,115L125,108L119,104L111,92L112,81L111,76L114,76L115,78L114,74L105,70L104,67L102,66L92,55L66,49L64,49L64,51L57,52L59,48L52,52L53,53L52,55L43,59L30,63L45,56L46,53L36,54L36,51L32,51L28,48L31,44L38,43L37,41L38,41L30,41L24,39L31,37L37,38L26,33L36,29L47,27L87,32L100,29L102,30L104,29L108,31L111,29L111,31L117,30L132,33L129,34L140,34L142,35L144,34L142,33L144,32L148,32L157,35L163,34L163,33L165,33L168,33L168,35L172,32L167,29L167,27L170,26L177,29L175,30ZM132,23L131,24L140,23L144,26L145,25L143,23L147,23L149,24L151,27L158,30L155,31L155,32L148,31L133,33L125,30L135,29L124,28L123,28L128,27L121,26L124,24ZM207,23L201,24L198,23ZM187,23L188,24L195,22L199,24L199,25L204,24L212,27L216,26L226,31L222,32L236,36L232,40L227,37L224,37L224,39L231,44L230,45L222,43L228,47L218,45L210,41L205,42L203,41L204,39L212,39L214,34L202,29L190,30L183,29L181,28L183,27L180,27L180,25L181,23L188,22ZM159,21L165,22L164,23L167,24L167,26L161,27L155,24L159,24L157,22ZM647,23L640,22L644,21ZM174,24L169,25L168,22L171,21L179,21ZM119,27L114,28L108,26L112,22L110,21L125,21L129,22L122,24ZM173,19L166,19L170,18ZM650,18L649,19L638,20L634,18L638,17ZM163,15L165,16L164,19L155,18L155,16ZM144,16L149,18L136,20L132,20L136,19L125,19L129,16L142,18L139,16ZM475,28L467,28L463,25L472,20L471,19L482,16L498,16L477,20L471,25L471,26ZM171,15L177,15L182,18L198,18L200,19L180,20L175,19L172,16L166,15ZM128,13L126,16L114,17L122,14ZM574,15L588,17L579,21L586,21L587,23L591,22L606,23L607,22L614,22L617,23L618,25L617,25L623,28L625,26L640,26L638,24L641,24L659,25L666,28L678,28L679,30L682,31L696,30L699,32L702,32L700,30L701,29L711,30L720,32L720,40L715,41L719,44L718,46L707,47L701,51L698,49L687,51L684,54L686,56L686,59L683,61L684,62L681,63L680,65L677,66L674,70L671,60L672,58L674,55L687,48L689,45L680,50L679,47L673,48L668,51L670,53L663,53L663,52L660,51L644,53L630,62L636,64L640,63L643,67L640,75L636,80L630,86L627,87L625,86L615,93L619,100L618,103L613,105L612,100L614,100L609,97L611,94L609,93L602,95L604,92L603,91L596,95L595,96L598,98L605,98L605,99L602,100L598,104L604,111L603,113L604,114L603,118L597,126L592,129L582,132L581,134L580,135L580,132L577,132L572,136L571,137L578,145L579,149L578,153L570,159L570,157L567,155L565,152L562,151L562,149L560,149L558,158L566,166L568,175L563,172L560,164L557,160L557,161L558,153L554,142L551,144L548,144L549,139L543,129L541,129L541,131L534,132L533,135L524,142L521,144L520,156L515,161L507,144L505,132L501,133L493,124L483,124L475,123L473,120L469,122L463,119L460,114L456,114L462,125L462,123L463,123L464,127L468,127L473,122L474,126L480,130L476,135L475,137L471,141L465,143L464,145L457,148L447,151L445,142L438,132L437,127L429,118L430,115L428,119L425,114L431,127L431,129L434,131L435,138L439,144L447,151L445,153L449,155L462,152L462,155L455,169L441,183L438,187L438,191L441,200L442,209L439,213L430,219L431,228L425,232L424,238L416,247L412,249L405,249L399,251L397,250L396,244L390,235L389,224L384,216L384,211L387,200L384,188L378,180L379,170L377,167L372,168L369,164L356,168L342,167L335,162L330,154L327,152L325,146L327,143L328,139L326,131L331,122L341,114L341,109L346,105L348,102L356,103L363,100L379,99L382,100L381,106L398,114L400,112L400,109L403,108L418,112L422,111L428,112L432,104L432,100L425,101L415,100L412,94L418,90L422,91L427,89L437,91L441,91L443,89L433,82L438,78L430,80L433,82L428,84L425,82L427,80L421,79L418,83L415,88L418,91L413,93L410,91L407,92L409,93L408,93L405,92L408,98L406,97L406,101L405,101L399,92L399,89L386,81L385,82L385,84L397,93L394,92L394,95L392,97L391,93L378,84L373,86L366,86L366,89L362,91L359,94L360,96L356,100L351,100L349,102L347,99L342,100L341,87L344,85L356,86L357,84L358,80L351,76L351,75L357,75L356,72L358,73L363,72L363,70L368,68L369,65L376,64L378,63L376,60L377,57L381,55L381,57L382,58L379,60L382,63L385,62L388,64L395,62L399,62L403,61L403,56L405,55L408,57L409,54L407,52L418,51L416,50L406,51L403,49L403,44L411,40L408,38L404,39L403,41L396,45L394,48L398,51L394,53L392,59L386,61L381,52L377,54L371,54L370,47L381,41L390,34L398,30L409,27L416,27L423,29L420,29L422,31L433,32L442,35L442,36L437,38L426,37L430,38L430,41L434,43L433,41L434,40L439,41L441,41L440,39L444,37L448,38L449,36L447,33L453,33L454,34L451,35L451,36L453,37L467,32L469,32L467,33L478,32L480,33L482,32L480,31L481,30L497,34L498,33L494,31L493,27L498,24L505,24L504,27L506,29L505,32L507,33L503,37L505,38L510,34L509,33L510,32L507,30L509,28L506,27L510,25L509,24L511,25L511,27L513,27L512,26L515,25L523,26L521,22L534,21L532,20L534,19L562,16L569,13ZM458,90L461,92L459,93L458,95L458,98L462,100L468,99L468,95L465,93L466,91L469,91L467,88L466,91L465,87L461,83L466,82L466,78L458,79L453,83ZM409,13L401,13L403,13L402,12L406,12ZM168,13L164,13L163,11ZM160,12L161,13L150,12L152,11L149,10ZM570,12L559,13L564,10L571,11ZM397,9L403,11L398,11L394,15L392,15L381,9ZM411,8L415,8L406,10L395,8ZM462,7L455,8L450,7ZM560,11L550,10L542,8L552,6L560,9ZM186,9L188,10L178,12L174,12L172,11L174,10L167,8L171,6L175,6ZM223,2L236,3L225,5L229,5L218,9L206,10L209,10L208,11L209,12L200,14L204,15L199,17L181,16L181,15L184,14L183,13L190,14L184,12L190,10L186,8L196,7L185,7L177,4L201,2ZM306,1L318,3L296,4L316,5L314,6L328,4L336,6L320,8L325,8L321,11L321,13L323,15L317,16L320,17L321,18L319,19L321,21L317,21L318,22L313,23L315,25L310,25L316,26L316,28L313,29L309,27L310,28L307,29L315,29L305,33L296,34L292,37L280,39L278,43L274,45L275,47L273,50L263,49L257,43L252,36L257,32L258,30L251,30L251,28L257,28L248,26L251,24L243,18L223,17L217,15L226,14L213,13L229,10L229,9L224,8L236,6L235,5L259,3L271,5L266,3L283,1Z";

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
      <span>Mode: <code>${esc(status?.mode === "standalone" ? "cero-waf" : "embedded")}</code></span>
      <span>Listen: <code>${esc(status?.tls_enabled ? "https://" : "http://")}${esc(status?.listen_addr || cfg?.listen_addr || "0.0.0.0:8088")}</code></span>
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
  const latY = (lat) => ((84 - Math.max(-58, Math.min(84, Number(lat)))) / 142) * 300;
  const dots = pts.map((p) => {
    const cx = Math.max(4, Math.min(716, ((Number(p.lon) + 180) / 360) * 720));
    const cy = Math.max(4, Math.min(296, latY(p.lat)));
    const core = Math.min(6, 2.6 + Math.sqrt(Number(p.count || 1)) * 0.55);
    const halo = Math.min(14, core * 2.5);
    const tip = `${esc(p.country_name || p.country)}: ${p.count}`;
    return `<g><circle cx="${cx.toFixed(1)}" cy="${cy.toFixed(1)}" r="${halo.toFixed(1)}" class="waf-map-halo" /><circle cx="${cx.toFixed(1)}" cy="${cy.toFixed(1)}" r="${core.toFixed(1)}" class="waf-map-dot"><title>${tip}</title></circle></g>`;
  }).join("");
  const hasCsv = Boolean(cfg?.geoip_csv_path) && (ov?.status?.geoip_loaded || 0) > 0;
  return `<section class="panel waf-card">
    <div class="panel-head"><h2>Attack Origin Map</h2><span class="muted-text">${hasCsv ? "Offline GeoIP CSV" : "GeoIP offline"}</span></div>
    <svg viewBox="0 0 720 300" class="waf-map-svg" role="img" aria-label="Equirectangular world map of WAF event origins">
      <rect x="0" y="0" width="720" height="300" class="waf-map-sea" />
      <g class="waf-map-grid">
        <line x1="0" y1="${latY(60).toFixed(1)}" x2="720" y2="${latY(60).toFixed(1)}" />
        <line x1="0" y1="${latY(30).toFixed(1)}" x2="720" y2="${latY(30).toFixed(1)}" />
        <line x1="0" y1="${latY(0).toFixed(1)}" x2="720" y2="${latY(0).toFixed(1)}" />
        <line x1="0" y1="${latY(-30).toFixed(1)}" x2="720" y2="${latY(-30).toFixed(1)}" />
        <line x1="180" y1="0" x2="180" y2="300" />
        <line x1="360" y1="0" x2="360" y2="300" />
        <line x1="540" y1="0" x2="540" y2="300" />
      </g>
      <path d="${WORLD_LAND_D}" class="waf-map-land" />
      ${dots}
    </svg>
    ${countries.length
      ? `<div class="waf-rank-list" style="margin-top:10px;">${countries.slice(0, 5).map((c) => `<div class="waf-rank-row"><span class="waf-rank-key"><code>${esc(c.key)}</code> ${esc(c.extra || "")}</span><span class="waf-rank-bar"><span style="width:${Math.round((c.count / maxC) * 100)}%"></span></span><span class="waf-rank-num">${fmtCount(c.count)}</span></div>`).join("")}</div>`
      : `<div class="waf-map-foot"><span class="muted-text">${hasCsv ? "No geo-located events recorded yet." : "Set an offline CSV in Settings (cidr,country_code,country_name,lat,lon) to plot origins."}</span>${hasCsv ? "" : `<button type="button" class="btn-secondary btn-xs" data-waf-sub="settings">Settings</button>`}</div>`}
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

function renderTempBans(bans) {
  if (!Array.isArray(bans) || !bans.length) return "";
  return `<section class="panel">
    <div class="panel-head"><h2>Active Temporary Auto-Bans (${bans.length})</h2></div>
    <div class="table-wrap"><table><thead><tr><th>IP</th><th>Trigger</th><th>Hits</th><th>Expires</th><th>Action</th></tr></thead>
    <tbody>${bans.map((b) => `<tr>
      <td><code>${esc(b.ip)}</code></td>
      <td>${esc(b.reason)}</td>
      <td>${fmtCount(b.hits)}</td>
      <td>${esc(formatTime(b.expires_at))}</td>
      <td><button type="button" class="btn-secondary btn-xs" data-waf-temp-unban="${esc(b.ip)}">Release</button></td>
    </tr>`).join("")}</tbody></table></div>
  </section>`;
}

function renderOverviewTab(cfg, ov) {
  const status = ov?.status || state.wafStatus || { running: false, listen_addr: cfg?.listen_addr || "0.0.0.0:8088", last_error: "", geoip_loaded: 0 };
  const recent = ov?.recent_events || [];
  const tempBans = ov?.temp_bans || [];
  return `${renderStatusStrip(cfg, status)}
    <div class="waf-kpi-grid">
      <div class="metric-block"><div class="metric-label"><span>Total Requests</span></div><div class="metric-value">${fmtCount(ov?.total_requests)}</div></div>
      <div class="metric-block"><div class="metric-label"><span>Blocked</span></div><div class="metric-value waf-num-danger">${fmtCount(ov?.blocked_requests)}</div></div>
      <div class="metric-block"><div class="metric-label"><span>Logged (Dry-Run)</span></div><div class="metric-value waf-num-warn">${fmtCount(ov?.logged_requests)}</div></div>
      <div class="metric-block"><div class="metric-label"><span>Protected Sites</span></div><div class="metric-value">${fmtCount(ov?.active_sites)} / ${fmtCount(ov?.total_sites)}</div></div>
      <div class="metric-block"><div class="metric-label"><span>Banned IPs</span></div><div class="metric-value">${fmtCount(ov?.banned_ips)}${tempBans.length ? ` <span class="muted-text">(+${tempBans.length})</span>` : ""}</div></div>
    </div>
    ${renderTempBans(tempBans)}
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
        <div class="field-group" style="margin:0;"><label>Max Body (MiB)</label><input class="in-num" type="number" name="max_body_mb" min="1" max="1024" value="${Number(ed?.max_body_mb || cfg?.default_max_body_mb || 16)}" /></div>
        <div class="field-group" style="margin:0;"><label>Disabled Rules (comma)</label><input name="disabled_rules" placeholder="sqli,xss" value="${esc((ed?.disabled_rules || []).join(","))}" /></div>
        <div class="field-group" style="margin:0;"><label>Allow Paths (comma wildcard)</label><input name="allow_paths" placeholder="/admin/editor*" value="${esc((ed?.allow_paths || []).join(","))}" /></div>
        <div class="field-group" style="margin:0;"><label>Blocked Countries (ISO-2)</label><input name="blocked_countries" placeholder="CN,RU" value="${esc((ed?.blocked_countries || []).join(","))}" /></div>
        <div class="field-group" style="margin:0;"><label>Allowed Methods (comma)</label><input name="allowed_methods" placeholder="GET,POST,HEAD" value="${esc((ed?.allowed_methods || []).join(","))}" /></div>
        <div class="field-group" style="margin:0;"><label>Path Rate Limits (/path=rpm)</label><input name="path_rate_limits" placeholder="/login=10,/api=60" value="${esc((ed?.path_rate_limits || []).map((r) => `${r.path_prefix}=${r.rpm}`).join(","))}" /></div>
        <div class="field-group" style="margin:0;"><label>CSP Header (opt.)</label><input name="csp" placeholder="default-src 'self'" value="${esc(ed?.csp || "")}" /></div>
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
        ${["all", "sqli", "xss", "lfi", "rce", "ssrf", "ssti", "xxe", "nosqli", "jndi", "proto", "upload", "scanner", "method", "cc", "auto_ban", "bruteforce", "geo_block", "leak", "ip_blacklist", "ua_blacklist", "url_blacklist", "custom"].map((k) => `<option value="${k}" ${f.risk === k ? "selected" : ""}>${k}</option>`).join("")}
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
        <option value="log" ${(cfg?.default_mode || "log") === "log" ? "selected" : ""}>Log-Only (default)</option>
        <option value="block" ${cfg?.default_mode === "block" ? "selected" : ""}>Block</option>
      </select></div>
      <div class="field-group"><label>Default Rate Limit (RPM)</label><input type="number" name="default_rate_limit_rpm" min="1" max="100000" value="${Number(cfg?.default_rate_limit_rpm || 120)}" /></div>
      <div class="field-group"><label title="Streamed above 64 KiB">Max Body (MiB)</label><input type="number" name="default_max_body_mb" min="1" max="1024" value="${Number(cfg?.default_max_body_mb || 16)}" /></div>
      <div class="field-group"><label>Block HTTP Status</label><select name="block_status">
        ${[403, 400, 406, 429, 444].map((c) => `<option value="${c}" ${Number(cfg?.block_status || 403) === c ? "selected" : ""}>${c}${c === 444 ? " (Close Socket)" : ""}</option>`).join("")}
      </select></div>
      <div class="field-group"><label>Max Retained Events</label><input type="number" name="max_events" min="100" max="20000" value="${Number(cfg?.max_events || 2000)}" /></div>
      <div class="field-group"><label>Auto-Ban Threshold (hits/min, 0=off)</label><input type="number" name="auto_ban_threshold" min="0" max="10000" value="${Number(cfg?.auto_ban_threshold ?? 10)}" /></div>
      <div class="field-group"><label>Auto-Ban Duration (min)</label><input type="number" name="auto_ban_minutes" min="1" max="1440" value="${Number(cfg?.auto_ban_minutes || 15)}" /></div>
      <div class="field-group"><label>Max Concurrent Connections</label><input type="number" name="max_concurrent_conns" min="16" max="4096" value="${Number(cfg?.max_concurrent_conns || 256)}" /></div>
      <div class="field-group"><label>Blocked Countries (ISO-2, comma)</label><input name="blocked_countries" value="${esc((cfg?.blocked_countries || []).join(","))}" placeholder="e.g. CN,RU" /></div>
      <div class="field-group"><label>Alert Cooldown (sec)</label><input type="number" name="alert_cooldown_secs" min="10" max="3600" value="${Number(cfg?.alert_cooldown_secs || 60)}" /></div>
      <div class="field-group"><label>Brute-Force 401/403 (hits/min)</label><input type="number" name="bruteforce_threshold" min="1" max="1000" value="${Number(cfg?.bruteforce_threshold ?? 10)}" /></div>
      <div class="field-group"><label>Anomaly Score Threshold (0=instant)</label><input type="number" name="anomaly_threshold" min="0" max="100" value="${Number(cfg?.anomaly_threshold ?? 0)}" /></div>
      <label class="check-row" style="grid-column:1 / -1;"><input type="checkbox" name="security_headers_enabled" value="1" ${cfg?.security_headers_enabled !== false ? "checked" : ""} /> Auto-Inject Security Response Headers (HSTS, nosniff, X-Frame-Options, Referrer &amp; Permissions Policy)</label>
      <label class="check-row" style="grid-column:1 / -1;"><input type="checkbox" name="strip_server_headers" value="1" ${cfg?.strip_server_headers !== false ? "checked" : ""} /> Strip Backend Fingerprint Headers (<code>Server</code>, <code>X-Powered-By</code>)</label>
      <div class="field-group" style="grid-column:1 / -1;"><label>Threat Intel IP Feed URLs (HTTPS, one per line)</label><textarea name="threat_feed_urls" rows="3" placeholder="https://www.spamhaus.org/drop/drop.txt">${esc((cfg?.threat_feed_urls || []).join("\n"))}</textarea></div>
      <label class="check-row" style="grid-column:1 / -1;"><input type="checkbox" name="bruteforce_enabled" value="1" ${cfg?.bruteforce_enabled !== false ? "checked" : ""} /> Detect POST Login Brute-Force (upstream 401/403 auto-ban)</label>
      <label class="check-row" style="grid-column:1 / -1;"><input type="checkbox" name="auto_ban_sync_nft" value="1" ${cfg?.auto_ban_sync_nft ? "checked" : ""} /> Sync Temporary Auto-Bans to nftables +waf_ban</label>
      <label class="check-row" style="grid-column:1 / -1;"><input type="checkbox" name="challenge_on_cc" value="1" ${cfg?.challenge_on_cc ? "checked" : ""} /> Send JS Proof-of-Visit Challenge to Browsers on CC Rate Limit</label>
      <label class="check-row" style="grid-column:1 / -1;"><input type="checkbox" name="alerts_enabled" value="1" ${cfg?.alerts_enabled ? "checked" : ""} /> Send Auto-Ban &amp; Response-Leak Alerts to Cero VE Notifications</label>
      <label class="check-row" style="grid-column:1 / -1;"><input type="checkbox" name="tls_enabled" value="1" ${cfg?.tls_enabled ? "checked" : ""} /> Enable Standalone HTTPS / TLS Termination (rustls)</label>
      <label class="check-row" style="grid-column:1 / -1;"><input type="checkbox" name="tls_use_cero_cert" value="1" ${cfg?.tls_use_cero_cert ? "checked" : ""} /> Reuse Cero VE ACME Certificate (<code>/etc/cero-ve/tls/cert.pem</code>, auto-reloads on renew)</label>
      <div class="field-group"><label>TLS Cert Path (PEM)</label><input name="tls_cert_path" value="${esc(cfg?.tls_cert_path || "")}" placeholder="/etc/cero-ve/tls.crt" /></div>
      <div class="field-group"><label>TLS Key Path (PEM)</label><input name="tls_key_path" value="${esc(cfg?.tls_key_path || "")}" placeholder="/etc/cero-ve/tls.key" /></div>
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
  const tempUnban = e.target.closest("[data-waf-temp-unban]");
  if (tempUnban) {
    const ip = tempUnban.dataset.wafTempUnban;
    try {
      await api(`/waf/temp-bans/${encodeURIComponent(ip)}`, "DELETE");
      flash(`Released temporary ban for ${ip}.`);
      await reloadWafState(renderMain);
    } catch (err) { await uiAlert("Release Ban Failed", err.message); }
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
        disabled_rules: String(fd.get("disabled_rules") || "").split(",").map((s) => s.trim()).filter(Boolean),
        allow_paths: String(fd.get("allow_paths") || "").split(",").map((s) => s.trim()).filter(Boolean),
        blocked_countries: String(fd.get("blocked_countries") || "").split(",").map((s) => s.trim()).filter(Boolean),
        allowed_methods: String(fd.get("allowed_methods") || "").split(",").map((s) => s.trim().toUpperCase()).filter(Boolean),
        path_rate_limits: String(fd.get("path_rate_limits") || "").split(",").map((s) => s.trim()).filter(Boolean).map((pair) => {
          const [path_prefix, rpm] = pair.split("=");
          return { path_prefix: (path_prefix || "").trim(), rpm: Number(rpm || 0) };
        }).filter((p) => p.path_prefix.startsWith("/") && p.rpm > 0),
        csp: String(fd.get("csp") || "").trim(),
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
        auto_ban_threshold: Number(fd.get("auto_ban_threshold") ?? 10),
        auto_ban_minutes: Number(fd.get("auto_ban_minutes") || 15),
        auto_ban_sync_nft: fd.get("auto_ban_sync_nft") === "1",
        bruteforce_enabled: fd.get("bruteforce_enabled") === "1",
        bruteforce_threshold: Number(fd.get("bruteforce_threshold") || 10),
        max_concurrent_conns: Number(fd.get("max_concurrent_conns") || 256),
        blocked_countries: String(fd.get("blocked_countries") || "").split(",").map((s) => s.trim()).filter(Boolean),
        alerts_enabled: fd.get("alerts_enabled") === "1",
        alert_cooldown_secs: Number(fd.get("alert_cooldown_secs") || 60),
        challenge_on_cc: fd.get("challenge_on_cc") === "1",
        tls_enabled: fd.get("tls_enabled") === "1",
        tls_use_cero_cert: fd.get("tls_use_cero_cert") === "1",
        tls_cert_path: String(fd.get("tls_cert_path") || "").trim(),
        tls_key_path: String(fd.get("tls_key_path") || "").trim(),
        geoip_csv_path: String(fd.get("geoip_csv_path") || "").trim(),
        security_headers_enabled: fd.get("security_headers_enabled") === "1",
        strip_server_headers: fd.get("strip_server_headers") === "1",
        anomaly_threshold: Number(fd.get("anomaly_threshold") || 0),
        threat_feed_urls: String(fd.get("threat_feed_urls") || "").split(/\r?\n/).map((s) => s.trim()).filter(Boolean),
        trusted_proxies: trusted,
      });
      flash("WAF settings saved.");
      await reloadWafState(renderMain);
    } catch (err) { await uiAlert("Save Settings Failed", err.message); }
    return true;
  }
  return false;
}
