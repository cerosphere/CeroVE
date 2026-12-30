const $ = (s, r = document) => r.querySelector(s);
const esc = (s) =>
  String(s ?? "")
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&#39;");

const SVG_FOLDER = (sz = 48) =>
  `<svg viewBox="0 0 24 24" width="${sz}" height="${sz}" aria-hidden="true"><path fill="var(--fm-folder-back)" d="M2 6.2A1.6 1.6 0 0 1 3.6 4.6h4.2c.5 0 .98.23 1.29.63L10.3 6.4h10.1A1.6 1.6 0 0 1 22 8v1.5H2z"/><path fill="var(--fm-folder-front)" d="M2 8.6h20v9a1.6 1.6 0 0 1-1.6 1.6H3.6A1.6 1.6 0 0 1 2 17.6z"/></svg>`;
const SVG_FILE = (sz = 48) =>
  `<svg viewBox="0 0 24 24" width="${sz}" height="${sz}" aria-hidden="true"><path fill="var(--fm-file-front)" d="M6.4 2.4h6.4l6.4 6.4V20a1.6 1.6 0 0 1-1.6 1.6H6.4A1.6 1.6 0 0 1 4.8 20V4a1.6 1.6 0 0 1 1.6-1.6z"/><path fill="var(--fm-file-back)" d="M12.8 2.4 19.2 8.8h-5a1.4 1.4 0 0 1-1.4-1.4z"/></svg>`;
const ICO = {
  disk: `<svg viewBox="0 0 24 24" width="18" height="18" fill="none" stroke="currentColor" stroke-width="1.8" aria-hidden="true"><rect x="3" y="5" width="18" height="14" rx="2"/><path d="M3 13h18M7 16h.01M11 16h.01"/></svg>`,
  share: `<svg viewBox="0 0 24 24" width="18" height="18" fill="none" stroke="currentColor" stroke-width="1.8" aria-hidden="true"><circle cx="18" cy="5" r="2.5"/><circle cx="6" cy="12" r="2.5"/><circle cx="18" cy="19" r="2.5"/><path d="M8.3 10.7l7.4-4.4M8.3 13.3l7.4 4.4"/></svg>`,
  trash: `<svg viewBox="0 0 24 24" width="16" height="16" fill="none" stroke="currentColor" stroke-width="1.8" aria-hidden="true"><path d="M3 6h18M8 6V4h8v2M6 6l1 14h10l1-14"/></svg>`,
  pin: `<svg viewBox="0 0 24 24" width="15" height="15" fill="none" stroke="currentColor" stroke-width="1.8" aria-hidden="true"><path d="M12 17v5M9 3h6l-1 6 3 3H7l3-3z"/></svg>`,
  search: `<svg viewBox="0 0 24 24" width="16" height="16" fill="none" stroke="currentColor" stroke-width="2" aria-hidden="true"><circle cx="11" cy="11" r="7"/><path d="m20 20-3.5-3.5"/></svg>`,
  back: `<svg viewBox="0 0 24 24" width="16" height="16" fill="none" stroke="currentColor" stroke-width="2" aria-hidden="true"><path d="M15 18l-6-6 6-6"/></svg>`,
  fwd: `<svg viewBox="0 0 24 24" width="16" height="16" fill="none" stroke="currentColor" stroke-width="2" aria-hidden="true"><path d="M9 18l6-6-6-6"/></svg>`,
  grid: `<svg viewBox="0 0 24 24" width="16" height="16" fill="none" stroke="currentColor" stroke-width="1.8" aria-hidden="true"><rect x="3" y="3" width="7" height="7" rx="1"/><rect x="14" y="3" width="7" height="7" rx="1"/><rect x="3" y="14" width="7" height="7" rx="1"/><rect x="14" y="14" width="7" height="7" rx="1"/></svg>`,
  list: `<svg viewBox="0 0 24 24" width="16" height="16" fill="none" stroke="currentColor" stroke-width="1.8" aria-hidden="true"><path d="M4 6h16M4 12h16M4 18h16"/></svg>`,
  home: `<svg viewBox="0 0 24 24" width="16" height="16" fill="none" stroke="currentColor" stroke-width="1.8" aria-hidden="true"><path d="M3 10.5 12 3l9 7.5V20a1 1 0 0 1-1 1h-5v-6H9v6H4a1 1 0 0 1-1-1z"/></svg>`,
  more: `<svg viewBox="0 0 24 24" width="18" height="18" fill="currentColor" aria-hidden="true"><circle cx="12" cy="5.5" r="1.8"/><circle cx="12" cy="12" r="1.8"/><circle cx="12" cy="18.5" r="1.8"/></svg>`,
};

const PREVIEW_IMG = new Set(["png", "jpg", "jpeg", "webp", "gif"]);
const PREVIEW_TXT = new Set(["txt", "md", "log", "json", "csv", "yaml", "yml", "conf", "ini", "toml"]);
const PREVIEW_VID = new Set(["mp4", "m4v", "webm", "ogv", "mov"]);
const PREVIEW_AUD = new Set(["mp3", "wav", "ogg", "m4a", "flac"]);

const st = {
  lang: localStorage.getItem("cero-lang") === "id" ? "id" : "en",
  view: "volumes", // volumes | browse | search | trash | shares
  mode: localStorage.getItem("cero-nas-mode") === "list" ? "list" : "grid",
  path: "",
  root: "",
  hist: [],
  hi: -1,
  query: "",
  volumes: [],
  smb: { installed: false, active: false, shares: [], users: [] },
  entries: [],
  trash: [],
  pins: loadPins(),
  selected: new Set(),
  loading: false,
  err: "",
  editingShare: null,
  trashCount: null,
  menuPath: null,
};

const T = (en, id) => (st.lang === "id" ? id : en);
function syncLangChrome() {
  document.documentElement.lang = st.lang;
  const lb = $("#lang-btn");
  if (lb) lb.textContent = st.lang === "id" ? "EN" : "ID";
  const tb = $("#theme-btn");
  if (tb) {
    const dark = document.documentElement.getAttribute("data-theme") === "dark";
    tb.textContent = dark ? T("Light", "Terang") : T("Dark", "Gelap");
  }
}

function loadPins() {
  try {
    const raw = JSON.parse(localStorage.getItem("cero-nas-pins") || "[]");
    return Array.isArray(raw) ? raw.filter((x) => typeof x === "string") : [];
  } catch {
    return [];
  }
}
function savePins() {
  localStorage.setItem("cero-nas-pins", JSON.stringify(st.pins));
}

function fmtBytes(n) {
  if (!n || n <= 0) return "0 B";
  const u = ["B", "KB", "MB", "GB", "TB", "PB"];
  const i = Math.min(u.length - 1, Math.floor(Math.log(n) / Math.log(1024)));
  const v = n / Math.pow(1024, i);
  return `${v >= 10 || i === 0 ? v.toFixed(0) : v.toFixed(1)} ${u[i]}`;
}
function fmtDate(sec) {
  if (!sec) return "";
  return new Date(sec * 1000).toLocaleString();
}
function basename(p) {
  return String(p || "").replace(/\/+$/, "").split("/").pop() || p;
}
function toast(msg, kind = "ok") {
  const host = $("#toast-host");
  const el = document.createElement("div");
  el.className = `toast ${kind}`;
  el.textContent = msg;
  host.appendChild(el);
  setTimeout(() => el.remove(), 3600);
}

async function api(path, method = "GET", body = null) {
  const opts = { method, credentials: "same-origin", headers: {} };
  if (body !== null) {
    opts.headers["Content-Type"] = "application/json";
    opts.body = JSON.stringify(body);
  }
  const res = await fetch(`/api/v1${path}`, opts);
  const ct = res.headers.get("content-type") || "";
  const data = ct.includes("application/json") ? await res.json().catch(() => ({})) : {};
  if (!res.ok) {
    const err = new Error(data.error || `HTTP ${res.status}`);
    err.status = res.status;
    throw err;
  }
  return data;
}

function applyTheme(th) {
  const next = th === "dark" ? "dark" : "light";
  document.documentElement.setAttribute("data-theme", next);
  localStorage.setItem("cero-nas-theme", next);
  $("#theme-btn").textContent = next === "dark" ? "Light" : "Dark";
}

function volOf(p) {
  const norm = String(p || "").replace(/\/+$/, "");
  return st.volumes
    .filter((v) => norm === v.path || norm.startsWith(`${v.path}/`))
    .sort((a, b) => b.path.length - a.path.length)[0];
}

async function loadMeta() {
  const [vr, sr] = await Promise.all([api("/files/volumes"), api("/smb")]);
  st.volumes = vr.data || [];
  st.smb = sr.data || { installed: false, active: false, shares: [], users: [] };
  const dl = $("#vol-paths");
  if (dl) {
    dl.innerHTML = st.volumes.map((v) => `<option value="${esc(v.path)}"></option>`).join("");
  }
}

async function refreshTrashCount() {
  const root = st.root || st.volumes[0]?.path;
  if (!root) {
    st.trashCount = null;
    return;
  }
  try {
    const r = await api(`/files/trash?root=${encodeURIComponent(root)}`);
    st.trashCount = (r.data || []).length;
  } catch {
    st.trashCount = null;
  }
}

function pushHist(path) {
  if (st.hist[st.hi] === path) return;
  st.hist = st.hist.slice(0, st.hi + 1);
  st.hist.push(path);
  st.hi = st.hist.length - 1;
}

function syncUrl() {
  const qs = new URLSearchParams();
  if (st.view === "shares") qs.set("view", "shares");
  else if (st.view === "browse" && st.path) { qs.set("view", "browse"); qs.set("path", st.path); }
  else if (st.view === "trash" && st.root) { qs.set("view", "trash"); qs.set("root", st.root); }
  else if (st.view === "search" && st.root && st.query) { qs.set("view", "search"); qs.set("root", st.root); qs.set("q", st.query); }
  const q = qs.toString();
  const next = q ? `/nas?${q}` : "/nas";
  if (window.location.pathname + window.location.search !== next) {
    history.replaceState(null, "", next);
  }
}

async function goHome() {
  st.view = "volumes";
  st.err = "";
  st.query = "";
  syncUrl();
  st.loading = true;
  render();
  try {
    await loadMeta();
    await refreshTrashCount();
  } catch (e) {
    st.err = e.message;
  }
  st.loading = false;
  render();
}

async function openShares() {
  st.view = "shares";
  st.err = "";
  syncUrl();
  st.loading = true;
  render();
  try {
    await loadMeta();
  } catch (e) {
    st.err = e.message;
  }
  st.loading = false;
  render();
}

async function openDir(path, record = true) {
  const clean = String(path || "").replace(/\/+$/, "");
  const vol = volOf(clean);
  if (vol) st.root = vol.path;
  st.view = "browse";
  st.path = clean;
  st.query = "";
  st.err = "";
  st.selected.clear();
  syncUrl();
  st.loading = true;
  if (record) pushHist(clean);
  render();
  try {
    const r = await api(`/files/list?path=${encodeURIComponent(clean)}`);
    st.entries = r.data || [];
    refreshTrashCount().then(() => {
      const el = $("#side-trash-count");
      if (el) el.textContent = st.trashCount ? `${st.trashCount}` : T("empty", "kosong");
    });
  } catch (e) {
    st.entries = [];
    st.err = e.message;
  }
  st.loading = false;
  render();
}

async function runSearch(overrideQ = null) {
  const q = (overrideQ !== null ? overrideQ : ($("#fm-q")?.value || "")).trim();
  if (!q) return openDir(st.path || st.root, false);
  const root = st.root || st.volumes[0]?.path;
  if (!root) return;
  st.view = "search";
  st.root = root;
  st.query = q;
  st.err = "";
  syncUrl();
  st.loading = true;
  render();
  try {
    const r = await api(`/files/search?root=${encodeURIComponent(root)}&q=${encodeURIComponent(q)}`);
    st.entries = r.data || [];
  } catch (e) {
    st.entries = [];
    st.err = e.message;
  }
  st.loading = false;
  render();
}

async function openTrash() {
  const root = st.root || st.volumes[0]?.path;
  if (!root) return toast("No volume available for Recycle bin.", "err");
  st.root = root;
  st.view = "trash";
  st.err = "";
  syncUrl();
  st.loading = true;
  render();
  try {
    const r = await api(`/files/trash?root=${encodeURIComponent(root)}`);
    st.trash = r.data || [];
    st.trashCount = st.trash.length;
  } catch (e) {
    st.trash = [];
    st.err = e.message;
  }
  st.loading = false;
  render();
}

function renderSidebar() {
  const activeCount = (st.smb.shares || []).length;
  const volItems = st.volumes
    .map((v) => {
      const pct = v.total_bytes ? Math.min(100, Math.round((v.used_bytes * 100) / v.total_bytes)) : 0;
      const on = st.view === "browse" && (st.path === v.path || st.root === v.path);
      return `<button type="button" class="fm-side-item ${on ? "on" : ""}" data-open-dir="${esc(v.path)}" title="${esc(v.path)}">
        <span class="fm-side-ic">${ICO.disk}</span>
        <span class="fm-side-body">
          <span class="fm-side-t">${esc(v.name)}</span>
          <span class="fm-side-m">${v.total_bytes ? `${fmtBytes(v.used_bytes)} / ${fmtBytes(v.total_bytes)}` : "not mounted"}</span>
          <span class="fm-side-bar"><i style="width:${pct}%"></i></span>
        </span>
      </button>`;
    })
    .join("");
  const pinItems = st.pins
    .map((p) => {
      const on = st.view === "browse" && st.path === p;
      return `<button type="button" class="fm-side-item ${on ? "on" : ""}" data-open-dir="${esc(p)}" title="${esc(p)}">
        <span class="fm-side-ic">${ICO.pin}</span>
        <span class="fm-side-t">${esc(basename(p))}</span>
      </button>`;
    })
    .join("");
  return `
    <div class="fm-side-sec"><span>${T("Shared folders", "Folder bersama")}</span></div>
    <button type="button" class="fm-side-item ${st.view === "volumes" ? "on" : ""}" id="nav-home">
      <span class="fm-side-ic">${ICO.home}</span>
      <span class="fm-side-t">${T("All storage", "Semua storage")}</span>
    </button>
    <button type="button" class="fm-side-item ${st.view === "shares" ? "on" : ""}" id="nav-shares">
      <span class="fm-side-ic">${ICO.share}</span>
      <span class="fm-side-body">
        <span class="fm-side-t"><b>${T("Manage folders", "Kelola folder")}</b></span>
        <span class="fm-side-m">${activeCount ? `${activeCount} ${T("sharing", "dibagikan")}` : T("No shares", "Belum ada share")}</span>
      </span>
    </button>
    <div class="fm-side-sec"><span>${T("Storage", "Penyimpanan")}</span></div>
    ${volItems || `<div class="fm-side-empty">${T("No volumes", "Tidak ada volume")}</div>`}
    <div class="fm-side-sec"><span>${T("Pinned", "Disematkan")}</span></div>
    ${pinItems || `<div class="fm-side-empty">${T("Nothing pinned", "Belum ada pin")}</div>`}
    <div class="fm-side-sec"><span>${T("Recycle bin", "Tempat sampah")}</span></div>
    <button type="button" class="fm-side-item ${st.view === "trash" ? "on" : ""}" id="nav-trash">
      <span class="fm-side-ic">${ICO.trash}</span>
      <span class="fm-side-t">${T("Trash", "Sampah")}</span>
      <span class="fm-side-m" id="side-trash-count">${st.trashCount ? `${st.trashCount}` : T("empty", "kosong")}</span>
    </button>`;
}

function renderLanding() {
  const activeCount = (st.smb.shares || []).length;
  const volCards = st.volumes
    .map((v) => {
      const pct = v.total_bytes ? Math.min(100, Math.round((v.used_bytes * 100) / v.total_bytes)) : 0;
      const meta = [v.kind === "smb" ? T("SMB share", "Share SMB") : v.kind, v.fstype].filter(Boolean).join(" · ");
      return `<button type="button" class="fm-vol" data-open-dir="${esc(v.path)}" title="${esc(v.path)}">
        <span class="fm-vol-ic">${ICO.disk}</span>
        <span class="fm-vol-t"><b>${esc(v.name)}</b><span>${esc(meta || v.path)}</span></span>
        <span class="fm-vol-m"><i style="width:${pct}%"></i></span>
        <span class="fm-vol-cap mono">${v.total_bytes ? `${fmtBytes(v.used_bytes)} / ${fmtBytes(v.total_bytes)}` : T("not mounted", "belum di-mount")}</span>
      </button>`;
    })
    .join("");
  return `
    <section class="card">
      <div class="card-head">
        <h2>${T("Shared folders", "Folder bersama")}</h2>
        <span class="sp"></span>
        <span class="mono dim">${activeCount ? `${activeCount} ${T("sharing", "dibagikan")}` : T("No shares", "Belum ada share")}</span>
      </div>
      <div class="card-body">
        <div class="fm-vols">
          <button type="button" class="fm-vol fm-vol-add" id="landing-manage-btn">
            <span class="fm-vol-ic">${ICO.share}</span>
            <span class="fm-vol-t"><b>${T("Manage folders", "Kelola folder")}</b><span>${activeCount ? `${activeCount} ${T("sharing", "dibagikan")}` : T("No shares", "Belum ada share")} · ${T("SMB shares", "Share SMB")}</span></span>
            <span class="fm-vol-cap mono">SMB</span>
          </button>
        </div>
      </div>
    </section>
    <section class="card">
      <div class="card-head">
        <h2>${T("Storage", "Penyimpanan")}</h2>
        <span class="sp"></span>
        <span class="mono dim">${st.volumes.length} volume${st.volumes.length === 1 || st.lang === "id" ? "" : "s"}</span>
      </div>
      <div class="card-body">
        ${st.err ? `<div class="err-box">${esc(st.err)}</div>` : ""}
        ${st.loading ? `<div class="empty-state">${T("Loading volumes...", "Memuat volume...")}</div>` : volCards ? `<div class="fm-vols">${volCards}</div>` : `<div class="empty-state"><strong>${T("No volumes found", "Tidak ada volume ditemukan")}</strong>${T("Mount a disk or add an SMB share in Manage folders.", "Mount disk atau tambah share SMB di Kelola folder.")}</div>`}
      </div>
    </section>`;
}

function renderCrumbs() {
  if (st.view === "trash") {
    const v = volOf(st.root);
    return `<a href="#" data-open-dir="${esc(st.root)}">${esc(v?.name || basename(st.root))}</a><span class="sep">/</span><span>Trash</span>`;
  }
  if (st.view === "search") {
    const v = volOf(st.root);
    return `<a href="#" data-open-dir="${esc(st.root)}">${esc(v?.name || basename(st.root))}</a><span class="sep">/</span><span>search: ${esc(st.query)}</span>`;
  }
  const v = volOf(st.path);
  if (!v) return `<span>${esc(st.path)}</span>`;
  const rel = st.path.slice(v.path.length).replace(/^\/+/, "");
  const parts = rel ? rel.split("/") : [];
  let acc = v.path;
  const links = [`<a href="#" data-open-dir="${esc(v.path)}">${esc(v.name)}</a>`];
  for (const part of parts) {
    acc = `${acc}/${part}`;
    links.push(`<span class="sep">/</span><a href="#" data-open-dir="${esc(acc)}">${esc(part)}</a>`);
  }
  return links.join("");
}

function renderEntries() {
  if (st.loading) return `<div class="empty-state">${T("Loading...", "Memuat...")}</div>`;
  if (st.err) return `<div class="card-body"><div class="err-box">${esc(st.err)}</div></div>`;
  if (!st.entries.length) {
    return `<div class="empty-state"><strong>${st.view === "search" ? T("No matches", "Tidak ada hasil") : T("Empty folder", "Folder kosong")}</strong>${st.view === "search" ? T("Try another keyword.", "Coba kata kunci lain.") : T("Upload files or create a new folder.", "Unggah file atau buat folder baru.")}</div>`;
  }
  if (st.mode === "grid") {
    return `<div class="card-body"><div class="fm-grid">${st.entries
      .map((e) => {
        const pinned = st.pins.includes(e.path);
        const sel = st.selected.has(e.path);
        const on = st.menuPath === e.path;
        return `<div class="fm-tile ${sel ? "selected" : ""}" draggable="${st.view === "browse" ? "true" : "false"}" data-entry-path="${esc(e.path)}" data-is-dir="${e.is_dir ? "1" : "0"}">
          <input type="checkbox" class="fm-sel" data-sel="${esc(e.path)}" ${sel ? "checked" : ""} aria-label="${T("Select", "Pilih")} ${esc(e.name)}" />
          <button type="button" class="fm-kebab ${on ? "on" : ""}" data-kebab="${esc(e.path)}" title="${T("Actions", "Aksi")}" aria-label="${T("Actions for", "Aksi untuk")} ${esc(e.name)}" aria-haspopup="menu" aria-expanded="${on}">${ICO.more}</button>
          <button type="button" class="fm-tile-open" data-entry-open="${esc(e.path)}" data-is-dir="${e.is_dir ? "1" : "0"}" data-ext="${esc(e.ext)}" title="${esc(e.name)}">
            <span class="fm-tile-icw">${e.is_dir ? SVG_FOLDER(52) : SVG_FILE(52)}${pinned ? `<span class="fm-pin-dot" title="Pinned">*</span>` : ""}</span>
            <span class="fm-tile-name">${esc(e.name)}</span>
            <span class="fm-tile-meta mono">${e.is_dir ? T("Folder", "Folder") : fmtBytes(e.size)}</span>
          </button>
        </div>`;
      })
      .join("")}</div></div>`;
  }
  return `<div class="tbl-wrap"><table><thead><tr><th style="width:36px"><input type="checkbox" id="fm-sel-all" aria-label="Select all" ${st.entries.length && st.selected.size === st.entries.length ? "checked" : ""} /></th><th>${T("Name", "Nama")}</th><th>${T("Size", "Ukuran")}</th><th>${T("Modified", "Diubah")}</th><th style="width:52px;text-align:right"></th></tr></thead><tbody>${st.entries
    .map((e) => {
      const sel = st.selected.has(e.path);
      const on = st.menuPath === e.path;
      return `<tr class="fm-row ${sel ? "selected" : ""}" draggable="${st.view === "browse" ? "true" : "false"}" data-entry-path="${esc(e.path)}" data-is-dir="${e.is_dir ? "1" : "0"}">
        <td><input type="checkbox" data-sel="${esc(e.path)}" ${sel ? "checked" : ""} aria-label="${T("Select", "Pilih")} ${esc(e.name)}" /></td>
        <td><button type="button" class="row-name-btn" data-entry-open="${esc(e.path)}" data-is-dir="${e.is_dir ? "1" : "0"}" data-ext="${esc(e.ext)}">${e.is_dir ? SVG_FOLDER(22) : SVG_FILE(22)}<span>${esc(e.name)}</span></button></td>
        <td class="mono">${e.is_dir ? "-" : fmtBytes(e.size)}</td>
        <td class="dim">${esc(fmtDate(e.modified))}</td>
        <td style="text-align:right"><button type="button" class="fm-kebab ${on ? "on" : ""}" data-kebab="${esc(e.path)}" title="${T("Actions", "Aksi")}" aria-label="${T("Actions for", "Aksi untuk")} ${esc(e.name)}" aria-haspopup="menu" aria-expanded="${on}">${ICO.more}</button></td>
      </tr>`;
    })
    .join("")}</tbody></table></div>`;
}

function renderTrash() {
  if (st.loading) return `<div class="empty-state">${T("Loading trash...", "Memuat sampah...")}</div>`;
  if (st.err) return `<div class="card-body"><div class="err-box">${esc(st.err)}</div></div>`;
  if (!st.trash.length) {
    return `<div class="empty-state"><strong>${T("Trash is empty", "Tempat sampah kosong")}</strong>${T("Deleted items from this volume appear here.", "Item yang dihapus dari volume ini muncul di sini.")}</div>`;
  }
  return `<div class="tbl-wrap"><table><thead><tr><th>${T("Name", "Nama")}</th><th>${T("Original path", "Path asal")}</th><th>${T("Size", "Ukuran")}</th><th>${T("Deleted", "Dihapus")}</th><th style="text-align:right">${T("Actions", "Aksi")}</th></tr></thead><tbody>${st.trash
    .map(
      (t) => `<tr>
      <td><strong>${esc(t.name)}</strong></td>
      <td class="mono dim">${esc(t.original_path)}</td>
      <td class="mono">${t.is_dir ? "Folder" : fmtBytes(t.size)}</td>
      <td class="dim">${esc(fmtDate(t.deleted_at))}</td>
      <td style="text-align:right"><div class="row-acts">
        <button type="button" class="btn xs primary" data-restore="${esc(t.id)}">${T("Restore", "Pulihkan")}</button>
        <button type="button" class="btn xs danger-outline" data-purge="${esc(t.id)}" data-name="${esc(t.name)}">${T("Delete", "Hapus")}</button>
      </div></td>
    </tr>`
    )
    .join("")}</tbody></table></div>`;
}

function renderBrowser() {
  const v = volOf(st.path || st.root);
  const canWrite = st.view === "browse";
  return `
    <div class="fm-search">
      <span class="fm-search-ic">${ICO.search}</span>
      <input id="fm-q" placeholder="${T("Search in", "Cari di")} ${esc(v?.name || "storage")}" value="${esc(st.query)}" aria-label="${T("Search files", "Cari file")}" />
      <button type="button" class="btn ghost sm" id="fm-search-btn">${T("Search", "Cari")}</button>
    </div>
    <div class="fm-bar">
      <div class="fm-nav" role="group" aria-label="History">
        <button type="button" class="icon-btn sm" id="fm-back" ${st.hi <= 0 ? "disabled" : ""} aria-label="${T("Back", "Kembali")}">${ICO.back}</button>
        <button type="button" class="icon-btn sm" id="fm-fwd" ${st.hi >= st.hist.length - 1 ? "disabled" : ""} aria-label="${T("Forward", "Maju")}">${ICO.fwd}</button>
      </div>
      <div class="fm-crumbs mono">${renderCrumbs()}</div>
      <span class="sp"></span>
      ${canWrite ? `<button type="button" class="btn ghost sm" id="fm-mkdir-btn">${T("New folder", "Folder baru")}</button>
        <button type="button" class="btn primary sm" id="fm-upload-btn">${T("Upload", "Unggah")}</button>
        <input type="file" id="fm-upload-input" hidden multiple />` : ""}
      ${st.view === "trash" && st.trash.length ? `<button type="button" class="btn danger sm" id="fm-empty-trash-btn">${T("Empty trash", "Kosongkan sampah")}</button>` : ""}
      ${st.view === "browse" ? `<div class="fm-viewtoggle" role="group" aria-label="View mode">
        <button type="button" class="icon-btn sm ${st.mode === "grid" ? "on" : ""}" data-mode="grid" aria-label="Grid view" aria-pressed="${st.mode === "grid"}">${ICO.grid}</button>
        <button type="button" class="icon-btn sm ${st.mode === "list" ? "on" : ""}" data-mode="list" aria-label="List view" aria-pressed="${st.mode === "list"}">${ICO.list}</button>
      </div>` : ""}
    </div>
    ${st.view !== "trash" && st.selected.size ? `<div class="fm-selbar" id="fm-selbar">
      <span>${st.selected.size} ${T("selected", "dipilih")}</span>
      <span class="sp"></span>
      <button type="button" class="btn ghost sm" id="fm-sel-copy">${T("Copy to...", "Salin ke...")}</button>
      <button type="button" class="btn ghost sm" id="fm-sel-move">${T("Move to...", "Pindah ke...")}</button>
      <button type="button" class="btn danger sm" id="fm-sel-trash">${T("Move to Trash", "Ke Sampah")}</button>
      <button type="button" class="btn ghost sm" id="fm-sel-clear">${T("Clear", "Batal")}</button>
    </div>` : ""}
    <section class="card" id="fm-dropzone">
      ${st.view === "trash" ? renderTrash() : renderEntries()}
    </section>`;
}

function renderShares() {
  const s = st.smb || { installed: false, active: false, shares: [], users: [] };
  const host = window.location.hostname || "cerove";
  const items = [];
  const seen = new Set();
  for (const v of st.volumes) {
    if (!seen.has(v.path)) {
      seen.add(v.path);
      items.push({ name: v.name, path: v.path, mounted: v.mounted });
    }
  }
  for (const sh of s.shares || []) {
    const p = String(sh.path || "").replace(/\/+$/, "");
    if (!seen.has(p)) {
      seen.add(p);
      items.push({ name: sh.name, path: p, mounted: true });
    }
  }
  const shareRows = items
    .map((it) => {
      const sh = (s.shares || []).find((x) => String(x.path || "").replace(/\/+$/, "") === it.path);
      let badge = `<span class="tag-status unshared"><i class="dot"></i>${T("Unshared", "Belum dibagikan")}</span>`;
      if (sh && !it.mounted) badge = `<span class="tag-status lost"><i class="dot"></i>${T("Lost", "Terputus")}</span>`;
      else if (sh) badge = `<span class="tag-status sharing"><i class="dot"></i>${T("Sharing", "Dibagikan")}</span>`;
      const access = sh ? (sh.guest_ok ? T("Public (Guest)", "Publik (Tamu)") : `${T("Private", "Privat")} · ${sh.read_only ? "RO" : "R/W"}`) : "-";
      const memberList = sh
        ? sh.guest_ok
          ? ["Guest"]
          : (sh.valid_users || "").split(/[\s,]+/).filter(Boolean)
        : [];
      const chips = memberList
        .map((m) => `<span class="member-chip"><span class="avatar-circle ${m === "admin" ? "admin" : ""}">${esc(m[0]?.toUpperCase() || "U")}</span>${esc(m)}</span>`)
        .join("");
      const unc = sh ? `\\\\${host}\\${sh.name}` : it.path;
      return `<tr>
        <td><div class="fm-sh-name-cell">${SVG_FOLDER(24)}<div class="fm-sh-name-info"><span class="fm-sh-title">${esc(sh ? sh.name : it.name)}</span><span class="fm-sh-sub mono">${esc(unc)} (${esc(it.path)})</span></div></div></td>
        <td>${badge}</td>
        <td>${esc(access)}</td>
        <td>${chips || `<span class="dim">-</span>`}</td>
        <td style="text-align:right"><div class="row-acts">
          <button type="button" class="btn xs ghost" data-open-dir="${esc(it.path)}">${T("Files", "File")}</button>
          ${sh ? `<button type="button" class="btn xs ghost" data-edit-share="${esc(sh.name)}">${T("Edit", "Ubah")}</button>
            <button type="button" class="btn xs danger-outline" data-del-share="${esc(sh.name)}">${T("Remove", "Hapus")}</button>`
            : `<button type="button" class="btn xs primary" data-new-share-path="${esc(it.path)}" data-new-share-name="${esc(it.name)}">${T("Share", "Bagikan")}</button>`}
        </div></td>
      </tr>`;
    })
    .join("");
  const userRows = (s.users || [])
    .map(
      (u) => `<tr>
      <td><strong>${esc(u)}</strong></td>
      <td><span class="tag-status sharing"><i class="dot"></i>${T("Active", "Aktif")}</span></td>
      <td style="text-align:right"><div class="row-acts">
        <button type="button" class="btn xs ghost" data-reset-user="${esc(u)}">${T("Reset Password", "Reset Kata Sandi")}</button>
        <button type="button" class="btn xs danger-outline" data-del-user="${esc(u)}">${T("Remove", "Hapus")}</button>
      </div></td>
    </tr>`
    )
    .join("");
  return `
    <div class="fm-share-head">
      <button type="button" class="tab-pill on" id="btn-add-share">${T("Share via samba", "Bagikan via Samba")}</button>
      <button type="button" class="tab-pill" id="btn-add-user">${T("+ SMB User", "+ User SMB")}</button>
      <span class="sp"></span>
      <span class="tag-status ${s.active ? "sharing" : "lost"}"><i class="dot"></i>${s.installed ? (s.active ? T("Samba Active", "Samba Aktif") : T("Samba Stopped", "Samba Berhenti")) : T("Not Installed", "Belum Terpasang")}</span>
      ${s.installed ? "" : `<button type="button" class="btn primary sm" id="btn-install-samba">${T("Install Samba", "Pasang Samba")}</button>`}
    </div>
    ${st.err ? `<div class="err-box">${esc(st.err)}</div>` : ""}
    <section class="card">
      <div class="card-head"><h2>${T("Shared folders (SMB)", "Folder bersama (SMB)")}</h2><span class="sp"></span><span class="mono dim">${items.length} item${items.length === 1 || st.lang === "id" ? "" : "s"}</span></div>
      <div class="tbl-wrap"><table><thead><tr><th>${T("Name", "Nama")}</th><th>Status</th><th>${T("Access", "Akses")}</th><th>${T("Members", "Anggota")}</th><th style="text-align:right">${T("Actions", "Aksi")}</th></tr></thead><tbody>${shareRows || `<tr><td colspan="5" class="empty-state">${T("No folders or shares yet.", "Belum ada folder atau share.")}</td></tr>`}</tbody></table></div>
    </section>
    <section class="card">
      <div class="card-head"><h2>${T("SMB Users (Windows / Mac Authentication)", "User SMB (Autentikasi Windows / Mac)")}</h2><span class="sp"></span><span class="mono dim">${(s.users || []).length} ${T("user", "user")}${(s.users || []).length === 1 || st.lang === "id" ? "" : "s"}</span></div>
      <div class="tbl-wrap"><table><thead><tr><th>${T("Username", "Nama pengguna")}</th><th>Status</th><th style="text-align:right">${T("Actions", "Aksi")}</th></tr></thead><tbody>${userRows || `<tr><td colspan="3" class="empty-state">${T("No private SMB users created.", "Belum ada user SMB privat.")}</td></tr>`}</tbody></table></div>
    </section>`;
}

function closeItemMenu() {
  st.menuPath = null;
  const host = $("#fm-menu");
  if (host) host.remove();
  document.querySelectorAll(".fm-kebab.on").forEach((b) => {
    b.classList.remove("on");
    b.setAttribute("aria-expanded", "false");
  });
}

function openItemMenu(path, rect = null, pt = null, triggerBtn = null) {
  const e = st.entries.find((x) => x.path === path);
  if (!e) return;
  closeItemMenu();
  st.menuPath = path;
  if (triggerBtn) {
    triggerBtn.classList.add("on");
    triggerBtn.setAttribute("aria-expanded", "true");
  }
  const pinned = st.pins.includes(e.path);
  const dlUrl = `/api/v1/files/download?path=${encodeURIComponent(e.path)}`;
  const mi = (label, act, cls = "") => `<button type="button" class="fm-mi ${cls}" role="menuitem" data-mi-act="${act}" data-mi-path="${esc(e.path)}">${label}</button>`;
  const sep = `<div class="fm-mi-sep" role="separator"></div>`;
  const parts = [
    e.is_dir ? "" : `<a class="fm-mi" role="menuitem" href="${dlUrl}">${T("Download", "Unduh")}</a>`,
    mi(T("Copy path", "Salin path"), "copypath"),
    sep,
    e.is_dir ? mi(pinned ? T("Unpin from sidebar", "Lepas pin") : T("Pin to sidebar", "Sematkan"), "pin", pinned ? "on" : "") : "",
    mi(T("Rename", "Ubah nama"), "rename"),
    mi(T("Duplicate", "Duplikat"), "duplicate"),
    mi(T("Copy to...", "Salin ke..."), "copy"),
    mi(T("Move to...", "Pindah ke..."), "move"),
    e.is_dir ? mi(T("Share via SMB", "Bagikan via SMB"), "share") : "",
    sep,
    mi(T("Move to Trash", "Pindah ke Sampah"), "trash"),
    mi(T("Delete permanently", "Hapus permanen"), "purge", "danger"),
  ].filter(Boolean);
  const host = document.createElement("div");
  host.id = "fm-menu";
  host.className = "fm-menu";
  host.setAttribute("role", "menu");
  host.innerHTML = parts.join("");
  document.body.appendChild(host);
  const w = 216;
  const h = host.offsetHeight || 260;
  let x = pt ? pt.x : Math.min((rect?.right || 220) - w, window.innerWidth - w - 8);
  let y = pt ? pt.y : (rect?.bottom || 0) + 6;
  if (y + h > window.innerHeight - 8) {
    y = pt ? Math.max(8, pt.y - h) : Math.max(8, (rect?.top || 0) - h - 6);
  }
  host.style.left = `${Math.max(8, Math.min(x, window.innerWidth - w - 8))}px`;
  host.style.top = `${Math.max(8, y)}px`;
  host.querySelector(".fm-mi")?.focus();
  const off = (ev) => {
    if (ev.type === "keydown" && ev.key !== "Escape") return;
    if (ev.type === "mousedown" && (host.contains(ev.target) || ev.target.closest?.(".fm-kebab"))) return;
    closeItemMenu();
    document.removeEventListener("mousedown", off, true);
    document.removeEventListener("keydown", off, true);
    window.removeEventListener("scroll", off, true);
  };
  setTimeout(() => {
    document.addEventListener("mousedown", off, true);
    document.addEventListener("keydown", off, true);
    window.addEventListener("scroll", off, true);
  }, 0);
}

async function runItemMenuAct(act, path) {
  const e = st.entries.find((x) => x.path === path);
  closeItemMenu();
  if (!e) return;
  if (act === "copypath") {
    try {
      await navigator.clipboard.writeText(e.path);
      toast("Path copied.");
    } catch {
      toast(e.path);
    }
    return;
  }
  if (act === "pin") {
    st.pins = st.pins.includes(e.path) ? st.pins.filter((x) => x !== e.path) : [...st.pins, e.path];
    savePins();
    render();
    return;
  }
  if (act === "share") {
    openShareDlg(null, e.path, basename(e.path).replace(/[^A-Za-z0-9._-]+/g, "_"));
    return;
  }
  if (act === "duplicate") {
    try {
      await api("/files/copy", "POST", { path: e.path });
      toast(T(`Duplicated '${e.name}'.`, `'${e.name}' diduplikat.`));
      if (st.view === "search") await runSearch();
      else await openDir(st.path, false);
    } catch (err) {
      toast(err.message, "err");
    }
    return;
  }
  if (act === "copy") {
    const dest = await askPrompt(T("Copy item", "Salin item"), T("Destination folder path", "Path folder tujuan"), st.path, T("Copy", "Salin"));
    if (!dest) return;
    try {
      await api("/files/copy", "POST", { path: e.path, dest_dir: dest });
      toast(T(`Copied '${e.name}'.`, `'${e.name}' disalin.`));
      if (st.view === "search") await runSearch();
      else await openDir(st.path, false);
    } catch (err) {
      toast(err.message, "err");
    }
    return;
  }
  if (act === "move") {
    const dest = await askPrompt(T("Move item", "Pindah item"), T("Destination folder path", "Path folder tujuan"), st.path, T("Move", "Pindah"));
    if (!dest) return;
    try {
      await api("/files/move", "POST", { path: e.path, dest_dir: dest });
      st.selected.delete(e.path);
      toast(T(`Moved '${e.name}'.`, `'${e.name}' dipindahkan.`));
      if (st.view === "search") await runSearch();
      else await openDir(st.path, false);
    } catch (err) {
      toast(err.message, "err");
    }
    return;
  }
  if (act === "rename") {
    const next = await askPrompt("Rename", "New name", e.name, "Rename");
    if (!next || next === e.name) return;
    try {
      await api("/files/rename", "POST", { path: e.path, new_name: next });
      toast(`Renamed to '${next}'.`);
      if (st.view === "search") await runSearch();
      else await openDir(st.path, false);
    } catch (err) {
      toast(err.message, "err");
    }
    return;
  }
  if (act === "trash") {
    const ok = await askConfirm("Move to Trash", `Move '${e.name}' to Recycle bin?`, "Move to Trash");
    if (!ok) return;
    try {
      await api("/files/delete", "POST", { path: e.path, permanent: false });
      toast(`Moved '${e.name}' to Trash.`);
      if (st.view === "search") await runSearch();
      else await openDir(st.path, false);
    } catch (err) {
      toast(err.message, "err");
    }
    return;
  }
  if (act === "purge") {
    const ok = await askConfirm("Delete permanently", `Permanently delete '${e.name}'? This cannot be undone.`, "Delete");
    if (!ok) return;
    try {
      await api("/files/delete", "POST", { path: e.path, permanent: true });
      toast(`Deleted '${e.name}'.`);
      if (st.view === "search") await runSearch();
      else await openDir(st.path, false);
    } catch (err) {
      toast(err.message, "err");
    }
  }
}

function setNasDrawer(open) {
  const side = $("#fm-side");
  const bd = $("#nas-backdrop");
  if (!side) return;
  if (open) {
    side.innerHTML = renderSidebar();
    side.hidden = false;
    requestAnimationFrame(() => side.classList.add("open"));
  } else {
    side.classList.remove("open");
    if (st.view === "volumes") side.hidden = true;
  }
  if (bd) bd.hidden = !open;
  $("#menu-btn")?.setAttribute("aria-expanded", String(open));
}

function render() {
  closeItemMenu();
  const shell = $("#fm-shell");
  const side = $("#fm-side");
  const main = $("#fm-main");
  const landing = st.view === "volumes";
  shell.classList.toggle("solo", landing);
  side.innerHTML = renderSidebar();
  side.hidden = landing && !side.classList.contains("open");
  if (landing) main.innerHTML = renderLanding();
  else if (st.view === "shares") main.innerHTML = renderShares();
  else main.innerHTML = renderBrowser();
  bindDropzone();
}

function syncShareDlg() {
  const isGuest = $("#sh-access").value === "1";
  $("#sh-users-row").hidden = isGuest;
  const host = window.location.hostname || "cerove";
  const nm = $("#sh-name").value.trim() || "<share>";
  $("#sh-unc-hint").textContent = `Windows / Mac path: \\\\${host}\\${nm}`;
}

function openShareDlg(share = null, prefillPath = "", prefillName = "") {
  st.editingShare = share ? share.name : null;
  $("#share-dlg-title").textContent = share ? `Edit SMB share: ${share.name}` : "Share via samba";
  $("#sh-name").value = share ? share.name : prefillName;
  $("#sh-name").readOnly = Boolean(share);
  $("#sh-path").value = share ? share.path : prefillPath || st.volumes[0]?.path || "/mnt/cero-disks/";
  $("#sh-access").value = share ? (share.guest_ok ? "1" : "0") : "0";
  $("#sh-perm").value = share ? (share.read_only ? "1" : "0") : "0";
  $("#sh-users").value = share ? share.valid_users || "" : (st.smb.users?.[0] || "");
  $("#sh-browse").checked = share ? share.browseable !== false : true;
  $("#sh-err").hidden = true;
  syncShareDlg();
  $("#share-dlg").showModal();
}

function openUserDlg(username = "") {
  $("#user-dlg-title").textContent = username ? `Reset password: ${username}` : "Add SMB user";
  $("#su-name").value = username;
  $("#su-name").readOnly = Boolean(username);
  $("#su-pass").value = "";
  $("#su-err").hidden = true;
  $("#user-dlg").showModal();
  (username ? $("#su-pass") : $("#su-name")).focus();
}

function askPrompt(title, label, initial = "", okText = "Confirm") {
  return new Promise((resolve) => {
    const dlg = $("#prompt-dlg");
    $("#prompt-title").textContent = title;
    $("#prompt-label").textContent = label;
    $("#prompt-input").value = initial;
    $("#prompt-ok").textContent = okText;
    $("#prompt-err").hidden = true;
    let done = false;
    const finish = (val) => {
      if (done) return;
      done = true;
      dlg.close();
      resolve(val);
    };
    $("#prompt-form").onsubmit = (ev) => {
      ev.preventDefault();
      finish($("#prompt-input").value.trim());
    };
    dlg.oncancel = () => finish(null);
    dlg.onclose = () => {
      if (!done) resolve(null);
    };
    dlg.showModal();
    $("#prompt-input").select();
  });
}

function askConfirm(title, message, okText = "Confirm") {
  return new Promise((resolve) => {
    const dlg = $("#confirm-dlg");
    $("#confirm-title").textContent = title;
    $("#confirm-msg").textContent = message;
    $("#confirm-ok").textContent = okText;
    let done = false;
    const finish = (val) => {
      if (done) return;
      done = true;
      dlg.close();
      resolve(val);
    };
    $("#confirm-ok").onclick = () => finish(true);
    dlg.oncancel = () => finish(false);
    dlg.onclose = () => {
      if (!done) resolve(false);
    };
    dlg.showModal();
  });
}

async function openPreview(path, ext) {
  const name = basename(path);
  const dlUrl = `/api/v1/files/download?path=${encodeURIComponent(path)}`;
  const inUrl = `${dlUrl}&inline=1`;
  $("#preview-title").textContent = name;
  $("#preview-dl").href = dlUrl;
  const body = $("#preview-body");
  if (PREVIEW_IMG.has(ext)) {
    body.innerHTML = `<img src="${inUrl}" alt="${esc(name)}" />`;
  } else if (PREVIEW_VID.has(ext)) {
    body.innerHTML = `<video controls preload="metadata" src="${inUrl}"></video>`;
  } else if (PREVIEW_AUD.has(ext)) {
    body.innerHTML = `<audio controls preload="metadata" src="${inUrl}"></audio>`;
  } else if (ext === "pdf") {
    body.innerHTML = `<iframe src="${inUrl}" title="${esc(name)}" sandbox="allow-same-origin"></iframe>`;
  } else if (PREVIEW_TXT.has(ext)) {
    body.innerHTML = `<div class="empty-state">Loading preview...</div>`;
    try {
      const r = await fetch(inUrl, { credentials: "same-origin" });
      if (!r.ok) throw new Error(`HTTP ${r.status}`);
      const txt = await r.text();
      body.innerHTML = `<pre>${esc(txt.slice(0, 100000))}</pre>`;
    } catch (e) {
      body.innerHTML = `<div class="err-box">${esc(e.message)}</div>`;
    }
  } else {
    window.location.href = dlUrl;
    return;
  }
  $("#preview-dlg").showModal();
}

// --- Resumable chunked upload queue (IndexedDB + 4 MiB XHR chunks) ---
const UP_DB_NAME = "cero-nas-uploads";
const UP_STORE = "jobs";
const CHUNK_SIZE_FALLBACK = 4 * 1024 * 1024;
let UP_JOBS = [];
let UP_SEQ = 0;
let UP_RUNNING = false;
let UP_COLLAPSED = false;

function upOpenDb() {
  return new Promise((resolve, reject) => {
    if (!window.indexedDB) return reject(new Error("IndexedDB unavailable"));
    const req = indexedDB.open(UP_DB_NAME, 1);
    req.onupgradeneeded = () => req.result.createObjectStore(UP_STORE, { keyPath: "localId" });
    req.onsuccess = () => resolve(req.result);
    req.onerror = () => reject(req.error);
  });
}

async function idbPutJob(job) {
  if (!job.file) return false;
  try {
    const db = await upOpenDb();
    await new Promise((res, rej) => {
      const tx = db.transaction(UP_STORE, "readwrite");
      tx.objectStore(UP_STORE).put({
        localId: job.localId,
        id: job.id || "",
        dir: job.dir,
        name: job.name,
        size: job.size,
        offset: job.offset || 0,
        chunkSize: job.chunkSize || CHUNK_SIZE_FALLBACK,
        file: job.file,
      });
      tx.oncomplete = res;
      tx.onerror = () => rej(tx.error);
    });
    db.close();
    return true;
  } catch {
    return false;
  }
}

async function idbDelJob(localId) {
  try {
    const db = await upOpenDb();
    await new Promise((res) => {
      const tx = db.transaction(UP_STORE, "readwrite");
      tx.objectStore(UP_STORE).delete(localId);
      tx.oncomplete = res;
      tx.onerror = res;
    });
    db.close();
  } catch {}
}

async function idbGetAllJobs() {
  try {
    const db = await upOpenDb();
    const rows = await new Promise((res) => {
      const tx = db.transaction(UP_STORE, "readonly");
      const req = tx.objectStore(UP_STORE).getAll();
      req.onsuccess = () => res(req.result || []);
      req.onerror = () => res([]);
    });
    db.close();
    return rows;
  } catch {
    return [];
  }
}

function upSpeed(job) {
  if (job.status !== "active" || !job.t0) return 0;
  const dt = (performance.now() - job.t0) / 1000;
  return dt > 0.2 ? Math.max(0, job.sent - (job.startSent || 0)) / dt : 0;
}

function renderUploadDock() {
  const dock = $("#up-dock");
  if (!dock) return;
  if (!UP_JOBS.length) {
    dock.hidden = true;
    document.body.classList.remove("has-up-dock");
    document.documentElement.style.setProperty("--up-dock-h", "0px");
    return;
  }
  dock.hidden = false;
  document.body.classList.add("has-up-dock");
  const active = UP_JOBS.filter((j) => j.status === "active" || j.status === "queued").length;
  const doneCnt = UP_JOBS.filter((j) => j.status === "done").length;
  const totalBytes = UP_JOBS.reduce((a, j) => a + (j.size || 0), 0);
  const sentBytes = UP_JOBS.reduce((a, j) => a + Math.min(j.size || 0, j.sent || 0), 0);
  const ovPct = totalBytes ? Math.min(100, Math.round((sentBytes * 100) / totalBytes)) : 0;
  const title = active
    ? T(`Uploading ${active} file${active === 1 ? "" : "s"} (${ovPct}%)`, `Mengunggah ${active} file (${ovPct}%)`)
    : T(`Uploads complete (${doneCnt}/${UP_JOBS.length})`, `Unggahan selesai (${doneCnt}/${UP_JOBS.length})`);
  const rows = UP_COLLAPSED
    ? ""
    : `<div class="up-dock-list">${UP_JOBS.map((j) => {
        const pct = j.size ? Math.min(100, Math.round((Math.min(j.size, j.sent) * 100) / j.size)) : (j.status === "done" ? 100 : 0);
        const sp = upSpeed(j);
        const statusTxt =
          j.status === "done" ? T("Done", "Selesai") :
          j.status === "cancel" ? T("Cancelled", "Dibatalkan") :
          j.status === "error" ? `<span class="up-row-err">${esc(j.error || T("Failed", "Gagal"))}</span>` :
          j.status === "queued" ? T("Queued", "Antre") :
          `${fmtBytes(j.sent)} / ${fmtBytes(j.size)}${sp ? ` · ${fmtBytes(sp)}/s` : ""}`;
        const actBtn =
          j.status === "active" || j.status === "queued"
            ? `<button type="button" class="up-x" data-up-cancel="${esc(j.localId)}">${T("Cancel", "Batal")}</button>`
            : j.status === "error"
              ? `<button type="button" class="up-x" data-up-retry="${esc(j.localId)}">${T("Retry", "Ulang")}</button><button type="button" class="up-x" data-up-dismiss="${esc(j.localId)}">&times;</button>`
              : `<button type="button" class="up-x" data-up-dismiss="${esc(j.localId)}">&times;</button>`;
        return `<div class="up-row ${j.status}" data-up-id="${esc(j.localId)}">
          <div class="up-row-top">
            <span class="up-row-name" title="${esc(j.dir)}/${esc(j.name)}">${esc(j.name)}</span>
            <span class="up-row-pct mono">${pct}%</span>
          </div>
          <div class="up-bar"><i style="width:${pct}%"></i></div>
          <div class="up-row-meta"><span class="mono">${statusTxt}</span><span class="sp"></span>${actBtn}</div>
        </div>`;
      }).join("")}</div>`;
  dock.innerHTML = `<div class="up-dock-head">
    <span>${esc(title)}</span>
    <span class="sp"></span>
    <button type="button" class="up-x" id="up-toggle">${UP_COLLAPSED ? T("Show", "Tampil") : T("Hide", "Sembunyi")}</button>
    ${active ? "" : `<button type="button" class="up-x" id="up-clear">${T("Clear", "Bersih")}</button>`}
  </div>${rows}`;
  document.documentElement.style.setProperty("--up-dock-h", `${dock.offsetHeight}px`);
}

function sendChunkXhr(job, offset, blob) {
  return new Promise((resolve, reject) => {
    const xhr = new XMLHttpRequest();
    job.xhr = xhr;
    xhr.open("PUT", `/api/v1/files/upload/chunk?id=${encodeURIComponent(job.id)}&offset=${offset}`, true);
    xhr.withCredentials = true;
    xhr.upload.onprogress = (ev) => {
      if (ev.lengthComputable) {
        job.sent = Math.min(job.size, offset + ev.loaded);
        renderUploadDock();
      }
    };
    xhr.onload = () => {
      let data = {};
      try { data = JSON.parse(xhr.responseText || "{}"); } catch {}
      if (xhr.status >= 200 && xhr.status < 300) resolve(data);
      else if (xhr.status === 409 && typeof data.offset === "number") resolve({ conflict: true, offset: data.offset });
      else reject(new Error(data.error || `HTTP ${xhr.status}`));
    };
    xhr.onerror = () => reject(new Error("Network error"));
    xhr.onabort = () => reject(new Error("CANCELLED"));
    xhr.send(blob);
  });
}

async function runUploadJob(job) {
  if (job.status === "cancel") return;
  job.status = "active";
  job.error = "";
  job.t0 = performance.now();
  job.startSent = job.offset || 0;
  renderUploadDock();
  try {
    const initRes = await api("/files/upload/init", "POST", {
      dir: job.dir,
      name: job.name,
      size: job.size,
      hint_id: job.id || "",
    });
    job.id = initRes.id;
    job.chunkSize = initRes.chunk_size || CHUNK_SIZE_FALLBACK;
    job.offset = initRes.offset || 0;
    job.sent = job.offset;
    job.persisted = await idbPutJob(job);
    renderUploadDock();
    while (job.offset < job.size) {
      if (job.status === "cancel") return;
      const end = Math.min(job.size, job.offset + job.chunkSize);
      const blob = job.file.slice(job.offset, end);
      const res = await sendChunkXhr(job, job.offset, blob);
      job.offset = res.offset;
      job.sent = job.offset;
      if (job.persisted) await idbPutJob(job);
      renderUploadDock();
    }
    await api("/files/upload/finish", "POST", { id: job.id });
    job.status = "done";
    job.sent = job.size;
    job.xhr = null;
    await idbDelJob(job.localId);
    renderUploadDock();
    toast(`Uploaded '${job.name}'.`);
    if (st.view === "browse" && st.path === job.dir) await openDir(st.path, false);
  } catch (err) {
    job.xhr = null;
    if (err.message === "CANCELLED" || job.status === "cancel") {
      job.status = "cancel";
      await idbDelJob(job.localId);
      if (job.id) api(`/files/upload/${encodeURIComponent(job.id)}`, "DELETE").catch(() => {});
    } else {
      job.status = "error";
      job.error = err.message || "Failed";
      if (job.persisted) await idbPutJob(job);
    }
    renderUploadDock();
  }
}

async function pumpUploadQueue() {
  if (UP_RUNNING) return;
  UP_RUNNING = true;
  try {
    while (true) {
      const next = UP_JOBS.find((j) => j.status === "queued");
      if (!next) break;
      await runUploadJob(next);
    }
  } finally {
    UP_RUNNING = false;
  }
}

async function uploadFiles(fileList, baseDir = null) {
  if (!fileList?.length) return;
  const targetBase = String(baseDir || st.path || "").replace(/\/+$/, "");
  if (!targetBase) return toast("Open a folder before uploading.", "err");
  const files = Array.from(fileList);
  // Pre-create subdirectories for folder upload (webkitRelativePath).
  const dirs = new Set();
  for (const f of files) {
    const rel = f.webkitRelativePath || "";
    if (!rel.includes("/")) continue;
    const parts = rel.split("/").slice(0, -1);
    let acc = "";
    for (const part of parts) {
      acc += `/${part}`;
      dirs.add(`${targetBase}${acc}`);
    }
  }
  for (const d of Array.from(dirs).sort((a, b) => a.length - b.length)) {
    try { await api("/files/mkdir", "POST", { path: d }); } catch {}
  }
  for (const f of files) {
    const rel = f.webkitRelativePath || "";
    const dir = rel.includes("/") ? `${targetBase}/${rel.split("/").slice(0, -1).join("/")}` : targetBase;
    const job = {
      localId: `l_${Date.now()}_${++UP_SEQ}`,
      id: "",
      dir,
      name: f.name,
      size: f.size,
      offset: 0,
      sent: 0,
      chunkSize: CHUNK_SIZE_FALLBACK,
      file: f,
      status: "queued",
      persisted: false,
      xhr: null,
      t0: 0,
      startSent: 0,
      error: "",
    };
    job.persisted = await idbPutJob(job);
    UP_JOBS.push(job);
  }
  UP_COLLAPSED = false;
  renderUploadDock();
  pumpUploadQueue();
}

async function resumePersistedUploads() {
  const saved = await idbGetAllJobs();
  if (!saved.length) return;
  let resumed = 0;
  for (const row of saved) {
    if (!row.file || !row.dir || !row.name) {
      await idbDelJob(row.localId);
      continue;
    }
    if (UP_JOBS.some((j) => j.localId === row.localId || (row.id && j.id === row.id))) continue;
    let offset = 0;
    let id = row.id || "";
    if (id) {
      try {
        const s = await api(`/files/upload/status?id=${encodeURIComponent(id)}`);
        offset = s.offset || 0;
      } catch {
        id = "";
        offset = 0;
      }
    }
    UP_JOBS.push({
      ...row,
      id,
      offset,
      sent: offset,
      status: "queued",
      persisted: true,
      xhr: null,
      t0: 0,
      startSent: offset,
      error: "",
    });
    resumed += 1;
  }
  if (resumed) {
    UP_COLLAPSED = false;
    renderUploadDock();
    toast(`Resuming ${resumed} upload(s)...`);
    pumpUploadQueue();
  }
}

window.addEventListener("beforeunload", (e) => {
  const unpersistedActive = UP_JOBS.some((j) => (j.status === "active" || j.status === "queued") && !j.persisted);
  if (unpersistedActive) {
    e.preventDefault();
    e.returnValue = "";
  }
});

function openFolderMenu(pt) {
  closeItemMenu();
  const mi = (label, act) => `<button type="button" class="fm-mi" role="menuitem" data-ctx-act="${act}">${label}</button>`;
  const sep = `<div class="fm-mi-sep" role="separator"></div>`;
  const host = document.createElement("div");
  host.id = "fm-menu";
  host.className = "fm-menu";
  host.setAttribute("role", "menu");
  host.innerHTML = [
    mi(T("New folder", "Folder baru"), "mkdir"),
    mi(T("Upload files", "Unggah file"), "upload-files"),
    mi(T("Upload folder", "Unggah folder"), "upload-folder"),
    mi(T("Select all", "Pilih semua"), "select-all"),
    sep,
    mi(T("Refresh", "Muat ulang"), "refresh"),
    mi(T("Manage folders", "Kelola folder"), "shares"),
  ].join("");
  document.body.appendChild(host);
  const w = 210;
  const h = host.offsetHeight || 220;
  host.style.left = `${Math.max(8, Math.min(pt.x, window.innerWidth - w - 8))}px`;
  host.style.top = `${Math.max(8, Math.min(pt.y, window.innerHeight - h - 8))}px`;
  host.querySelector(".fm-mi")?.focus();
  const off = (ev) => {
    if (ev.type === "keydown" && ev.key !== "Escape") return;
    if (ev.type === "mousedown" && host.contains(ev.target)) return;
    closeItemMenu();
    document.removeEventListener("mousedown", off, true);
    document.removeEventListener("keydown", off, true);
    window.removeEventListener("scroll", off, true);
  };
  setTimeout(() => {
    document.addEventListener("mousedown", off, true);
    document.addEventListener("keydown", off, true);
    window.addEventListener("scroll", off, true);
  }, 0);
}

let dragSrcPaths = [];

function bindDropzone() {
  const dz = $("#fm-dropzone");
  if (!dz || st.view !== "browse") return;
  dz.ondragover = (e) => {
    e.preventDefault();
    if (!dragSrcPaths.length) dz.classList.add("drop-over");
  };
  dz.ondragleave = () => dz.classList.remove("drop-over");
  dz.ondrop = (e) => {
    e.preventDefault();
    dz.classList.remove("drop-over");
    if (dragSrcPaths.length) {
      dragSrcPaths = [];
      return;
    }
    uploadFiles(e.dataTransfer?.files);
  };
  dz.querySelectorAll("[draggable='true'][data-entry-path]").forEach((el) => {
    const p = el.dataset.entryPath;
    const isDir = el.dataset.isDir === "1";
    el.ondragstart = (e) => {
      dragSrcPaths = st.selected.has(p) && st.selected.size ? Array.from(st.selected) : [p];
      e.dataTransfer.effectAllowed = "move";
      e.dataTransfer.setData("text/plain", dragSrcPaths.join("\n"));
      el.classList.add("dragging");
    };
    el.ondragend = () => {
      dragSrcPaths = [];
      el.classList.remove("dragging");
      dz.querySelectorAll(".drop-target").forEach((x) => x.classList.remove("drop-target"));
    };
    if (isDir) {
      el.ondragover = (e) => {
        if (!dragSrcPaths.length || dragSrcPaths.includes(p)) return;
        e.preventDefault();
        e.stopPropagation();
        e.dataTransfer.dropEffect = "move";
        el.classList.add("drop-target");
      };
      el.ondragleave = () => el.classList.remove("drop-target");
      el.ondrop = async (e) => {
        if (!dragSrcPaths.length || dragSrcPaths.includes(p)) return;
        e.preventDefault();
        e.stopPropagation();
        el.classList.remove("drop-target");
        const batch = dragSrcPaths.slice();
        dragSrcPaths = [];
        let moved = 0;
        for (const sp of batch) {
          try { await api("/files/move", "POST", { path: sp, dest_dir: p }); moved += 1; } catch (err) { toast(err.message, "err"); }
        }
        st.selected.clear();
        if (moved) toast(T(`Moved ${moved} item(s) to '${basename(p)}'.`, `${moved} item dipindahkan ke '${basename(p)}'.`));
        await openDir(st.path, false);
      };
    }
  });
}

document.addEventListener("click", async (e) => {
  const kebabBtn = e.target.closest("[data-kebab]");
  if (kebabBtn) {
    e.stopPropagation();
    const p = kebabBtn.dataset.kebab;
    if (st.menuPath === p) closeItemMenu();
    else openItemMenu(p, kebabBtn.getBoundingClientRect(), null, kebabBtn);
    return;
  }
  const miBtn = e.target.closest("[data-mi-act]");
  if (miBtn) {
    return runItemMenuAct(miBtn.dataset.miAct, miBtn.dataset.miPath);
  }
  const ctxBtn = e.target.closest("[data-ctx-act]");
  if (ctxBtn) {
    const act = ctxBtn.dataset.ctxAct;
    closeItemMenu();
    if (act === "mkdir") {
      const name = await askPrompt("New folder", "Folder name", "", "Create");
      if (!name) return;
      try {
        await api("/files/mkdir", "POST", { path: `${st.path}/${name}` });
        toast(`Created folder '${name}'.`);
        await openDir(st.path, false);
      } catch (err) {
        toast(err.message, "err");
      }
    } else if (act === "upload-files") {
      $("#fm-upload-input")?.click();
    } else if (act === "upload-folder") {
      $("#fm-upload-folder-input")?.click();
    } else if (act === "select-all") {
      st.entries.forEach((item) => st.selected.add(item.path));
      render();
    } else if (act === "refresh") {
      await openDir(st.path, false);
    } else if (act === "shares") {
      await openShares();
    }
    return;
  }
  if (e.target.id === "up-toggle") {
    UP_COLLAPSED = !UP_COLLAPSED;
    return renderUploadDock();
  }
  if (e.target.id === "up-clear") {
    UP_JOBS = UP_JOBS.filter((j) => j.status === "active" || j.status === "queued");
    return renderUploadDock();
  }
  const upCancel = e.target.closest("[data-up-cancel]");
  if (upCancel) {
    const job = UP_JOBS.find((j) => j.localId === upCancel.dataset.upCancel);
    if (job) {
      job.status = "cancel";
      if (job.xhr) try { job.xhr.abort(); } catch {}
      await idbDelJob(job.localId);
      if (job.id) api(`/files/upload/${encodeURIComponent(job.id)}`, "DELETE").catch(() => {});
      renderUploadDock();
    }
    return;
  }
  const upRetry = e.target.closest("[data-up-retry]");
  if (upRetry) {
    const job = UP_JOBS.find((j) => j.localId === upRetry.dataset.upRetry);
    if (job) {
      job.status = "queued";
      job.error = "";
      renderUploadDock();
      pumpUploadQueue();
    }
    return;
  }
  const upDismiss = e.target.closest("[data-up-dismiss]");
  if (upDismiss) {
    UP_JOBS = UP_JOBS.filter((j) => j.localId !== upDismiss.dataset.upDismiss);
    return renderUploadDock();
  }
  const closeBtn = e.target.closest("[data-close-dlg]");
  if (closeBtn) {
    document.getElementById(closeBtn.dataset.closeDlg)?.close();
    return;
  }
  if (e.target.id === "lang-btn") {
    st.lang = st.lang === "id" ? "en" : "id";
    localStorage.setItem("cero-lang", st.lang);
    syncLangChrome();
    render();
    return;
  }
  if (e.target.id === "fm-sel-clear") {
    st.selected.clear();
    return render();
  }
  if (e.target.id === "fm-sel-copy") {
    const dest = await askPrompt(T("Copy selected", "Salin pilihan"), T("Destination folder path", "Path folder tujuan"), st.path, T("Copy", "Salin"));
    if (!dest) return;
    let copied = 0;
    for (const p of Array.from(st.selected)) {
      try { await api("/files/copy", "POST", { path: p, dest_dir: dest }); copied += 1; } catch (err) { toast(err.message, "err"); }
    }
    st.selected.clear();
    if (copied) toast(T(`Copied ${copied} item(s).`, `${copied} item disalin.`));
    return st.view === "search" ? runSearch() : openDir(st.path, false);
  }
  if (e.target.id === "fm-sel-move") {
    const dest = await askPrompt(T("Move selected", "Pindah pilihan"), T("Destination folder path", "Path folder tujuan"), st.path, T("Move", "Pindah"));
    if (!dest) return;
    let moved = 0;
    for (const p of Array.from(st.selected)) {
      try { await api("/files/move", "POST", { path: p, dest_dir: dest }); moved += 1; } catch (err) { toast(err.message, "err"); }
    }
    st.selected.clear();
    if (moved) toast(T(`Moved ${moved} item(s).`, `${moved} item dipindahkan.`));
    return st.view === "search" ? runSearch() : openDir(st.path, false);
  }
  if (e.target.id === "fm-sel-trash") {
    const ok = await askConfirm(T("Move to Trash", "Pindah ke Sampah"), T(`Move ${st.selected.size} item(s) to Trash?`, `Pindahkan ${st.selected.size} item ke Sampah?`), T("Move to Trash", "Pindah ke Sampah"));
    if (!ok) return;
    let deleted = 0;
    for (const p of Array.from(st.selected)) {
      try { await api("/files/delete", "POST", { path: p, permanent: false }); deleted += 1; } catch (err) { toast(err.message, "err"); }
    }
    st.selected.clear();
    if (deleted) toast(T(`Moved ${deleted} item(s) to Trash.`, `${deleted} item dipindahkan ke Sampah.`));
    return st.view === "search" ? runSearch() : openDir(st.path, false);
  }
  if (e.target.id === "theme-btn") {
    const cur = document.documentElement.getAttribute("data-theme");
    applyTheme(cur === "dark" ? "light" : "dark");
    syncLangChrome();
    return;
  }
  if (e.target.closest("#menu-btn")) {
    setNasDrawer(!$("#fm-side")?.classList.contains("open"));
    return;
  }
  if (e.target.closest("#nas-backdrop")) { setNasDrawer(false); return; }
  if (e.target.closest("#nav-home")) { setNasDrawer(false); return goHome(); }
  if (e.target.closest("#nav-shares") || e.target.closest("#landing-manage-btn")) { setNasDrawer(false); return openShares(); }
  if (e.target.closest("#nav-trash")) { setNasDrawer(false); return openTrash(); }
  if (e.target.closest("#fm-search-btn")) return runSearch();
  if (e.target.closest("#fm-back") && st.hi > 0) {
    st.hi -= 1;
    return openDir(st.hist[st.hi], false);
  }
  if (e.target.closest("#fm-fwd") && st.hi < st.hist.length - 1) {
    st.hi += 1;
    return openDir(st.hist[st.hi], false);
  }
  const modeBtn = e.target.closest("[data-mode]");
  if (modeBtn) {
    st.mode = modeBtn.dataset.mode;
    localStorage.setItem("cero-nas-mode", st.mode);
    render();
    return;
  }
  if (e.target.closest("#fm-upload-btn")) {
    $("#fm-upload-input")?.click();
    return;
  }
  if (e.target.closest("#fm-mkdir-btn")) {
    const name = await askPrompt("New folder", "Folder name", "", "Create");
    if (!name) return;
    try {
      await api("/files/mkdir", "POST", { path: `${st.path}/${name}` });
      toast(`Created folder '${name}'.`);
      await openDir(st.path, false);
    } catch (err) {
      toast(err.message, "err");
    }
    return;
  }
  if (e.target.closest("#fm-empty-trash-btn")) {
    const ok = await askConfirm("Empty trash", "Permanently delete every item in Recycle bin for this volume?", "Empty trash");
    if (!ok) return;
    try {
      await api("/files/trash/empty", "POST", { root: st.root });
      toast("Trash emptied.");
      await openTrash();
    } catch (err) {
      toast(err.message, "err");
    }
    return;
  }
  const openDirEl = e.target.closest("[data-open-dir]");
  if (openDirEl) {
    e.preventDefault();
    setNasDrawer(false);
    return openDir(openDirEl.dataset.openDir);
  }
  const entryBtn = e.target.closest("[data-entry-open]");
  if (entryBtn) {
    const p = entryBtn.dataset.entryOpen;
    if (entryBtn.dataset.isDir === "1") return openDir(p);
    return openPreview(p, entryBtn.dataset.ext || "");
  }
  const restBtn = e.target.closest("[data-restore]");
  if (restBtn) {
    try {
      await api("/files/trash/restore", "POST", { root: st.root, id: restBtn.dataset.restore });
      toast("Item restored.");
      await openTrash();
    } catch (err) {
      toast(err.message, "err");
    }
    return;
  }
  const purgeBtn = e.target.closest("[data-purge]");
  if (purgeBtn) {
    const ok = await askConfirm("Delete permanently", `Delete '${purgeBtn.dataset.name}' permanently?`, "Delete");
    if (!ok) return;
    const item = st.trash.find((t) => t.id === purgeBtn.dataset.purge);
    if (!item) return;
    try {
      await api("/files/delete", "POST", { path: `${st.root}/.cero-trash/${item.id}`, permanent: true });
      toast("Deleted permanently.");
      await openTrash();
    } catch (err) {
      toast(err.message, "err");
    }
    return;
  }
  if (e.target.closest("#btn-add-share")) return openShareDlg(null);
  const newShBtn = e.target.closest("[data-new-share-path]");
  if (newShBtn) return openShareDlg(null, newShBtn.dataset.newSharePath, newShBtn.dataset.newShareName);
  const editShBtn = e.target.closest("[data-edit-share]");
  if (editShBtn) {
    const sh = (st.smb.shares || []).find((x) => x.name === editShBtn.dataset.editShare);
    if (sh) openShareDlg(sh);
    return;
  }
  const delShBtn = e.target.closest("[data-del-share]");
  if (delShBtn) {
    const name = delShBtn.dataset.delShare;
    const ok = await askConfirm("Remove SMB share", `Stop sharing '${name}' over SMB? Files on disk are kept.`, "Remove");
    if (!ok) return;
    try {
      await api(`/smb/shares/${encodeURIComponent(name)}`, "DELETE");
      toast(`Removed share '${name}'.`);
      await openShares();
    } catch (err) {
      toast(err.message, "err");
    }
    return;
  }
  if (e.target.closest("#btn-add-user")) return openUserDlg("");
  const rstUser = e.target.closest("[data-reset-user]");
  if (rstUser) return openUserDlg(rstUser.dataset.resetUser);
  const delUser = e.target.closest("[data-del-user]");
  if (delUser) {
    const u = delUser.dataset.delUser;
    const ok = await askConfirm("Remove SMB user", `Remove SMB user '${u}' and strip from share valid users?`, "Remove");
    if (!ok) return;
    try {
      await api(`/smb/users/${encodeURIComponent(u)}`, "DELETE");
      toast(`Removed SMB user '${u}'.`);
      await openShares();
    } catch (err) {
      toast(err.message, "err");
    }
    return;
  }
  if (e.target.closest("#btn-install-samba")) {
    const ok = await askConfirm("Install Samba", "Install Samba NAS server via apt-get?", "Install");
    if (!ok) return;
    toast("Installing Samba...");
    try {
      await api("/smb/install", "POST");
      toast("Samba installed and active.");
      await openShares();
    } catch (err) {
      toast(err.message, "err");
    }
  }
});

document.addEventListener("contextmenu", (e) => {
  if (st.view !== "browse" && st.view !== "search") return;
  const dz = $("#fm-dropzone");
  if (!dz || !dz.contains(e.target)) return;
  e.preventDefault();
  const card = e.target.closest("[data-entry-path]");
  if (card) {
    const kb = card.querySelector(".fm-kebab");
    openItemMenu(card.dataset.entryPath, null, { x: e.clientX, y: e.clientY }, kb);
    return;
  }
  if (st.view === "browse") {
    openFolderMenu({ x: e.clientX, y: e.clientY });
  }
});

document.addEventListener("change", (e) => {
  if (e.target.id === "fm-sel-all") {
    if (e.target.checked) st.entries.forEach((item) => st.selected.add(item.path));
    else st.selected.clear();
    render();
    return;
  }
  if (e.target.dataset?.sel) {
    if (e.target.checked) st.selected.add(e.target.dataset.sel);
    else st.selected.delete(e.target.dataset.sel);
    render();
    return;
  }
  if (e.target.id === "fm-upload-input" || e.target.id === "fm-upload-folder-input") {
    uploadFiles(e.target.files);
    e.target.value = "";
  }
  if (e.target.id === "sh-access") syncShareDlg();
});

document.addEventListener("input", (e) => {
  if (e.target.id === "sh-name") syncShareDlg();
});

document.addEventListener("keydown", (e) => {
  if (e.key === "Escape" && $("#fm-side")?.classList.contains("open")) {
    setNasDrawer(false);
  }
  if (e.key === "Enter" && e.target.id === "fm-q") {
    e.preventDefault();
    runSearch();
  }
});

$("#share-form").addEventListener("submit", async (e) => {
  e.preventDefault();
  const errEl = $("#sh-err");
  errEl.hidden = true;
  const body = {
    name: $("#sh-name").value.trim(),
    path: $("#sh-path").value.trim(),
    guest_ok: $("#sh-access").value === "1",
    read_only: $("#sh-perm").value === "1",
    browseable: $("#sh-browse").checked,
    valid_users: $("#sh-users").value.trim(),
  };
  try {
    if (st.editingShare) {
      await api(`/smb/shares/${encodeURIComponent(st.editingShare)}`, "PUT", body);
      toast(`Updated share '${st.editingShare}'.`);
    } else {
      await api("/smb/shares", "POST", body);
      toast(`Shared '${body.name}' over SMB.`);
    }
    $("#share-dlg").close();
    await openShares();
  } catch (err) {
    errEl.textContent = err.message;
    errEl.hidden = false;
  }
});

$("#user-form").addEventListener("submit", async (e) => {
  e.preventDefault();
  const errEl = $("#su-err");
  errEl.hidden = true;
  const username = $("#su-name").value.trim();
  const password = $("#su-pass").value;
  try {
    await api("/smb/users", "POST", { username, password });
    toast(`Saved SMB user '${username}'.`);
    $("#user-dlg").close();
    await openShares();
  } catch (err) {
    errEl.textContent = err.message;
    errEl.hidden = false;
  }
});

(async () => {
  const saved = localStorage.getItem("cero-nas-theme") || localStorage.getItem("cero-theme") || "light";
  applyTheme(saved);
  syncLangChrome();
  $("#nas-host").textContent = window.location.hostname || "cerove";
  try {
    const me = await api("/auth/me");
    const u = me.user || me.username || "admin";
    const r = me.role || "";
    $("#nas-user").textContent = r ? `${u} (${r})` : u;
    $("#fm-shell").hidden = false;
    await loadMeta();
    const params = new URLSearchParams(window.location.search);
    const v = params.get("view");
    const p = params.get("path");
    const rootParam = params.get("root");
    const q = params.get("q");
    if (v === "shares") await openShares();
    else if (v === "browse" && p) await openDir(p);
    else if (v === "trash" && rootParam) { st.root = rootParam; await openTrash(); }
    else if (v === "search" && rootParam && q) { st.root = rootParam; await runSearch(q); }
    else await goHome();
    resumePersistedUploads();
  } catch {
    $("#auth-wall").hidden = false;
  }
})();
