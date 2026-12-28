use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashMap};
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::net::{IpAddr, SocketAddr};
use std::path::Path;
use std::sync::{Arc, Mutex, OnceLock, RwLock};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tokio::io::{copy_bidirectional, AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::Notify;

const WAF_CONFIG_FILE: &str = "/etc/cero-ve/waf-config.json";
const WAF_EVENTS_FILE: &str = "/var/lib/cero-ve/waf-events.jsonl";
const WAF_STATS_FILE: &str = "/var/lib/cero-ve/waf-stats.json";
const WAF_BAN_IPSET: &str = "waf_ban";
const MAX_HEAD_BYTES: usize = 32 * 1024;
const MAX_ALLOWED_BODY_MB: u32 = 64;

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
        }
    }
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
    #[serde(default = "default_trusted_proxies")]
    pub trusted_proxies: Vec<String>,
    #[serde(default)]
    pub geoip_csv_path: String,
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
            trusted_proxies: default_trusted_proxies(),
            geoip_csv_path: String::new(),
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
}

#[derive(Debug, Clone, Serialize)]
pub struct WafDecision {
    pub action: String, // "allow" | "log" | "block"
    pub risk_type: String,
    pub rule_id: String,
    pub rule_name: String,
    pub status_code: u16,
}

#[derive(Debug, Clone)]
pub struct WafGeoEntry {
    pub cidr: String,
    pub country_code: String,
    pub country_name: String,
    pub lat: f64,
    pub lon: f64,
}

#[derive(Debug, Clone, Serialize)]
pub struct WafRuntimeStatus {
    pub running: bool,
    pub listen_addr: String,
    pub last_error: String,
    pub geoip_loaded: usize,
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
    rates: Mutex<HashMap<(String, String), (u64, u32)>>,
    geoip: RwLock<Vec<WafGeoEntry>>,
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
                geoip: RwLock::new(geoip),
                runtime: Mutex::new(WafRuntimeStatus {
                    running: false,
                    listen_addr: cfg.listen_addr,
                    last_error: String::new(),
                    geoip_loaded: geo_len,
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

pub fn get_runtime_status() -> WafRuntimeStatus {
    shared()
        .runtime
        .lock()
        .map(|g| g.clone())
        .unwrap_or(WafRuntimeStatus {
            running: false,
            listen_addr: default_listen(),
            last_error: String::new(),
            geoip_loaded: 0,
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
    pub trusted_proxies: Option<Vec<String>>,
    pub geoip_csv_path: Option<String>,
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

fn normalize_inspect(raw: &str) -> String {
    // Two decode passes catch double-encoded traversal/SQLi/XSS payloads cleanly.
    let d1 = url_decode_once(raw);
    let d2 = url_decode_once(&d1);
    d2.to_ascii_lowercase()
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

pub fn check_rate_limit(
    rates: &mut HashMap<(String, String), (u64, u32)>,
    site_id: &str,
    client_ip: &str,
    limit_rpm: u32,
    now_sec: u64,
) -> bool {
    if limit_rpm == 0 {
        return false;
    }
    let bucket = now_sec / 60;
    if rates.len() > 10_000 {
        rates.retain(|_, (b, _)| *b >= bucket.saturating_sub(1));
    }
    let key = (site_id.to_string(), client_ip.to_string());
    let entry = rates.entry(key).or_insert((bucket, 0));
    if entry.0 != bucket {
        *entry = (bucket, 1);
        false
    } else {
        entry.1 = entry.1.saturating_add(1);
        entry.1 > limit_rpm
    }
}

#[allow(clippy::too_many_arguments)]
pub fn evaluate_request(
    cfg: &WafConfig,
    site: &WafSite,
    client_ip: &str,
    method: &str,
    uri: &str,
    headers: &[(String, String)],
    body_preview: &str,
    rate_exceeded: bool,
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

    // 7: Custom rules
    for r in cfg.custom_rules.iter().filter(|r| r.enabled) {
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

    // 8: Built-in high-signal L7 signatures
    let combined = format!("{uri_norm}\n{body_norm}");
    if cfg.rules.bad_methods && matches!(method.to_ascii_uppercase().as_str(), "TRACE" | "TRACK" | "DEBUG") {
        return WafDecision { action: eff_action, risk_type: "method".into(), rule_id: "builtin-method".into(), rule_name: format!("Blocked HTTP method {method}"), status_code: 405 };
    }
    if cfg.rules.scanner_ua && !ua_norm.is_empty() {
        const SCANNERS: &[&str] = &["sqlmap", "nikto", "acunetix", "nessus", "masscan", "zgrab", "nuclei", "wpscan", "dirbuster", "gobuster"];
        if let Some(s) = SCANNERS.iter().find(|s| ua_norm.contains(*s)) {
            return WafDecision { action: eff_action, risk_type: "scanner".into(), rule_id: "builtin-scanner".into(), rule_name: format!("Scanner User-Agent ({s})"), status_code: cfg.block_status };
        }
    }
    if cfg.rules.lfi {
        const LFI: &[&str] = &["../", "..\\", "/etc/passwd", "/etc/shadow", "/proc/self/environ", "php://filter", "php://input", "file:///"];
        if let Some(s) = LFI.iter().find(|s| combined.contains(*s)) {
            return WafDecision { action: eff_action, risk_type: "lfi".into(), rule_id: "builtin-lfi".into(), rule_name: format!("Path traversal / LFI ({s})"), status_code: cfg.block_status };
        }
    }
    if cfg.rules.sqli {
        const SQLI: &[&str] = &["union select", "union all select", " or 1=1", "' or '", "1' or '1'='1", "sleep(", "benchmark(", "waitfor delay", "information_schema", "load_file(", "into outfile", "xp_cmdshell"];
        if let Some(s) = SQLI.iter().find(|s| combined.contains(*s)) {
            return WafDecision { action: eff_action, risk_type: "sqli".into(), rule_id: "builtin-sqli".into(), rule_name: format!("SQL injection pattern ({s})"), status_code: cfg.block_status };
        }
    }
    if cfg.rules.xss {
        const XSS: &[&str] = &["<script", "javascript:", "onerror=", "onload=", "onclick=", "onmouseover=", "document.cookie", "<iframe", "<svg/onload", "<svg onload"];
        if let Some(s) = XSS.iter().find(|s| combined.contains(*s)) {
            return WafDecision { action: eff_action, risk_type: "xss".into(), rule_id: "builtin-xss".into(), rule_name: format!("XSS pattern ({s})"), status_code: cfg.block_status };
        }
    }
    if cfg.rules.rce {
        const RCE: &[&str] = &["; cat /etc", ";cat /etc", "| cat /etc", "|cat /etc", "; id", "| id", "&& whoami", "&&whoami", "; whoami", ";whoami", "; uname", ";uname", "| bash", "|bash", "/bin/sh -c", "/bin/bash -c", "nc -e ", "powershell -enc"];
        if let Some(s) = RCE.iter().find(|s| combined.contains(*s)) {
            return WafDecision { action: eff_action, risk_type: "rce".into(), rule_id: "builtin-rce".into(), rule_name: format!("Command injection ({s})"), status_code: cfg.block_status };
        }
    }
    if cfg.rules.ssrf {
        const SSRF: &[&str] = &["169.254.169.254", "metadata.google.internal", "100.100.100.200"];
        if let Some(s) = SSRF.iter().find(|s| combined.contains(*s)) {
            return WafDecision { action: eff_action, risk_type: "ssrf".into(), rule_id: "builtin-ssrf".into(), rule_name: format!("SSRF metadata target ({s})"), status_code: cfg.block_status };
        }
    }
    if cfg.rules.cc_limit && rate_exceeded {
        return WafDecision { action: eff_action, risk_type: "cc".into(), rule_id: "builtin-cc".into(), rule_name: format!("Rate limit exceeded ({}/min)", site.rate_limit_rpm), status_code: 429 };
    }

    WafDecision { action: "allow".into(), risk_type: String::new(), rule_id: String::new(), rule_name: String::new(), status_code: 200 }
}

pub fn load_geoip_csv(path: &str) -> Vec<WafGeoEntry> {
    if path.trim().is_empty() {
        return Vec::new();
    }
    let Ok(raw) = fs::read_to_string(path.trim()) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for line in raw.lines() {
        let t = line.trim();
        if t.is_empty() || t.starts_with('#') {
            continue;
        }
        let cols: Vec<&str> = t.split(',').map(str::trim).collect();
        if cols.len() >= 5 && is_valid_ip_or_cidr(cols[0]) {
            if let (Ok(lat), Ok(lon)) = (cols[3].parse::<f64>(), cols[4].parse::<f64>()) {
                out.push(WafGeoEntry {
                    cidr: cols[0].into(),
                    country_code: cols[1].to_ascii_uppercase(),
                    country_name: cols[2].into(),
                    lat,
                    lon,
                });
            }
        }
    }
    out
}

fn lookup_geo(entries: &[WafGeoEntry], ip_str: &str) -> Option<WafGeoEntry> {
    let ip = ip_str.parse::<IpAddr>().ok().map(normalize_ip)?;
    entries.iter().find(|e| ip_in_cidr(ip, &e.cidr)).cloned()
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
    if let Ok(mut s) = st.stats.lock() {
        *s = WafStats::default();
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
    let stats = shared().stats.lock().map(|g| g.clone()).unwrap_or_default();
    let events = read_events(2000, "all", "all", "");
    build_overview(&cfg, &stats, &events, get_runtime_status(), now_secs())
}

pub fn get_stats() -> WafStats {
    shared().stats.lock().map(|g| g.clone()).unwrap_or_default()
}

/// Hot-reloadable HTTP/1.1 reverse-proxy WAF loop spawned by cero-daemon.
pub async fn run_waf_proxy_loop() {
    let st = shared();
    loop {
        let cfg = get_config();
        if !cfg.enabled {
            if let Ok(mut rt) = st.runtime.lock() {
                rt.running = false;
                rt.listen_addr = cfg.listen_addr.clone();
                rt.last_error.clear();
            }
            st.notify.notified().await;
            continue;
        }
        let addr_s = cfg.listen_addr.clone();
        let listener = match TcpListener::bind(&addr_s).await {
            Ok(l) => l,
            Err(e) => {
                if let Ok(mut rt) = st.runtime.lock() {
                    rt.running = false;
                    rt.listen_addr = addr_s.clone();
                    rt.last_error = format!("Bind {addr_s} failed: {e}");
                }
                eprintln!("cero-waf failed to bind {addr_s}: {e}");
                tokio::select! {
                    _ = st.notify.notified() => {},
                    _ = tokio::time::sleep(Duration::from_secs(5)) => {},
                }
                continue;
            }
        };
        if let Ok(mut rt) = st.runtime.lock() {
            rt.running = true;
            rt.listen_addr = addr_s.clone();
            rt.last_error.clear();
        }
        println!("cero-waf listening on http://{addr_s}");
        loop {
            tokio::select! {
                _ = st.notify.notified() => {
                    let next = get_config();
                    if !next.enabled || next.listen_addr != addr_s {
                        break;
                    }
                }
                accepted = listener.accept() => {
                    let Ok((stream, peer)) = accepted else { continue };
                    let st_c = st.clone();
                    tokio::spawn(async move {
                        handle_waf_conn(stream, peer, st_c).await;
                    });
                }
            }
        }
    }
}

async fn write_http_json(stream: &mut TcpStream, status: u16, reason: &str, body: &str) {
    let resp = format!(
        "HTTP/1.1 {status} {reason}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\nX-Cero-WAF: 1\r\n\r\n{body}",
        body.len()
    );
    let _ = stream.write_all(resp.as_bytes()).await;
}

async fn handle_waf_conn(mut client: TcpStream, peer: SocketAddr, st: Arc<WafShared>) {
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
    if content_len > max_body {
        write_http_json(&mut client, 413, "Payload Too Large", r#"{"error":"request body exceeds site limit"}"#).await;
        return;
    }

    // shortcut: inspects Content-Length bodies (first 64 KiB); chunked bodies stream through uninspected until a chunk decoder is added.
    let mut body = Vec::with_capacity(content_len.min(64 * 1024));
    body.extend_from_slice(leftover);
    while body.len() < content_len {
        let need = (content_len - body.len()).min(tmp.len());
        let Ok(Ok(n)) = tokio::time::timeout(Duration::from_secs(15), client.read(&mut tmp[..need])).await else {
            return;
        };
        if n == 0 {
            break;
        }
        body.extend_from_slice(&tmp[..n]);
    }
    let inspect_len = body.len().min(64 * 1024);
    let body_preview = String::from_utf8_lossy(&body[..inspect_len]);

    let client_ip = resolve_client_ip(peer.ip(), &headers, &cfg.trusted_proxies);
    let now = now_secs();
    let rate_exceeded = st
        .rates
        .lock()
        .map(|mut r| check_rate_limit(&mut r, &site.id, &client_ip, site.rate_limit_rpm, now))
        .unwrap_or(false);

    let decision = evaluate_request(&cfg, &site, &client_ip, method, uri, &headers, &body_preview, rate_exceeded);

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
        let geo = st.geoip.read().ok().and_then(|g| lookup_geo(&g, &client_ip));
        let ua = headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case("user-agent"))
            .map(|(_, v)| v.chars().take(180).collect::<String>())
            .unwrap_or_default();
        let ev = WafEvent {
            ts: now,
            client_ip: client_ip.clone(),
            country: geo.as_ref().map(|g| g.country_code.clone()).unwrap_or_default(),
            country_name: geo.as_ref().map(|g| g.country_name.clone()).unwrap_or_default(),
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
            || (!is_ws && k.eq_ignore_ascii_case("connection"))
        {
            continue;
        }
        out_head.push_str(&format!("{k}: {v}\r\n"));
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
    if !body.is_empty() && upstream.write_all(&body).await.is_err() {
        return;
    }
    let _ = copy_bidirectional(&mut client, &mut upstream).await;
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
        let d = evaluate_request(&cfg, &site_blk, "203.0.113.10", "GET", "/dl?f=%252e%252e%252fetc/passwd", &[], "", false);
        assert_eq!(d.action, "block");
        assert_eq!(d.risk_type, "lfi");

        // SQLi in log mode logs without blocking
        let d = evaluate_request(&cfg, &site_log, "203.0.113.10", "GET", "/item?id=1%20UNION%20SELECT%201", &[], "", false);
        assert_eq!(d.action, "log");
        assert_eq!(d.risk_type, "sqli");

        // XSS in body
        let d = evaluate_request(&cfg, &site_blk, "203.0.113.10", "POST", "/comment", &[], "<script>alert(1)</script>", false);
        assert_eq!(d.action, "block");
        assert_eq!(d.risk_type, "xss");

        // RCE + SSRF + scanner UA + CC limit
        assert_eq!(evaluate_request(&cfg, &site_blk, "203.0.113.10", "GET", "/x?c=1;whoami", &[], "", false).risk_type, "rce");
        assert_eq!(evaluate_request(&cfg, &site_blk, "203.0.113.10", "GET", "/fetch?u=http://169.254.169.254/", &[], "", false).risk_type, "ssrf");
        assert_eq!(evaluate_request(&cfg, &site_blk, "203.0.113.10", "GET", "/", &[("User-Agent".into(), "sqlmap/1.8".into())], "", false).risk_type, "scanner");
        assert_eq!(evaluate_request(&cfg, &site_blk, "203.0.113.10", "GET", "/", &[], "", true).status_code, 429);

        // Site off allows clean/attack traffic
        assert_eq!(evaluate_request(&cfg, &site_off, "203.0.113.10", "GET", "/?x=union+select+1", &[], "", false).action, "allow");

        // IP whitelist overrides blacklist and SQLi
        cfg.lists.ip_black.push(WafListEntry { id: "b1".into(), value: "10.1.2.3/32".into(), comment: "".into(), created_at: 0 });
        assert_eq!(evaluate_request(&cfg, &site_blk, "10.1.2.3", "GET", "/", &[], "", false).risk_type, "ip_blacklist");
        cfg.lists.ip_white.push(WafListEntry { id: "w1".into(), value: "10.1.2.0/24".into(), comment: "".into(), created_at: 0 });
        assert_eq!(evaluate_request(&cfg, &site_blk, "10.1.2.3", "GET", "/?q=union+select+1", &[], "", false).action, "allow");

        // Clean request passes
        assert_eq!(evaluate_request(&cfg, &site_blk, "203.0.113.20", "GET", "/about?lang=id", &[("User-Agent".into(), "Mozilla/5.0".into())], "", false).action, "allow");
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
        assert!(!check_rate_limit(&mut rates, "s1", "1.2.3.4", 2, 180));
    }

    #[test]
    fn aggregates_overview_and_geo_points() {
        let cfg = WafConfig { sites: vec![test_site("block")], ..Default::default() };
        let stats = WafStats { total_requests: 10, blocked_requests: 2, logged_requests: 1, ..Default::default() };
        let events = vec![
            WafEvent { ts: 3600 * 100, client_ip: "203.0.113.5".into(), country: "US".into(), country_name: "United States".into(), lat: Some(37.7), lon: Some(-97.0), host: "cerosphere.my.id".into(), method: "GET".into(), uri: "/login?a=1".into(), risk_type: "sqli".into(), rule_id: "builtin-sqli".into(), rule_name: "SQLi".into(), action: "blocked".into(), site_id: "s1".into(), ua: "sqlmap".into() },
            WafEvent { ts: 3600 * 100, client_ip: "203.0.113.5".into(), country: "US".into(), country_name: "United States".into(), lat: Some(37.7), lon: Some(-97.0), host: "cerosphere.my.id".into(), method: "GET".into(), uri: "/login?a=2".into(), risk_type: "xss".into(), rule_id: "builtin-xss".into(), rule_name: "XSS".into(), action: "blocked".into(), site_id: "s1".into(), ua: "curl".into() },
        ];
        let ov = build_overview(&cfg, &stats, &events, WafRuntimeStatus { running: true, listen_addr: "0.0.0.0:8088".into(), last_error: String::new(), geoip_loaded: 1 }, 3600 * 100);
        assert_eq!(ov.top_ips[0].key, "203.0.113.5");
        assert_eq!(ov.top_ips[0].count, 2);
        assert_eq!(ov.top_uris[0].key, "/login");
        assert_eq!(ov.geo_points.len(), 1);
        assert_eq!(ov.hourly_24h[23].count, 2);
    }
}
