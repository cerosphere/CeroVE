use serde::{Deserialize, Serialize};
use std::fs;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use crate::kvm::{
    ensure_dirs, list_vms, sanitize_tag, start_vm, vm_config_path, DATA_ROOT,
};
use tokio::io::AsyncWriteExt;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ClusterNode {
    pub name: String,
    pub endpoint: String,
    pub role: String,
    pub status: String,
    pub added_at: u64,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub tls_pin: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ClusterState {
    pub cluster_name: String,
    pub join_token: String,
    pub nodes: Vec<ClusterNode>,
    #[serde(default)]
    pub require_mtls: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HaResource {
    pub vmid: u32,
    #[serde(default = "default_vm_kind")]
    pub resource_type: String, // "vm" | "ct"
    #[serde(default)]
    pub ct_name: String,
    #[serde(default)]
    pub group: String,
    #[serde(default)]
    pub owner_node: String,
    pub desired_state: String,
    pub max_restart: u32,
    #[serde(default = "default_one")]
    pub max_relocate: u32,
    pub enabled: bool,
}

fn default_vm_kind() -> String {
    "vm".into()
}

fn default_one() -> u32 {
    1
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HaGroup {
    pub name: String,
    pub nodes: Vec<String>,
    #[serde(default)]
    pub restricted: bool,
    #[serde(default)]
    pub nofailback: bool,
    #[serde(default)]
    pub priorities: std::collections::HashMap<String, i32>,
    #[serde(default)]
    pub comment: String,
}

#[derive(Debug, Deserialize)]
pub struct UpsertHaGroupRequest {
    pub name: String,
    pub nodes: Vec<String>,
    pub restricted: Option<bool>,
    pub nofailback: Option<bool>,
    pub priorities: Option<std::collections::HashMap<String, i32>>,
    pub comment: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HaAffinityRule {
    pub name: String,
    #[serde(default = "default_affinity_kind")]
    pub kind: String, // "positive" | "negative"
    #[serde(default)]
    pub resources: Vec<String>, // e.g. ["vm:100", "ct:101"]
    #[serde(default)]
    pub comment: String,
}

fn default_affinity_kind() -> String {
    "negative".into()
}

#[derive(Debug, Deserialize)]
pub struct UpsertHaAffinityRequest {
    pub name: String,
    pub kind: String,
    pub resources: Vec<String>,
    pub comment: Option<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct HaWatchdogConfig {
    #[serde(default)]
    pub softdog_enabled: bool,
}

const STONITH_FILE: &str = "/etc/cero-ve/stonith.json";

fn default_true_stonith() -> bool {
    true
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StonithDevice {
    pub node: String,
    pub kind: String, // "ipmi" | "redfish"
    pub host: String,
    #[serde(default)]
    pub username: String,
    #[serde(default)]
    pub password: String,
    #[serde(default = "default_true_stonith")]
    pub tls_verify: bool,
    #[serde(default)]
    pub ca_cert_path: String,
    #[serde(default = "default_true_stonith")]
    pub enabled: bool,
}

pub fn list_stonith_devices() -> Vec<StonithDevice> {
    let mut list: Vec<StonithDevice> = fs::read_to_string(STONITH_FILE)
        .ok()
        .and_then(|s| serde_json::from_str(&s).ok())
        .unwrap_or_default();
    for d in &mut list {
        d.password = crate::auth::unseal_secret_or_empty(&d.password, "stonith.password");
    }
    list
}

pub fn validate_stonith_device(d: &StonithDevice) -> Result<(), String> {
    let _ = sanitize_tag(&d.node)?;
    if !matches!(d.kind.as_str(), "ipmi" | "redfish") {
        return Err("STONITH kind must be 'ipmi' or 'redfish'".into());
    }
    let h = d.host.trim();
    if h.is_empty() || h.starts_with('-') || h.chars().any(|c| c.is_whitespace() || c.is_control()) {
        return Err("Invalid STONITH host".into());
    }
    if d.kind == "redfish" {
        if d.tls_verify && !h.starts_with("https://") {
            return Err("Redfish host must start with https:// when tls_verify is enabled".into());
        }
        if !h.starts_with("https://") && !h.starts_with("http://") {
            return Err("Redfish host must start with https:// or http://".into());
        }
    }
    let _ = crate::auth::validate_ca_cert_path(&d.ca_cert_path)?;
    Ok(())
}

pub fn upsert_stonith_device(mut dev: StonithDevice) -> Result<Vec<StonithDevice>, String> {
    dev.node = sanitize_tag(&dev.node)?;
    dev.kind = dev.kind.trim().to_ascii_lowercase();
    dev.host = dev.host.trim().trim_end_matches('/').to_string();
    dev.username = dev.username.trim().to_string();
    dev.ca_cert_path = crate::auth::validate_ca_cert_path(&dev.ca_cert_path)?;
    validate_stonith_device(&dev)?;
    let mut list = list_stonith_devices();
    if dev.password.is_empty() || dev.password == "********" {
        if let Some(prev) = list.iter().find(|x| x.node == dev.node) {
            dev.password = prev.password.clone();
        } else if dev.password == "********" {
            dev.password.clear();
        }
    }
    list.retain(|x| x.node != dev.node);
    list.push(dev);
    let mut disk = list.clone();
    for d in &mut disk {
        d.password = crate::auth::seal_secret(&d.password)?;
    }
    let json = serde_json::to_string_pretty(&disk).map_err(|e| e.to_string())?;
    crate::auth::write_secret_file(Path::new(STONITH_FILE), &json)?;
    Ok(list)
}

pub fn delete_stonith_device(node: &str) -> Result<Vec<StonithDevice>, String> {
    let clean = sanitize_tag(node)?;
    let mut list = list_stonith_devices();
    list.retain(|x| x.node != clean);
    let mut disk = list.clone();
    for d in &mut disk {
        d.password = crate::auth::seal_secret(&d.password)?;
    }
    let json = serde_json::to_string_pretty(&disk).map_err(|e| e.to_string())?;
    crate::auth::write_secret_file(Path::new(STONITH_FILE), &json)?;
    Ok(list)
}

fn has_enabled_stonith(node: &str) -> bool {
    list_stonith_devices().iter().any(|d| d.node == node && d.enabled)
}

pub async fn fence_node(node: &str, action: &str) -> Result<String, String> {
    let clean = sanitize_tag(node)?;
    let dev = list_stonith_devices()
        .into_iter()
        .find(|d| d.node == clean && d.enabled)
        .ok_or_else(|| format!("No enabled STONITH device configured for '{clean}'"))?;
    let act = match action.trim().to_ascii_lowercase().as_str() {
        "off" => "off",
        "status" => "status",
        "reset" | "" => "reset",
        _ => return Err("STONITH action must be 'reset', 'off', or 'status'".into()),
    };
    match dev.kind.as_str() {
        "ipmi" => {
            let mut cmd = tokio::process::Command::new("timeout");
            cmd.args(["-k", "2", "20", "ipmitool", "-I", "lanplus", "-H", &dev.host]);
            if !dev.username.is_empty() {
                cmd.args(["-U", &dev.username]);
            }
            if !dev.password.is_empty() {
                cmd.arg("-E").env("IPMI_PASSWORD", &dev.password);
            }
            let out = cmd.args(["chassis", "power", act]).output().await.map_err(|e| format!("ipmitool failed: {e}"))?;
            if !out.status.success() {
                return Err(if out.status.code() == Some(127) {
                    "ipmitool not installed on host".into()
                } else {
                    String::from_utf8_lossy(&out.stderr).trim().to_string()
                });
            }
            Ok(String::from_utf8_lossy(&out.stdout).trim().to_string())
        }
        "redfish" => {
            let base = dev.host.trim_end_matches('/');
            let mut cmd = tokio::process::Command::new("timeout");
            cmd.args(["-k", "2", "20", "curl", "-sfS", "--max-time", "15"]);
            if !dev.tls_verify {
                cmd.arg("-k");
            } else if !dev.ca_cert_path.trim().is_empty() {
                cmd.args(["--cacert", dev.ca_cert_path.trim()]);
            }
            let mut cfg = String::new();
            if !dev.username.is_empty() {
                let u = dev.username.replace('\\', "\\\\").replace('"', "\\\"");
                let p = dev.password.replace('\\', "\\\\").replace('"', "\\\"");
                if u.chars().chain(p.chars()).any(|c| matches!(c, '\r' | '\n' | '\0')) {
                    return Err("Invalid control characters in STONITH credentials".into());
                }
                cfg.push_str(&format!("user = \"{u}:{p}\"\n"));
            }
            if !cfg.is_empty() {
                cmd.args(["-K", "-"]).stdin(std::process::Stdio::piped());
            }
            if act == "status" {
                cmd.arg(format!("{base}/redfish/v1/Systems/1"));
            } else {
                let rtype = if act == "off" { "ForceOff" } else { "ForceRestart" };
                cmd.args([
                    "-X", "POST",
                    "-H", "Content-Type: application/json",
                    "-d", &format!("{{\"ResetType\":\"{rtype}\"}}"),
                    &format!("{base}/redfish/v1/Systems/1/Actions/ComputerSystem.Reset"),
                ]);
            }
            cmd.stdout(std::process::Stdio::piped()).stderr(std::process::Stdio::piped());
            let mut child = cmd.spawn().map_err(|e| format!("redfish curl failed: {e}"))?;
            if !cfg.is_empty() {
                if let Some(mut sin) = child.stdin.take() {
                    let _ = sin.write_all(cfg.as_bytes()).await;
                }
            }
            let out = child.wait_with_output().await.map_err(|e| format!("redfish curl failed: {e}"))?;
            if !out.status.success() {
                return Err(String::from_utf8_lossy(&out.stderr).trim().to_string());
            }
            Ok(format!("Redfish {act} sent to {clean}"))
        }
        _ => Err("Unsupported STONITH kind".into()),
    }
}

#[derive(Debug, Deserialize)]
pub struct CreateClusterRequest {
    pub cluster_name: String,
    #[serde(default)]
    pub endpoint: Option<String>,
}

#[derive(Debug, Deserialize)]
pub struct JoinNodeRequest {
    pub name: String,
    pub endpoint: String,
    pub token: Option<String>,
    #[serde(default)]
    pub tls_pin: Option<String>,
}

#[derive(Debug, Deserialize)]
pub struct UpsertHaRequest {
    pub vmid: u32,
    pub resource_type: Option<String>,
    pub ct_name: Option<String>,
    pub group: Option<String>,
    pub owner_node: Option<String>,
    pub desired_state: String,
    pub max_restart: Option<u32>,
    pub max_relocate: Option<u32>,
    pub enabled: Option<bool>,
}

const HA_MAINTENANCE_FILE: &str = "/etc/cero-ve/ha-maintenance.json";

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct HaMaintenanceState {
    #[serde(default)]
    pub maintenance_nodes: Vec<String>,
}

pub fn get_ha_maintenance() -> HaMaintenanceState {
    fs::read_to_string(HA_MAINTENANCE_FILE)
        .ok()
        .and_then(|s| serde_json::from_str(&s).ok())
        .unwrap_or_default()
}

fn write_ha_atomic(path: &Path, content: &str) -> Result<(), String> {
    if let Some(parent) = path.parent() {
        let _ = fs::create_dir_all(parent);
    }
    let tmp = path.with_extension("json.tmp");
    fs::write(&tmp, content).map_err(|e| e.to_string())?;
    fs::rename(&tmp, path).map_err(|e| {
        let _ = fs::remove_file(&tmp);
        e.to_string()
    })
}

pub fn set_ha_maintenance(node: &str, enabled: bool) -> Result<HaMaintenanceState, String> {
    let clean = sanitize_tag(node)?;
    let mut st = get_ha_maintenance();
    st.maintenance_nodes.retain(|n| n != &clean);
    if enabled {
        st.maintenance_nodes.push(clean);
    }
    let _ = fs::create_dir_all("/etc/cero-ve");
    write_ha_atomic(Path::new(HA_MAINTENANCE_FILE), &serde_json::to_string_pretty(&st).map_err(|e| e.to_string())?)?;
    Ok(st)
}

pub async fn evacuate_node_ha_guests(node: &str) -> Vec<String> {
    let mut log = Vec::new();
    let local_host = fs::read_to_string("/etc/hostname")
        .map(|s| s.trim().to_string())
        .unwrap_or_else(|_| "cerove".into());
    if node != local_host {
        return log;
    }
    let Some(cl) = load_cluster() else { return log };
    let maint = get_ha_maintenance();
    let mut target_peer: Option<String> = None;
    for peer in &cl.nodes {
        if peer.name == local_host || maint.maintenance_nodes.contains(&peer.name) {
            continue;
        }
        if peer_http_get(&peer.endpoint, pin_opt(&peer.tls_pin), "/api/v1/health", None, None, None).await.is_some() {
            target_peer = Some(peer.name.clone());
            break;
        }
    }
    let Some(dst) = target_peer else {
        return log;
    };
    let ha_list = list_ha_resources();
    let vms = list_vms().unwrap_or_default();
    let cts = crate::lxc::list_containers().unwrap_or_default();
    for ha in ha_list.into_iter().filter(|h| h.enabled && h.desired_state == "started") {
        if ha.resource_type == "vm" {
            if vms.iter().any(|v| v.config.id == ha.vmid && v.status == "running") {
                match migrate_vm_to_peer(ha.vmid, &dst, true).await {
                    Ok(m) => log.push(format!("Evacuated VM {}: {m}", ha.vmid)),
                    Err(e) => log.push(format!("VM {} evacuate failed: {e}", ha.vmid)),
                }
            }
        } else if ha.resource_type == "ct" && !ha.ct_name.is_empty() {
            if cts.iter().any(|c| c.name == ha.ct_name && c.state == "running") {
                match migrate_ct_to_peer(&ha.ct_name, &dst, true).await {
                    Ok(m) => log.push(format!("Evacuated CT {}: {m}", ha.ct_name)),
                    Err(e) => log.push(format!("CT {} evacuate failed: {e}", ha.ct_name)),
                }
            }
        }
    }
    log
}

fn cluster_path() -> PathBuf {
    Path::new(DATA_ROOT).join("cluster.json")
}

fn ha_path() -> PathBuf {
    Path::new(DATA_ROOT).join("ha.json")
}

fn now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

pub fn load_cluster() -> Option<ClusterState> {
    let raw = fs::read_to_string(cluster_path()).ok()?;
    let mut state: ClusterState = serde_json::from_str(&raw).ok()?;
    state.join_token = crate::auth::unseal_secret_or_empty(&state.join_token, "cluster.join_token");
    Some(state)
}

fn save_cluster(state: &ClusterState) -> Result<(), String> {
    let mut disk = state.clone();
    disk.join_token = crate::auth::seal_secret(&disk.join_token)?;
    let json = serde_json::to_string_pretty(&disk).map_err(|e| e.to_string())?;
    crate::auth::write_secret_file(&cluster_path(), &json)
}

pub fn curl_cfg_header(name: &str, value: &str) -> Option<String> {
    if value.chars().any(|c| matches!(c, '\r' | '\n' | '\0')) {
        return None;
    }
    let escaped = value.replace('\\', "\\\\").replace('"', "\\\"");
    Some(format!("header = \"{name}: {escaped}\"\n"))
}

pub fn validate_peer_proxy_path(path: &str) -> Result<(), String> {
    if !path.starts_with("/api/v1/")
        || path.contains("..")
        || path.contains('\\')
        || !path
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '/' | '_' | '-' | '.' | '?' | '=' | '&' | ':' | '%' | '@' | '+'))
    {
        return Err("Invalid peer proxy path".into());
    }
    let bytes = path.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' {
            if i + 2 >= bytes.len()
                || !bytes[i + 1].is_ascii_hexdigit()
                || !bytes[i + 2].is_ascii_hexdigit()
            {
                return Err("Invalid percent encoding in peer proxy path".into());
            }
            let hex = &path[i + 1..i + 3];
            if matches!(hex.to_ascii_lowercase().as_str(), "2e" | "2f" | "5c" | "00") {
                return Err("Disallowed encoded sequence in peer proxy path".into());
            }
            i += 3;
            continue;
        }
        i += 1;
    }
    Ok(())
}

pub fn is_loopback_host(host: &str) -> bool {
    let h = host.trim();
    h.is_empty() || h.eq_ignore_ascii_case("localhost") || h == "::1" || h.starts_with("127.")
}

pub const CLUSTER_KNOWN_HOSTS: &str = "/etc/cero-ve/cluster-known-hosts";

/// Validates a curl --pinnedpubkey SPKI SHA-256 pin ("sha256//<44-char base64>").
pub fn validate_tls_pin(pin: &str) -> bool {
    let Some(b64) = pin.strip_prefix("sha256//") else {
        return false;
    };
    b64.len() == 44
        && b64.ends_with('=')
        && b64.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'/' | b'='))
}

/// Computes the SPKI SHA-256 curl pin for a PEM certificate file.
pub fn tls_spki_pin_from_file(cert_path: &str) -> Option<String> {
    if !Path::new(cert_path).is_file() {
        return None;
    }
    let out = std::process::Command::new("sh")
        .args([
            "-c",
            "openssl x509 -in \"$1\" -pubkey -noout 2>/dev/null | openssl pkey -pubin -outform der 2>/dev/null | openssl dgst -sha256 -binary | openssl base64 -A",
            "_",
            cert_path,
        ])
        .output()
        .ok()?;
    if !out.status.success() {
        return None;
    }
    let b64 = String::from_utf8_lossy(&out.stdout).trim().to_string();
    let pin = format!("sha256//{b64}");
    validate_tls_pin(&pin).then_some(pin)
}

pub fn local_tls_spki_pin() -> Option<String> {
    tls_spki_pin_from_file("/etc/cero-ve/tls/cert.pem")
}

pub const CLUSTER_CA_CERT: &str = "/etc/cero-ve/tls/cluster-ca.pem";
pub const CLUSTER_CA_KEY: &str = "/etc/cero-ve/tls/cluster-ca.key";
pub const CLUSTER_CLIENT_CERT: &str = "/etc/cero-ve/tls/cluster-client.pem";
pub const CLUSTER_CLIENT_KEY: &str = "/etc/cero-ve/tls/cluster-client.key";
pub const CLUSTER_REVOKED_SERIALS: &str = "/etc/cero-ve/tls/revoked-serials.json";
pub const CLUSTER_NODE_SERIALS: &str = "/etc/cero-ve/tls/node-serials.json";

fn normalize_serial(s: &str) -> String {
    let hex: String = s.trim().chars().filter(|c| c.is_ascii_hexdigit()).collect::<String>().to_ascii_lowercase();
    let trimmed = hex.trim_start_matches('0');
    if trimmed.is_empty() { "0".into() } else { trimmed.to_string() }
}

fn der_read_tlv(data: &[u8], off: usize) -> Option<(u8, usize, usize, usize)> {
    let tag = *data.get(off)?;
    let len0 = *data.get(off + 1)?;
    let (hdr_end, len) = if len0 < 0x80 {
        (off + 2, len0 as usize)
    } else {
        let n = (len0 & 0x7f) as usize;
        if n == 0 || n > 4 {
            return None;
        }
        let mut l = 0usize;
        for i in 0..n {
            l = (l << 8) | (*data.get(off + 2 + i)? as usize);
        }
        (off + 2 + n, l)
    };
    let end = hdr_end.checked_add(len)?;
    if end > data.len() {
        return None;
    }
    Some((tag, hdr_end, end, end))
}

/// Extracts (Subject CN, lowercase hex serialNumber) from an X.509 DER certificate without spawning openssl.
pub fn extract_cert_cn_and_serial(der: &[u8]) -> Option<(String, String)> {
    let (t0, s0, e0, _) = der_read_tlv(der, 0)?;
    if t0 != 0x30 { return None; }
    let (t1, mut pos, tbs_end, _) = der_read_tlv(der, s0)?;
    if t1 != 0x30 || tbs_end > e0 { return None; }
    // Optional [0] version tag.
    if let Some((0xa0, _, _, next)) = der_read_tlv(der, pos) {
        pos = next;
    }
    let (st, ss, se, next) = der_read_tlv(der, pos)?;
    if st != 0x02 || se > tbs_end { return None; }
    let serial_hex = der[ss..se].iter().map(|b| format!("{b:02x}")).collect::<String>();
    let serial = normalize_serial(&serial_hex);
    // Skip signature, issuer, validity SEQUENCEs -> reach subject SEQUENCE.
    pos = next;
    for _ in 0..3 {
        let (tag, _, _, nxt) = der_read_tlv(der, pos)?;
        if tag != 0x30 || nxt > tbs_end { return None; }
        pos = nxt;
    }
    let (subj_t, mut spos, subj_end, _) = der_read_tlv(der, pos)?;
    if subj_t != 0x30 || subj_end > tbs_end { return None; }
    let mut cn = None;
    while spos < subj_end {
        let (set_t, mut rpos, set_end, set_next) = der_read_tlv(der, spos)?;
        if set_t == 0x31 && set_end <= subj_end {
            while rpos < set_end {
                let (seq_t, apos, seq_end, seq_next) = der_read_tlv(der, rpos)?;
                if seq_t == 0x30 && seq_end <= set_end {
                    if let Some((0x06, os, oe, after_oid)) = der_read_tlv(der, apos) {
                        if &der[os..oe] == [0x55, 0x04, 0x03] {
                            if let Some((vt, vs, ve, _)) = der_read_tlv(der, after_oid) {
                                if matches!(vt, 0x0c | 0x13 | 0x16) && ve <= seq_end {
                                    cn = std::str::from_utf8(&der[vs..ve]).ok().map(|x| x.trim().to_string());
                                }
                            }
                        }
                    }
                }
                rpos = seq_next;
            }
        }
        spos = set_next;
    }
    cn.filter(|s| !s.is_empty()).map(|c| (c, serial))
}

fn read_pem_cert_cn_serial(cert_path: &str) -> Option<(String, String)> {
    let f = fs::File::open(cert_path).ok()?;
    let mut r = std::io::BufReader::new(f);
    let cert = rustls_pemfile::certs(&mut r).next()?.ok()?;
    extract_cert_cn_and_serial(cert.as_ref())
}

pub fn list_revoked_serials() -> Vec<String> {
    fs::read_to_string(CLUSTER_REVOKED_SERIALS)
        .ok()
        .and_then(|s| serde_json::from_str::<Vec<String>>(&s).ok())
        .unwrap_or_default()
}

pub fn is_cert_serial_revoked(serial: &str) -> bool {
    let norm = normalize_serial(serial);
    list_revoked_serials().iter().any(|s| normalize_serial(s) == norm)
}

pub fn revoke_cluster_serial(serial: &str) -> Result<Vec<String>, String> {
    let norm = normalize_serial(serial);
    if norm == "0" {
        return Err("Invalid certificate serial".into());
    }
    let mut list = list_revoked_serials();
    if !list.iter().any(|s| normalize_serial(s) == norm) {
        list.push(norm);
    }
    let _ = fs::create_dir_all("/etc/cero-ve/tls");
    let raw = serde_json::to_string_pretty(&list).map_err(|e| e.to_string())?;
    fs::write(CLUSTER_REVOKED_SERIALS, raw).map_err(|e| e.to_string())?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(CLUSTER_REVOKED_SERIALS, fs::Permissions::from_mode(0o644));
    }
    Ok(list)
}

fn load_node_serials() -> std::collections::BTreeMap<String, String> {
    fs::read_to_string(CLUSTER_NODE_SERIALS)
        .ok()
        .and_then(|s| serde_json::from_str(&s).ok())
        .unwrap_or_default()
}

fn save_node_serials(map: &std::collections::BTreeMap<String, String>) -> Result<(), String> {
    let _ = fs::create_dir_all("/etc/cero-ve/tls");
    let raw = serde_json::to_string_pretty(map).map_err(|e| e.to_string())?;
    fs::write(CLUSTER_NODE_SERIALS, raw).map_err(|e| e.to_string())
}

pub fn revoke_cluster_node_cert(node: &str) -> Result<Option<String>, String> {
    let mut map = load_node_serials();
    if let Some(ser) = map.remove(node) {
        let _ = revoke_cluster_serial(&ser)?;
        let _ = save_node_serials(&map);
        return Ok(Some(ser));
    }
    Ok(None)
}

pub fn init_cluster_ca() -> Result<serde_json::Value, String> {
    let _ = fs::create_dir_all("/etc/cero-ve/tls");
    if !Path::new(CLUSTER_CA_CERT).is_file() || !Path::new(CLUSTER_CA_KEY).is_file() {
        let out = std::process::Command::new("openssl")
            .args([
                "req", "-x509", "-newkey", "ec",
                "-pkeyopt", "ec_paramgen_curve:P-256",
                "-nodes", "-days", "3650",
                "-subj", "/CN=cero-cluster-ca",
                "-keyout", CLUSTER_CA_KEY,
                "-out", CLUSTER_CA_CERT,
            ])
            .output()
            .map_err(|e| format!("openssl CA generation failed: {e}"))?;
        if !out.status.success() {
            return Err(format!("openssl CA failed: {}", String::from_utf8_lossy(&out.stderr).trim()));
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = fs::set_permissions(CLUSTER_CA_KEY, fs::Permissions::from_mode(0o600));
            let _ = fs::set_permissions(CLUSTER_CA_CERT, fs::Permissions::from_mode(0o644));
        }
    }
    if !Path::new(CLUSTER_CLIENT_CERT).is_file() || !Path::new(CLUSTER_CLIENT_KEY).is_file() {
        let _ = issue_cluster_client_cert(&local_node_name(), false)?;
    }
    Ok(cluster_ca_status())
}

pub fn issue_cluster_client_cert(node_name: &str, rotate: bool) -> Result<serde_json::Value, String> {
    let clean = sanitize_tag(node_name)?;
    if !Path::new(CLUSTER_CA_CERT).is_file() || !Path::new(CLUSTER_CA_KEY).is_file() {
        return Err("Cluster CA is not initialized (run 'cero cluster ca init' first)".into());
    }
    if rotate {
        let _ = revoke_cluster_node_cert(&clean);
    }
    let tmp = PathBuf::from(format!("/run/cero-ve/ca-issue-{}-{}", std::process::id(), crate::auth::random_hex(4)));
    fs::create_dir_all(&tmp).map_err(|e| e.to_string())?;
    let key_p = tmp.join("client.key");
    let csr_p = tmp.join("client.csr");
    let crt_p = tmp.join("client.pem");
    let ext_p = tmp.join("ext.cnf");
    let cleanup = || { let _ = fs::remove_dir_all(&tmp); };
    let res = (|| -> Result<serde_json::Value, String> {
        fs::write(&ext_p, "basicConstraints=CA:FALSE\nkeyUsage=digitalSignature\nextendedKeyUsage=clientAuth\n")
            .map_err(|e| e.to_string())?;
        let r1 = std::process::Command::new("openssl")
            .args([
                "req", "-new", "-newkey", "ec",
                "-pkeyopt", "ec_paramgen_curve:P-256",
                "-nodes", "-subj", &format!("/CN={clean}"),
                "-keyout", &key_p.to_string_lossy(),
                "-out", &csr_p.to_string_lossy(),
            ])
            .output()
            .map_err(|e| format!("openssl CSR failed: {e}"))?;
        if !r1.status.success() {
            return Err(format!("openssl CSR failed: {}", String::from_utf8_lossy(&r1.stderr).trim()));
        }
        let r2 = std::process::Command::new("openssl")
            .args([
                "x509", "-req", "-in", &csr_p.to_string_lossy(),
                "-CA", CLUSTER_CA_CERT, "-CAkey", CLUSTER_CA_KEY, "-CAcreateserial",
                "-out", &crt_p.to_string_lossy(), "-days", "365",
                "-extfile", &ext_p.to_string_lossy(),
            ])
            .output()
            .map_err(|e| format!("openssl sign failed: {e}"))?;
        if !r2.status.success() {
            return Err(format!("openssl sign failed: {}", String::from_utf8_lossy(&r2.stderr).trim()));
        }
        let ca_pem = fs::read_to_string(CLUSTER_CA_CERT).map_err(|e| e.to_string())?;
        let cert_pem = fs::read_to_string(&crt_p).map_err(|e| e.to_string())?;
        let key_pem = fs::read_to_string(&key_p).map_err(|e| e.to_string())?;
        let (_, serial) = read_pem_cert_cn_serial(&crt_p.to_string_lossy())
            .ok_or_else(|| "Failed reading serial from issued certificate".to_string())?;
        let mut map = load_node_serials();
        map.insert(clean.clone(), serial.clone());
        let _ = save_node_serials(&map);
        if clean == local_node_name() {
            install_cluster_client_bundle(&ca_pem, &cert_pem, &key_pem)?;
        }
        Ok(serde_json::json!({
            "node": clean,
            "serial": serial,
            "ca_pem": ca_pem,
            "cert_pem": cert_pem,
            "key_pem": key_pem,
        }))
    })();
    cleanup();
    res
}

pub fn install_cluster_client_bundle(ca_pem: &str, cert_pem: &str, key_pem: &str) -> Result<(), String> {
    if ca_pem.trim().is_empty() || cert_pem.trim().is_empty() || key_pem.trim().is_empty() {
        return Err("ca_pem, cert_pem, and key_pem are required".into());
    }
    let _ = fs::create_dir_all("/etc/cero-ve/tls");
    fs::write(CLUSTER_CA_CERT, ca_pem).map_err(|e| e.to_string())?;
    fs::write(CLUSTER_CLIENT_CERT, cert_pem).map_err(|e| e.to_string())?;
    fs::write(CLUSTER_CLIENT_KEY, key_pem).map_err(|e| e.to_string())?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(CLUSTER_CA_CERT, fs::Permissions::from_mode(0o644));
        let _ = fs::set_permissions(CLUSTER_CLIENT_CERT, fs::Permissions::from_mode(0o644));
        let _ = fs::set_permissions(CLUSTER_CLIENT_KEY, fs::Permissions::from_mode(0o600));
    }
    Ok(())
}

pub fn cluster_ca_status() -> serde_json::Value {
    let client_meta = read_pem_cert_cn_serial(CLUSTER_CLIENT_CERT);
    let require_mtls = load_cluster().map(|c| c.require_mtls).unwrap_or(false);
    serde_json::json!({
        "ca_exists": Path::new(CLUSTER_CA_CERT).is_file(),
        "ca_key_exists": Path::new(CLUSTER_CA_KEY).is_file(),
        "ca_pin": tls_spki_pin_from_file(CLUSTER_CA_CERT).unwrap_or_default(),
        "client_cert_exists": client_meta.is_some() && Path::new(CLUSTER_CLIENT_KEY).is_file(),
        "client_cn": client_meta.as_ref().map(|x| x.0.clone()).unwrap_or_default(),
        "client_serial": client_meta.as_ref().map(|x| x.1.clone()).unwrap_or_default(),
        "revoked_count": list_revoked_serials().len(),
        "require_mtls": require_mtls,
        "node_serials": load_node_serials(),
    })
}

pub fn set_cluster_require_mtls(require: bool) -> Result<bool, String> {
    let mut cl = load_cluster().ok_or_else(|| "No cluster configured".to_string())?;
    if require && (!Path::new(CLUSTER_CA_CERT).is_file() || !Path::new(CLUSTER_CLIENT_CERT).is_file()) {
        return Err("Initialize and enroll Cluster CA mTLS certs before enforcing require_mtls".into());
    }
    cl.require_mtls = require;
    save_cluster(&cl)?;
    Ok(require)
}

/// Builds curl TLS flags: self-signed LAN peers enforce SPKI pinning via --pinnedpubkey when pinned,
/// and present the node's mTLS client cert automatically when enrolled.
pub fn peer_curl_tls_args_with_client(
    endpoint: &str,
    tls_pin: Option<&str>,
    base_flags: &str,
    client_cert: Option<&str>,
    client_key: Option<&str>,
) -> Vec<String> {
    let mut args = vec![base_flags.to_string()];
    if endpoint.trim_start().starts_with("https://") {
        // -k skips CA/SAN checks for self-signed LAN certs; --pinnedpubkey still strictly enforces exact pubkey match.
        args.push("-k".to_string());
        if let Some(pin) = tls_pin.map(str::trim).filter(|p| validate_tls_pin(p)) {
            args.push("--pinnedpubkey".to_string());
            args.push(pin.to_string());
        }
        if let (Some(c), Some(k)) = (client_cert, client_key) {
            args.push("--cert".to_string());
            args.push(c.to_string());
            args.push("--key".to_string());
            args.push(k.to_string());
        }
    }
    args
}

pub fn peer_curl_tls_args(endpoint: &str, tls_pin: Option<&str>, base_flags: &str) -> Vec<String> {
    let (cc, ck) = if Path::new(CLUSTER_CLIENT_CERT).is_file() && Path::new(CLUSTER_CLIENT_KEY).is_file() {
        (Some(CLUSTER_CLIENT_CERT), Some(CLUSTER_CLIENT_KEY))
    } else {
        (None, None)
    };
    peer_curl_tls_args_with_client(endpoint, tls_pin, base_flags, cc, ck)
}

fn host_in_cluster_known_hosts(host: &str) -> bool {
    let h = host.trim();
    if h.is_empty() || !Path::new(CLUSTER_KNOWN_HOSTS).is_file() {
        return false;
    }
    std::process::Command::new("ssh-keygen")
        .args(["-f", CLUSTER_KNOWN_HOSTS, "-F", h])
        .output()
        .map(|o| o.status.success() && !o.stdout.is_empty())
        .unwrap_or(false)
}

fn is_known_cluster_peer(host: &str) -> bool {
    let h = host.trim();
    if h.is_empty() || is_loopback_host(h) {
        return false;
    }
    load_cluster()
        .map(|st| st.nodes.iter().any(|n| extract_host(&n.endpoint) == h))
        .unwrap_or(false)
}

pub fn cluster_ssh_strict_for(in_known_hosts: bool, kh_file_exists: bool, known_cluster_peer: bool) -> &'static str {
    // Fail closed for established cluster peers once cluster-known-hosts exists.
    if in_known_hosts || (kh_file_exists && known_cluster_peer) {
        "StrictHostKeyChecking=yes"
    } else {
        "StrictHostKeyChecking=accept-new"
    }
}

pub fn cluster_ssh_kh_for(in_known_hosts: bool, kh_file_exists: bool, known_cluster_peer: bool) -> &'static str {
    if in_known_hosts || (kh_file_exists && known_cluster_peer) {
        "UserKnownHostsFile=/etc/cero-ve/cluster-known-hosts"
    } else {
        "UserKnownHostsFile=/root/.ssh/known_hosts"
    }
}

pub fn cluster_ssh_strict(host: &str) -> &'static str {
    cluster_ssh_strict_for(
        host_in_cluster_known_hosts(host),
        Path::new(CLUSTER_KNOWN_HOSTS).is_file(),
        is_known_cluster_peer(host),
    )
}

pub fn cluster_ssh_kh(host: &str) -> &'static str {
    cluster_ssh_kh_for(
        host_in_cluster_known_hosts(host),
        Path::new(CLUSTER_KNOWN_HOSTS).is_file(),
        is_known_cluster_peer(host),
    )
}

pub fn cluster_ssh_opts_str(host: &str) -> String {
    format!("-o BatchMode=yes -o {} -o {}", cluster_ssh_strict(host), cluster_ssh_kh(host))
}

/// Seeds /etc/cero-ve/cluster-known-hosts from local host key and /root/.ssh/known_hosts without overwriting existing pins.
fn seed_cluster_known_hosts(state: &ClusterState, local_host: &str) -> bool {
    let existing = fs::read_to_string(CLUSTER_KNOWN_HOSTS).unwrap_or_default();
    let mut additions = String::new();
    for node in &state.nodes {
        let host = extract_host(&node.endpoint);
        if host.is_empty() || is_loopback_host(&host) || host_in_cluster_known_hosts(&host) {
            continue;
        }
        if node.name == local_host {
            for pub_path in ["/etc/ssh/ssh_host_ed25519_key.pub", "/etc/ssh/ssh_host_ecdsa_key.pub"] {
                if let Ok(raw) = fs::read_to_string(pub_path) {
                    let mut parts = raw.split_whitespace();
                    if let (Some(ktype), Some(kval)) = (parts.next(), parts.next()) {
                        additions.push_str(&format!("{host} {ktype} {kval}\n"));
                        break;
                    }
                }
            }
        } else if Path::new("/root/.ssh/known_hosts").is_file() {
            if let Ok(out) = std::process::Command::new("ssh-keygen")
                .args(["-f", "/root/.ssh/known_hosts", "-F", &host])
                .output()
            {
                if out.status.success() {
                    for line in String::from_utf8_lossy(&out.stdout).lines() {
                        let t = line.trim();
                        if !t.is_empty() && !t.starts_with('#') {
                            additions.push_str(t);
                            additions.push('\n');
                        }
                    }
                }
            }
        }
    }
    if additions.is_empty() {
        return false;
    }
    let mut merged = existing;
    if !merged.is_empty() && !merged.ends_with('\n') {
        merged.push('\n');
    }
    merged.push_str(&additions);
    atomic_write_file(Path::new(CLUSTER_KNOWN_HOSTS), merged.as_bytes()).is_ok()
}

pub fn validate_repin_host(host: &str) -> Result<&str, String> {
    let h = host.trim();
    if h.is_empty()
        || h.starts_with('-')
        || is_loopback_host(h)
        || !h.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | ':'))
    {
        return Err(format!("Invalid peer SSH host '{host}'"));
    }
    Ok(h)
}

/// Refreshes a single established cluster peer's pinned SSH host key in cluster-known-hosts.
pub fn repin_peer_ssh_host_key(peer_name: &str) -> Result<String, String> {
    let cl = load_cluster().ok_or("No cluster configured")?;
    let node = cl
        .nodes
        .iter()
        .find(|n| n.name == peer_name)
        .ok_or_else(|| format!("Peer '{peer_name}' not found in cluster"))?;
    let raw_host = extract_host(&node.endpoint);
    let host = validate_repin_host(&raw_host)?;
    let out = std::process::Command::new("ssh-keyscan")
        .args(["-T", "5", "-H", "-t", "ed25519,ecdsa", host])
        .output()
        .map_err(|e| format!("ssh-keyscan failed: {e}"))?;
    let scanned: Vec<&str> = std::str::from_utf8(&out.stdout)
        .unwrap_or("")
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty() && !l.starts_with('#'))
        .collect();
    if scanned.is_empty() {
        return Err(format!("No SSH host keys returned by '{host}'"));
    }
    let kh_path = Path::new(CLUSTER_KNOWN_HOSTS);
    if kh_path.is_file() {
        let _ = std::process::Command::new("ssh-keygen")
            .args(["-f", CLUSTER_KNOWN_HOSTS, "-R", host])
            .output();
        let _ = fs::remove_file(format!("{CLUSTER_KNOWN_HOSTS}.old"));
    }
    let mut merged = fs::read_to_string(kh_path).unwrap_or_default();
    if !merged.is_empty() && !merged.ends_with('\n') {
        merged.push('\n');
    }
    for line in &scanned {
        merged.push_str(line);
        merged.push('\n');
    }
    atomic_write_file(kh_path, merged.as_bytes())?;
    Ok(format!("Repinned {} SSH host key(s) for {peer_name} ({host})", scanned.len()))
}

/// Pulls a deduplicated backup snapshot incrementally from an established cluster peer.
pub async fn pull_dedup_snapshot(peer_name: &str, snap_id: &str) -> Result<serde_json::Value, String> {
    let clean_id = crate::kvm::sanitize_tag(snap_id)?;
    let cl = load_cluster().ok_or("No cluster configured")?;
    let node = cl
        .nodes
        .iter()
        .find(|n| n.name == peer_name)
        .ok_or_else(|| format!("Peer '{peer_name}' not found in cluster"))?;
    let base = node.endpoint.trim_end_matches('/');
    let man_url = format!("{base}/api/v1/backups/dedup/{clean_id}/manifest");
    let fetch = |url: String, max_time: &'static str| {
        let ep = node.endpoint.clone();
        let pin = node.tls_pin.clone();
        let tok = cl.join_token.clone();
        async move {
            let mut cmd = tokio::process::Command::new("curl");
            cmd.args(peer_curl_tls_args(&ep, pin_opt(&pin), "-sf"));
            cmd.args(["--max-time", max_time, "-K", "-", &url])
                .stdin(std::process::Stdio::piped())
                .stdout(std::process::Stdio::piped())
                .stderr(std::process::Stdio::piped());
            let mut child = cmd.spawn().map_err(|e| format!("curl spawn failed: {e}"))?;
            if let Some(mut sin) = child.stdin.take() {
                if let Some(hdr) = curl_cfg_header("X-Cero-Cluster-Token", &tok) {
                    let _ = sin.write_all(hdr.as_bytes()).await;
                }
            }
            let out = child.wait_with_output().await.map_err(|e| format!("curl failed: {e}"))?;
            if !out.status.success() {
                return Err(format!("Peer request failed for {url}"));
            }
            Ok(out.stdout)
        }
    };
    let man_raw = fetch(man_url, "15").await?;
    let wrapped: serde_json::Value = serde_json::from_slice(&man_raw).map_err(|e| format!("invalid manifest JSON: {e}"))?;
    let man: crate::backup::DedupManifest = serde_json::from_value(
        wrapped.get("data").cloned().unwrap_or(wrapped),
    )
    .map_err(|e| format!("invalid dedup manifest: {e}"))?;
    if man.id != clean_id {
        return Err("Remote manifest ID mismatch".into());
    }
    let root = Path::new(crate::backup::DEDUP_DEFAULT_ROOT);
    let mut seen = std::collections::BTreeSet::new();
    let mut fetched_chunks = 0usize;
    let mut reused_chunks = 0usize;
    let mut fetched_bytes = 0u64;
    for h in &man.chunks {
        if !seen.insert(h.as_str()) {
            continue;
        }
        if crate::backup::dedup_has_chunk(root, h) {
            reused_chunks += 1;
            continue;
        }
        let chunk_url = format!("{base}/api/v1/backups/dedup/chunks/{h}");
        let bytes = fetch(chunk_url, "60").await?;
        crate::backup::dedup_write_verified_chunk(root, h, &bytes)?;
        fetched_chunks += 1;
        fetched_bytes = fetched_bytes.saturating_add(bytes.len() as u64);
    }
    crate::backup::dedup_write_manifest(root, &man)?;
    Ok(serde_json::json!({
        "snap_id": clean_id,
        "peer": peer_name,
        "total_chunks": man.chunks.len(),
        "fetched_chunks": fetched_chunks,
        "reused_chunks": reused_chunks,
        "fetched_bytes": fetched_bytes,
    }))
}

fn pin_opt(pin: &str) -> Option<&str> {
    let p = pin.trim();
    (!p.is_empty()).then_some(p)
}

fn pick_preferred_cluster_ip(local_ips: &[String], peer_hosts: &[String]) -> Option<String> {
    let cands: Vec<&String> = local_ips.iter().filter(|ip| !is_loopback_host(ip)).collect();
    for ph in peer_hosts {
        let parts: Vec<&str> = ph.split('.').collect();
        if parts.len() == 4 && parts.iter().all(|p| p.parse::<u8>().is_ok()) {
            let prefix = format!("{}.{}.{}.", parts[0], parts[1], parts[2]);
            if let Some(m) = cands.iter().find(|ip| ip.starts_with(&prefix)) {
                return Some((*m).clone());
            }
        }
    }
    if let Some(lan) = cands.iter().find(|ip| !ip.starts_with("10.0.2.") && !ip.starts_with("10.0.3.") && !ip.starts_with("169.254.")) {
        return Some((*lan).clone());
    }
    cands.first().map(|ip| (*ip).clone())
}

fn list_local_global_ipv4s() -> Vec<String> {
    #[cfg(unix)]
    {
        if let Ok(out) = std::process::Command::new("ip").args(["-4", "-o", "addr", "show", "scope", "global"]).output() {
            let mut ips = Vec::new();
            for line in String::from_utf8_lossy(&out.stdout).lines() {
                let cols: Vec<&str> = line.split_whitespace().collect();
                if let Some(pos) = cols.iter().position(|c| *c == "inet") {
                    if let Some(cidr) = cols.get(pos + 1) {
                        if let Some(ip) = cidr.split('/').next() {
                            if !ip.is_empty() {
                                ips.push(ip.to_string());
                            }
                        }
                    }
                }
            }
            return ips;
        }
    }
    Vec::new()
}

fn detect_primary_endpoint(requested: Option<&str>, peer_hosts: &[String]) -> String {
    if let Some(raw) = requested {
        let clean = raw.trim().trim_end_matches('/');
        if (clean.starts_with("http://") || clean.starts_with("https://")) && !is_loopback_host(&extract_host(clean)) {
            return clean.to_string();
        }
    }
    if let Some(ip) = pick_preferred_cluster_ip(&list_local_global_ipv4s(), peer_hosts) {
        return format!("https://{ip}:8006");
    }
    "https://127.0.0.1:8006".into()
}

const QUORUM_CACHE_FILE: &str = "/run/cero-ve/quorum-state.json";
const QUORUM_CACHE_MAX_AGE_SECS: u64 = 60;
const CLUSTER_MANIFEST_FILE: &str = "/etc/cero-ve/cluster-manifest.json";

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ClusterConfigState {
    pub config_version: u64,
    pub config_mode: String, // "rw" | "ro"
    pub quorate: bool,
    pub total_nodes: usize,
    pub expected_votes: usize,
    pub manifest_sha256_count: usize,
    pub read_only_reason: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ClusterConfigManifest {
    pub version: u64,
    pub generated_at: u64,
    pub files: std::collections::BTreeMap<String, String>,
}

/// Returns true for HTTP mutations that modify cluster/guest config and must hold quorum.
pub fn is_quorum_gated_mutation(method: &str, path: &str) -> bool {
    if !path.starts_with("/api/v1/") {
        return false;
    }
    if matches!(method, "GET" | "HEAD" | "OPTIONS") {
        return false;
    }
    // Keep auth, cluster/Corosync recovery, NIC repair, local NAS files, and emergency guest stop unlocked.
    if path.starts_with("/api/v1/auth/")
        || path.starts_with("/api/v1/files/")
        || path.starts_with("/api/v1/cluster/nodes/")
        || path.starts_with("/api/v1/cluster/proxy")
        || path.starts_with("/api/v1/system/network")
        || matches!(
            path,
            "/api/v1/cluster/corosync-init"
                | "/api/v1/cluster/sync"
                | "/api/v1/cluster/create"
                | "/api/v1/cluster/join"
                | "/api/v1/ha/watchdog"
        )
    {
        return false;
    }
    if (path.starts_with("/api/v1/vms/") || path.starts_with("/api/v1/containers/"))
        && (path.ends_with("/stop") || path.ends_with("/shutdown"))
    {
        return false;
    }
    true
}

fn sha256_hex_bytes(data: &[u8]) -> String {
    let digest = ring::digest::digest(&ring::digest::SHA256, data);
    let mut out = String::with_capacity(digest.as_ref().len() * 2);
    for b in digest.as_ref() {
        out.push_str(&format!("{b:02x}"));
    }
    out
}

pub fn build_config_manifest(version: u64, paths: &[(&str, &str)]) -> ClusterConfigManifest {
    let mut files = std::collections::BTreeMap::new();
    for (src, dst) in paths {
        if let Ok(bytes) = fs::read(src) {
            files.insert((*dst).to_string(), sha256_hex_bytes(&bytes));
        }
    }
    let generated_at = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    ClusterConfigManifest { version, generated_at, files }
}

fn write_quorum_cache(quorate: bool, total_nodes: usize, expected_votes: usize) {
    let _ = fs::create_dir_all("/run/cero-ve");
    let body = serde_json::json!({
        "quorate": quorate,
        "total_nodes": total_nodes,
        "expected_votes": expected_votes,
        "updated_at": SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0),
    });
    let _ = atomic_write_file(Path::new(QUORUM_CACHE_FILE), body.to_string().as_bytes());
}

pub fn evaluate_cached_quorum(raw: &str, now_secs: u64, max_age_secs: u64) -> Option<bool> {
    let val = serde_json::from_str::<serde_json::Value>(raw).ok()?;
    let updated_at = val.get("updated_at").and_then(|x| x.as_u64()).unwrap_or(0);
    if updated_at == 0 || now_secs.saturating_sub(updated_at) > max_age_secs {
        // Stale heartbeat cache must fail closed so a hung cero-ha cannot grant phantom quorum.
        return Some(false);
    }
    val.get("quorate").and_then(|x| x.as_bool())
}

pub fn build_sha256_check_cmd(manifest: &ClusterConfigManifest) -> String {
    if manifest.files.is_empty() {
        return "true".into();
    }
    let lines: String = manifest
        .files
        .iter()
        .map(|(dst, hex)| format!("{hex}  {dst}\\n"))
        .collect();
    format!("printf '{lines}' | sha256sum -c --status -")
}

pub fn cluster_config_state() -> ClusterConfigState {
    let config_version: u64 = fs::read_to_string("/etc/cero-ve/cluster.version")
        .ok()
        .and_then(|s| s.trim().parse().ok())
        .unwrap_or(0);
    let manifest_sha256_count = fs::read_to_string(CLUSTER_MANIFEST_FILE)
        .ok()
        .and_then(|s| serde_json::from_str::<ClusterConfigManifest>(&s).ok())
        .map(|m| m.files.len())
        .unwrap_or(0);
    let total_nodes = load_cluster().map(|c| c.nodes.len()).unwrap_or(0);
    if total_nodes <= 1 {
        return ClusterConfigState {
            config_version,
            config_mode: "rw".into(),
            quorate: true,
            total_nodes,
            expected_votes: total_nodes,
            manifest_sha256_count,
            read_only_reason: String::new(),
        };
    }
    let qs = crate::enterprise::quorum_status();
    let (quorate, reason) = if qs.corosync_installed && qs.expected_votes >= total_nodes {
        (
            qs.quorate,
            if qs.quorate {
                String::new()
            } else {
                format!(
                    "Corosync quorum lost (expected {total_nodes} nodes); config store locked read-only"
                )
            },
        )
    } else {
        // Fallback to HA watchdog heartbeat quorum cache when Corosync is not initialized for this cluster.
        let now_secs = SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0);
        let raw_cache = fs::read_to_string(QUORUM_CACHE_FILE).ok();
        let (cached, expired) = match raw_cache.as_deref() {
            Some(raw) => {
                let stale = serde_json::from_str::<serde_json::Value>(raw)
                    .ok()
                    .and_then(|v| v.get("updated_at").and_then(|x| x.as_u64()))
                    .map(|ts| ts == 0 || now_secs.saturating_sub(ts) > QUORUM_CACHE_MAX_AGE_SECS)
                    .unwrap_or(true);
                (evaluate_cached_quorum(raw, now_secs, QUORUM_CACHE_MAX_AGE_SECS).unwrap_or(false), stale)
            }
            None => (false, true),
        };
        (
            cached,
            if cached {
                String::new()
            } else if expired {
                format!("Quorum heartbeat cache expired (>{QUORUM_CACHE_MAX_AGE_SECS}s); config store locked read-only")
            } else {
                "Cluster majority heartbeat lost; config store locked read-only".into()
            },
        )
    };
    ClusterConfigState {
        config_version,
        config_mode: if quorate { "rw".into() } else { "ro".into() },
        quorate,
        total_nodes,
        expected_votes: qs.expected_votes,
        manifest_sha256_count,
        read_only_reason: reason,
    }
}

pub fn ensure_cluster_write_quorum() -> Result<(), String> {
    let st = cluster_config_state();
    if st.quorate {
        Ok(())
    } else {
        Err(format!(
            "Cluster is not quorate (read-only mode): {}",
            st.read_only_reason
        ))
    }
}

fn evaluate_cluster_quorum(
    total_nodes: usize,
    reachable_peers: usize,
    corosync_installed: bool,
    corosync_quorate: bool,
    corosync_expected_votes: usize,
) -> bool {
    if total_nodes <= 1 {
        return true;
    }
    // Ignore uninitialized default single-node corosync.conf so an isolated member cannot spoof quorum.
    if corosync_installed && corosync_expected_votes >= total_nodes {
        return corosync_quorate;
    }
    // Majority peer-heartbeat fallback when Corosync is missing or not yet initialized for this cluster
    (reachable_peers + 1) * 2 > total_nodes
}

pub fn unregister_cluster_guest_id(id: u32) {
    let reg = Path::new(DATA_ROOT).join("cluster-guests.json");
    if let Ok(raw) = fs::read_to_string(&reg) {
        if let Ok(mut ids) = serde_json::from_str::<Vec<u32>>(&raw) {
            let prev = ids.len();
            ids.retain(|x| *x != id);
            if ids.len() != prev {
                let _ = fs::write(&reg, serde_json::to_string(&ids).unwrap_or_default());
            }
        }
    }
    let by_node = Path::new(DATA_ROOT).join("cluster-guests-by-node.json");
    if let Ok(raw) = fs::read_to_string(&by_node) {
        if let Ok(mut map) = serde_json::from_str::<std::collections::HashMap<String, Vec<u32>>>(&raw) {
            let mut changed = false;
            for list in map.values_mut() {
                let prev = list.len();
                list.retain(|x| *x != id);
                if list.len() != prev {
                    changed = true;
                }
            }
            if changed {
                let _ = fs::write(&by_node, serde_json::to_string(&map).unwrap_or_default());
            }
        }
    }
}

pub fn create_cluster(req: CreateClusterRequest) -> Result<ClusterState, String> {
    ensure_dirs()?;
    let name = sanitize_tag(&req.cluster_name)?;
    let now = now_secs();
    let token = format!("cero-join-{}", crate::auth::random_hex(24));
    let local_host = fs::read_to_string("/etc/hostname")
        .map(|s| s.trim().to_string())
        .unwrap_or_else(|_| "cerove".into());
    let primary_endpoint = detect_primary_endpoint(req.endpoint.as_deref(), &[]);

    let state = ClusterState {
        cluster_name: name,
        join_token: token,
        nodes: vec![ClusterNode {
            name: local_host,
            endpoint: primary_endpoint,
            role: "primary".into(),
            status: "online".into(),
            added_at: now,
            tls_pin: local_tls_spki_pin().unwrap_or_default(),
        }],
        require_mtls: false,
    };
    save_cluster(&state)?;
    let _ = init_cluster_ca();
    Ok(state)
}

pub fn add_cluster_node(req: JoinNodeRequest) -> Result<ClusterState, String> {
    ensure_dirs()?;
    let mut state = load_cluster().ok_or_else(|| "Create a cluster first".to_string())?;
    let provided_tok = req.token.as_deref().map(str::trim).unwrap_or("");
    if !state.join_token.is_empty() && !crate::auth::constant_time_eq(provided_tok, &state.join_token) {
        return Err("Invalid cluster join token".into());
    }
    let node_name = sanitize_tag(&req.name)?;
    let endpoint = req.endpoint.trim().trim_end_matches('/').to_string();
    if !endpoint.starts_with("http://") && !endpoint.starts_with("https://") {
        return Err("Node endpoint must start with http:// or https://".into());
    }
    if state.nodes.iter().any(|n| n.name == node_name) {
        return Err(format!("Node '{node_name}' is already in the cluster"));
    }
    let tls_pin = match req.tls_pin.as_deref().map(str::trim).filter(|p| !p.is_empty()) {
        Some(p) if validate_tls_pin(p) => p.to_string(),
        Some(_) => return Err("Invalid tls_pin format (expected sha256//<base64>)".into()),
        None => String::new(),
    };
    state.nodes.push(ClusterNode {
        name: node_name,
        endpoint,
        role: "member".into(),
        status: "joined".into(),
        added_at: now_secs(),
        tls_pin,
    });
    save_cluster(&state)?;
    Ok(state)
}

pub fn remove_cluster_node(name: &str) -> Result<ClusterState, String> {
    let mut state = load_cluster().ok_or_else(|| "No cluster configured".to_string())?;
    state.nodes.retain(|n| n.name != name || n.role == "primary");
    save_cluster(&state)?;
    let _ = revoke_cluster_node_cert(name);
    Ok(state)
}

pub fn list_ha_resources() -> Vec<HaResource> {
    fs::read_to_string(ha_path())
        .ok()
        .and_then(|raw| serde_json::from_str(&raw).ok())
        .unwrap_or_default()
}

fn ha_groups_path() -> PathBuf {
    Path::new(DATA_ROOT).join("ha-groups.json")
}

pub fn list_ha_groups() -> Vec<HaGroup> {
    fs::read_to_string(ha_groups_path())
        .ok()
        .and_then(|s| serde_json::from_str(&s).ok())
        .unwrap_or_default()
}

pub fn upsert_ha_group(req: UpsertHaGroupRequest) -> Result<Vec<HaGroup>, String> {
    ensure_dirs()?;
    let name = sanitize_tag(&req.name)?;
    let mut list = list_ha_groups();
    list.retain(|g| g.name != name);
    list.push(HaGroup {
        name,
        nodes: req.nodes.into_iter().filter_map(|n| sanitize_tag(&n).ok()).collect(),
        restricted: req.restricted.unwrap_or(false),
        nofailback: req.nofailback.unwrap_or(false),
        priorities: req.priorities.unwrap_or_default(),
        comment: req.comment.unwrap_or_default(),
    });
    write_ha_atomic(&ha_groups_path(), &serde_json::to_string_pretty(&list).map_err(|e| e.to_string())?)?;
    Ok(list)
}

pub fn delete_ha_group(name: &str) -> Result<Vec<HaGroup>, String> {
    let mut list = list_ha_groups();
    list.retain(|g| g.name != name);
    write_ha_atomic(&ha_groups_path(), &serde_json::to_string_pretty(&list).map_err(|e| e.to_string())?)?;
    Ok(list)
}

fn ha_affinity_path() -> PathBuf {
    Path::new(DATA_ROOT).join("ha-affinity.json")
}

pub fn list_ha_affinity() -> Vec<HaAffinityRule> {
    fs::read_to_string(ha_affinity_path())
        .ok()
        .and_then(|s| serde_json::from_str(&s).ok())
        .unwrap_or_default()
}

pub fn upsert_ha_affinity(req: UpsertHaAffinityRequest) -> Result<Vec<HaAffinityRule>, String> {
    ensure_dirs()?;
    let name = sanitize_tag(&req.name)?;
    let kind = match req.kind.trim().to_lowercase().as_str() {
        "positive" => "positive".into(),
        "negative" => "negative".into(),
        _ => return Err("Affinity rule kind must be 'positive' or 'negative'".into()),
    };
    let resources: Vec<String> = req
        .resources
        .into_iter()
        .map(|s| s.trim().to_lowercase())
        .filter(|s| {
            !s.is_empty()
                && s.chars()
                    .all(|c| c.is_ascii_alphanumeric() || matches!(c, ':' | '-' | '_'))
        })
        .collect();
    if resources.len() < 2 {
        return Err("Affinity rule needs at least 2 resources (e.g. vm:100, ct:101)".into());
    }
    let mut list = list_ha_affinity();
    list.retain(|r| r.name != name);
    list.push(HaAffinityRule {
        name,
        kind,
        resources,
        comment: req.comment.unwrap_or_default(),
    });
    fs::write(
        ha_affinity_path(),
        serde_json::to_string_pretty(&list).map_err(|e| e.to_string())?,
    )
    .map_err(|e| e.to_string())?;
    Ok(list)
}

pub fn delete_ha_affinity(name: &str) -> Result<Vec<HaAffinityRule>, String> {
    let mut list = list_ha_affinity();
    list.retain(|r| r.name != name);
    fs::write(
        ha_affinity_path(),
        serde_json::to_string_pretty(&list).map_err(|e| e.to_string())?,
    )
    .map_err(|e| e.to_string())?;
    Ok(list)
}

fn load_watchdog_cfg() -> HaWatchdogConfig {
    fs::read_to_string("/etc/cero-ve/ha-watchdog.json")
        .ok()
        .and_then(|s| serde_json::from_str(&s).ok())
        .unwrap_or_default()
}

pub fn get_watchdog_cfg() -> HaWatchdogConfig {
    load_watchdog_cfg()
}

pub fn save_watchdog_cfg(cfg: HaWatchdogConfig) -> Result<HaWatchdogConfig, String> {
    let _ = fs::create_dir_all("/etc/cero-ve");
    let json = serde_json::to_string_pretty(&cfg).map_err(|e| e.to_string())?;
    crate::auth::write_secret_file(Path::new("/etc/cero-ve/ha-watchdog.json"), &json)?;
    let _ = fs::create_dir_all("/etc/modules-load.d");
    if cfg.softdog_enabled {
        let _ = fs::write("/etc/modules-load.d/cero-softdog.conf", "softdog\n");
        let _ = std::process::Command::new("modprobe")
            .args(["softdog", "soft_margin=30"])
            .status();
    } else {
        let _ = fs::remove_file("/etc/modules-load.d/cero-softdog.conf");
    }
    Ok(cfg)
}

async fn push_ha_state_to_alive_peers(peers: &[ClusterNode], local_host: &str, fenced_peers: &[String]) {
    let hp = ha_path();
    if !hp.exists() {
        return;
    }
    for peer in peers {
        if peer.name == local_host || fenced_peers.contains(&peer.name) {
            continue;
        }
        let host = extract_host(&peer.endpoint);
        if host.is_empty() || is_loopback_host(&host) {
            continue;
        }
        let _ = tokio::process::Command::new("scp")
            .args([
                "-o", "BatchMode=yes",
                "-o", "ConnectTimeout=5",
                "-o", cluster_ssh_strict(&host), "-o", cluster_ssh_kh(&host),
                &hp.to_string_lossy(),
                &format!("root@{host}:/var/lib/cero-ve/ha.json"),
            ])
            .status()
            .await;
    }
}

fn ha_config_cache_dir() -> PathBuf {
    Path::new(DATA_ROOT).join("ha-configs")
}

pub fn upsert_ha_resource(req: UpsertHaRequest) -> Result<Vec<HaResource>, String> {
    ensure_dirs()?;
    let mut list = list_ha_resources();
    let local_host = fs::read_to_string("/etc/hostname")
        .map(|s| s.trim().to_string())
        .unwrap_or_else(|_| "cerove".into());
    let rtype = if req.resource_type.as_deref() == Some("ct") { "ct" } else { "vm" };
    let desired_state = match req.desired_state.trim().to_lowercase().as_str() {
        "stopped" => "stopped",
        "disabled" => "disabled",
        "ignored" => "ignored",
        _ => "started",
    }
    .to_string();
    let enabled = if desired_state == "disabled" || desired_state == "ignored" {
        false
    } else {
        req.enabled.unwrap_or(true)
    };
    let entry = HaResource {
        vmid: req.vmid,
        resource_type: rtype.into(),
        ct_name: req.ct_name.unwrap_or_default(),
        group: req.group.unwrap_or_default(),
        owner_node: req.owner_node.filter(|s| !s.trim().is_empty()).unwrap_or(local_host),
        desired_state,
        max_restart: req.max_restart.unwrap_or(3).min(10),
        max_relocate: req.max_relocate.unwrap_or(1).min(10),
        enabled,
    };
    if let Some(existing) = list.iter_mut().find(|r| r.vmid == req.vmid && r.resource_type == entry.resource_type) {
        *existing = entry;
    } else {
        list.push(entry);
    }
    let json = serde_json::to_string_pretty(&list).map_err(|e| e.to_string())?;
    write_ha_atomic(&ha_path(), &json)?;
    Ok(list)
}

pub fn delete_ha_resource(vmid: u32) -> Result<Vec<HaResource>, String> {
    let mut list = list_ha_resources();
    list.retain(|r| r.vmid != vmid);
    let json = serde_json::to_string_pretty(&list).map_err(|e| e.to_string())?;
    write_ha_atomic(&ha_path(), &json)?;
    Ok(list)
}

/// Background HA watchdog: checks cluster quorum, optionally pets /dev/watchdog (softdog),
/// enforces HA Groups + PVE 9 Affinity Rules + CRS load-aware peer selection,
/// auto-restarts local HA VMs & LXC CTs, and performs cross-node failover for dead peers.
pub async fn run_ha_watchdog() {
    use std::io::Write;
    let mut interval = tokio::time::interval(std::time::Duration::from_secs(15));
    let mut dead_streaks: std::collections::HashMap<String, u8> = std::collections::HashMap::new();
    let mut stonith_fenced: std::collections::HashSet<String> = std::collections::HashSet::new();
    let mut restart_counts: std::collections::HashMap<(String, u32), u32> = std::collections::HashMap::new();
    let mut relocate_counts: std::collections::HashMap<(String, u32), u32> = std::collections::HashMap::new();
    let mut wdt_fd: Option<fs::File> = None;
    let mut prev_reachable: usize = 0;
    loop {
        interval.tick().await;
        let _ = tokio::task::spawn_blocking(crate::storage_pools::ensure_remote_pools_mounted).await;
        let ha_list = list_ha_resources();
        let local_host = fs::read_to_string("/etc/hostname")
            .map(|s| s.trim().to_string())
            .unwrap_or_else(|_| "cerove".into());

        let mut fenced_peers: Vec<String> = Vec::new();
        let mut peer_loads: Vec<(String, f64)> = Vec::new();
        let mut cluster_nodes: Vec<ClusterNode> = Vec::new();
        let mut cluster_token = String::new();
        let mut has_quorum = true;
        let local_tel = crate::telemetry::collect_telemetry();
        let local_mem_pct = if local_tel.mem_total_bytes > 0 {
            (local_tel.mem_used_bytes as f64 / local_tel.mem_total_bytes as f64) * 100.0
        } else {
            0.0
        };
        let local_load_score = local_tel.cpu_usage_pct as f64 + local_mem_pct;

        if let Some(mut cl) = load_cluster() {
            cluster_nodes = cl.nodes.clone();
            cluster_token = cl.join_token.clone();
            if cl.nodes.len() > 1 {
                let qs = crate::enterprise::quorum_status();
                let ctok = cl.join_token.clone();
                let mut reachable_peers = 0usize;
                for peer in &cl.nodes {
                    if peer.name == local_host || is_loopback_host(&extract_host(&peer.endpoint)) {
                        continue;
                    }
                    let alive_tel = peer_http_get(&peer.endpoint, pin_opt(&peer.tls_pin), "/api/v1/node/telemetry", None, None, Some(&ctok)).await;
                    let alive = alive_tel.is_some()
                        || peer_http_get(&peer.endpoint, pin_opt(&peer.tls_pin), "/api/v1/health", None, None, None).await.is_some();
                    if alive {
                        reachable_peers += 1;
                        dead_streaks.insert(peer.name.clone(), 0);
                        stonith_fenced.remove(&peer.name);
                        let p_cpu = alive_tel
                            .as_ref()
                            .and_then(|v| v.get("telemetry"))
                            .and_then(|d| d.get("cpu_usage_pct"))
                            .and_then(|x| x.as_f64())
                            .unwrap_or(50.0);
                        let p_mem_u = alive_tel
                            .as_ref()
                            .and_then(|v| v.get("telemetry"))
                            .and_then(|d| d.get("mem_used_bytes"))
                            .and_then(|x| x.as_f64())
                            .unwrap_or(0.0);
                        let p_mem_t = alive_tel
                            .as_ref()
                            .and_then(|v| v.get("telemetry"))
                            .and_then(|d| d.get("mem_total_bytes"))
                            .and_then(|x| x.as_f64())
                            .unwrap_or(1.0);
                        let score = p_cpu + (p_mem_u / p_mem_t.max(1.0)) * 100.0;
                        peer_loads.push((peer.name.clone(), score));
                    } else {
                        let cnt = dead_streaks.entry(peer.name.clone()).or_insert(0);
                        *cnt = cnt.saturating_add(1);
                        if *cnt == 3 {
                            println!("HA watchdog: fenced dead peer {}", peer.name);
                        }
                        if *cnt >= 3 {
                            if has_enabled_stonith(&peer.name) && !stonith_fenced.contains(&peer.name) && *cnt % 3 == 0 {
                                match fence_node(&peer.name, "reset").await {
                                    Ok(msg) => {
                                        println!("HA STONITH: fenced {} ({msg})", peer.name);
                                        stonith_fenced.insert(peer.name.clone());
                                    }
                                    Err(e) => eprintln!("HA STONITH failed for {}: {e}", peer.name),
                                }
                            }
                            fenced_peers.push(peer.name.clone());
                        }
                    }
                }
                has_quorum = evaluate_cluster_quorum(
                    cl.nodes.len(),
                    reachable_peers,
                    qs.corosync_installed,
                    qs.quorate,
                    qs.expected_votes,
                );
                write_quorum_cache(has_quorum, cl.nodes.len(), qs.expected_votes);
                if has_quorum && reachable_peers > prev_reachable && prev_reachable > 0 {
                    let _ = sync_cluster_configs().await;
                }
                prev_reachable = reachable_peers;
                if has_quorum {
                    // Automatic primary promotion if primary is fenced and this node is first surviving member
                    if let Some(prim) = cl.nodes.iter().find(|n| n.role == "primary").map(|n| n.name.clone()) {
                        if fenced_peers.contains(&prim) {
                            if let Some(first_alive) = cl.nodes.iter().find(|n| !fenced_peers.contains(&n.name)).map(|n| n.name.clone()) {
                                if first_alive == local_host {
                                    for n in &mut cl.nodes {
                                        n.role = if n.name == local_host { "primary".into() } else { "member".into() };
                                    }
                                    let _ = save_cluster(&cl);
                                }
                            }
                        }
                    }
                }
            }
        }
        if has_quorum && load_watchdog_cfg().softdog_enabled && Path::new("/dev/watchdog").exists() {
            if wdt_fd.is_none() {
                wdt_fd = fs::OpenOptions::new().write(true).open("/dev/watchdog").ok();
            }
            if let Some(ref mut f) = wdt_fd {
                let _ = f.write_all(b"1");
            }
        }
        if !has_quorum || ha_list.is_empty() {
            continue;
        }

        let ha_maint = get_ha_maintenance();
        if ha_maint.maintenance_nodes.contains(&local_host) {
            continue;
        }
        let groups = list_ha_groups();
        let affinity_rules = list_ha_affinity();
        let vms = list_vms().unwrap_or_default();
        let cts = crate::lxc::list_containers().unwrap_or_default();
        let running_keys: Vec<String> = vms
            .iter()
            .filter(|v| v.status == "running")
            .map(|v| format!("vm:{}", v.config.id))
            .chain(
                cts.iter()
                    .filter(|c| c.state == "running")
                    .map(|c| format!("ct:{}", c.ctid)),
            )
            .collect();

        for ha in ha_list.iter().filter(|h| h.enabled && h.desired_state == "stopped") {
            let is_mine = ha.owner_node.is_empty() || ha.owner_node == local_host;
            if !is_mine {
                continue;
            }
            if ha.resource_type == "vm" {
                if vms.iter().any(|v| v.config.id == ha.vmid && v.status == "running") {
                    let _ = crate::kvm::stop_vm(ha.vmid, false);
                }
            } else if ha.resource_type == "ct" {
                let target_ct = if !ha.ct_name.is_empty() {
                    cts.iter().find(|c| c.name == ha.ct_name)
                } else {
                    cts.iter().find(|c| c.ctid == ha.vmid)
                };
                if let Some(ct) = target_ct.filter(|c| c.state == "running") {
                    let _ = crate::lxc::container_action(&ct.name, "stop");
                }
            }
        }

        for ha in ha_list.iter().filter(|h| h.enabled && h.desired_state == "started") {
            let group_ref = groups.iter().find(|g| g.name == ha.group);
            let group_allows = group_ref
                .map(|g| !g.restricted || g.nodes.contains(&local_host))
                .unwrap_or(true);
            if !group_allows {
                continue;
            }
            let res_key = format!("{}:{}", ha.resource_type, ha.vmid);
            let owner_in_maint = !ha.owner_node.is_empty() && ha_maint.maintenance_nodes.contains(&ha.owner_node);
            let owner_alive = !ha.owner_node.is_empty() && peer_loads.iter().any(|(p, _)| p == &ha.owner_node);
            if group_ref.map(|g| g.nofailback).unwrap_or(false) && !ha.owner_node.is_empty() && ha.owner_node != local_host && owner_alive && !owner_in_maint {
                continue;
            }
            let is_failover = !ha.owner_node.is_empty()
                && ha.owner_node != local_host
                && (fenced_peers.contains(&ha.owner_node) || owner_in_maint);
            if is_failover && !owner_in_maint && !load_watchdog_cfg().softdog_enabled && !stonith_fenced.contains(&ha.owner_node) {
                eprintln!(
                    "HA failover skipped for {}:{} (enable softdog watchdog, STONITH fencing, or maintenance mode to avoid split-brain)",
                    ha.resource_type, ha.vmid
                );
                continue;
            }
            let is_mine = ha.owner_node.is_empty() || ha.owner_node == local_host || is_failover;
            if !is_mine {
                continue;
            }
            if is_failover && !peer_loads.is_empty() {
                // Respect HA Group per-node priorities during failover (higher wins).
                let local_prio = group_ref.and_then(|g| g.priorities.get(&local_host).copied()).unwrap_or(0);
                let higher_prio_alive = peer_loads.iter().any(|(pname, _)| {
                    if ha_maint.maintenance_nodes.contains(pname) {
                        return false;
                    }
                    let allowed = group_ref.map(|g| !g.restricted || g.nodes.contains(pname)).unwrap_or(true);
                    allowed && group_ref.and_then(|g| g.priorities.get(pname).copied()).unwrap_or(0) > local_prio
                });
                if higher_prio_alive {
                    continue;
                }
                // Enforce negative/positive affinity & CRS load score during failover
                let neg_conflict = affinity_rules.iter().any(|r| {
                    r.kind == "negative"
                        && r.resources.contains(&res_key)
                        && r.resources.iter().any(|other| other != &res_key && running_keys.contains(other))
                });
                let pos_bonus = affinity_rules.iter().any(|r| {
                    r.kind == "positive"
                        && r.resources.contains(&res_key)
                        && r.resources.iter().any(|other| other != &res_key && running_keys.contains(other))
                });
                if neg_conflict {
                    continue;
                }
                if !pos_bonus {
                    let better_peer_exists = peer_loads.iter().any(|(pname, pscore)| {
                        if ha_maint.maintenance_nodes.contains(pname) {
                            return false;
                        }
                        let same_or_higher = group_ref.and_then(|g| g.priorities.get(pname).copied()).unwrap_or(0) >= local_prio;
                        same_or_higher && (*pscore + 1.0 < local_load_score
                            || ((*pscore - local_load_score).abs() <= 1.0 && pname < &local_host))
                    });
                    if better_peer_exists {
                        continue;
                    }
                }
            }
            let rk = (ha.resource_type.clone(), ha.vmid);
            if ha.resource_type == "ct" {
                let target_ct = if !ha.ct_name.is_empty() {
                    cts.iter().find(|c| c.name == ha.ct_name)
                } else {
                    cts.iter().find(|c| c.ctid == ha.vmid)
                };
                if let Some(ct) = target_ct {
                    if ct.state == "running" {
                        restart_counts.remove(&rk);
                    } else {
                        let cnt = restart_counts.entry(rk.clone()).or_insert(0);
                        if *cnt < ha.max_restart.max(1) {
                            *cnt += 1;
                            if crate::lxc::container_action(&ct.name, "start").is_ok() {
                                if is_failover {
                                    let mut updated = list_ha_resources();
                                    if let Some(ent) = updated.iter_mut().find(|r| r.vmid == ha.vmid && r.resource_type == "ct") {
                                        ent.owner_node = local_host.clone();
                                        let _ = write_ha_atomic(&ha_path(), &serde_json::to_string_pretty(&updated).unwrap_or_default());
                                    }
                                }
                                if crate::system::get_notification_config().notify_on_ha {
                                    let _ = crate::system::dispatch_notification(
                                        "HA Auto-Recovery",
                                        &format!("Started CT {} ({}) on {}", ct.name, ct.ctid, local_host),
                                    )
                                    .await;
                                }
                            }
                        }
                    }
                }
            } else if let Some(vm) = vms.iter().find(|v| v.config.id == ha.vmid) {
                if vm.status == "running" {
                    restart_counts.remove(&rk);
                } else if vm.status == "stopped" {
                    let cnt = restart_counts.entry(rk.clone()).or_insert(0);
                    if *cnt < ha.max_restart.max(1) {
                        *cnt += 1;
                        if start_vm(ha.vmid).is_ok() {
                            if is_failover {
                                println!(
                                    "HA failover: started VM {} ({}) on {} (from dead peer {})",
                                    vm.config.name, vm.config.id, local_host, ha.owner_node
                                );
                                let mut updated = list_ha_resources();
                                if let Some(ent) = updated.iter_mut().find(|r| r.vmid == ha.vmid && r.resource_type == "vm") {
                                    ent.owner_node = local_host.clone();
                                    let _ = write_ha_atomic(&ha_path(), &serde_json::to_string_pretty(&updated).unwrap_or_default());
                                }
                                push_ha_state_to_alive_peers(&cluster_nodes, &local_host, &fenced_peers).await;
                            }
                            if crate::system::get_notification_config().notify_on_ha {
                                let _ = crate::system::dispatch_notification(
                                    "HA Auto-Recovery",
                                    &format!("Started VM {} ({}) on {}", vm.config.name, vm.config.id, local_host),
                                )
                                .await;
                            }
                        }
                    }
                }
            } else if is_failover && ha.resource_type == "vm" {
                // Split-brain check: verify no alive non-fenced peer already has this VM running
                let mut already_running_on: Option<String> = None;
                for peer in &cluster_nodes {
                    if peer.name == local_host || fenced_peers.contains(&peer.name) || is_loopback_host(&extract_host(&peer.endpoint)) {
                        continue;
                    }
                    if let Some(v) = peer_http_get(&peer.endpoint, pin_opt(&peer.tls_pin), "/api/v1/vms", None, None, Some(&cluster_token)).await {
                        let running_here = v
                            .get("data")
                            .and_then(|d| d.as_array())
                            .map(|arr| {
                                arr.iter().any(|item| {
                                    item.get("config").and_then(|c| c.get("id")).and_then(|x| x.as_u64()) == Some(ha.vmid as u64)
                                        && item.get("status").and_then(|s| s.as_str()) == Some("running")
                                })
                            })
                            .unwrap_or(false);
                        if running_here {
                            already_running_on = Some(peer.name.clone());
                            break;
                        }
                    }
                }
                if let Some(live_owner) = already_running_on {
                    let mut updated = list_ha_resources();
                    if let Some(ent) = updated.iter_mut().find(|r| r.vmid == ha.vmid && r.resource_type == "vm") {
                        ent.owner_node = live_owner;
                        let _ = write_ha_atomic(&ha_path(), &serde_json::to_string_pretty(&updated).unwrap_or_default());
                    }
                    continue;
                }
                let shadow_cfg_path = ha_config_cache_dir().join(format!("vm-{}.json", ha.vmid));
                let Ok(raw_cfg) = fs::read_to_string(&shadow_cfg_path) else { continue };
                let Ok(shadow_vm) = serde_json::from_str::<crate::kvm::VmConfig>(&raw_cfg) else { continue };
                let disk_ok = if !shadow_vm.volume_uri.is_empty() {
                    shadow_vm.volume_uri.starts_with("rbd:") || Path::new(&shadow_vm.volume_uri).exists()
                } else {
                    crate::kvm::vm_disk_path_for(ha.vmid, &shadow_vm.storage).exists()
                };
                if !disk_ok {
                    continue;
                }
                let cnt = relocate_counts.entry(rk.clone()).or_insert(0);
                if *cnt < ha.max_relocate.max(1) {
                    *cnt += 1;
                    let _ = ensure_dirs();
                    let dst_cfg = vm_config_path(ha.vmid);
                    if fs::copy(&shadow_cfg_path, &dst_cfg).is_ok() {
                        let shadow_efi = ha_config_cache_dir().join(format!("vm-{}-efivars.qcow2", ha.vmid));
                        if shadow_efi.exists() {
                            let _ = fs::copy(&shadow_efi, crate::kvm::vm_efivars_path(ha.vmid));
                        }
                        match start_vm(ha.vmid) {
                            Ok(()) => {
                                println!(
                                    "HA failover: started VM {} ({}) on {} (from dead peer {})",
                                    shadow_vm.name, ha.vmid, local_host, ha.owner_node
                                );
                                let mut updated = list_ha_resources();
                                if let Some(ent) = updated.iter_mut().find(|r| r.vmid == ha.vmid && r.resource_type == "vm") {
                                    ent.owner_node = local_host.clone();
                                    let _ = write_ha_atomic(&ha_path(), &serde_json::to_string_pretty(&updated).unwrap_or_default());
                                }
                                push_ha_state_to_alive_peers(&cluster_nodes, &local_host, &fenced_peers).await;
                                if crate::system::get_notification_config().notify_on_ha {
                                    let _ = crate::system::dispatch_notification(
                                        "HA Auto-Recovery",
                                        &format!("Failover started VM {} ({}) on {}", shadow_vm.name, ha.vmid, local_host),
                                    )
                                    .await;
                                }
                            }
                            Err(e) => {
                                eprintln!("HA failover: failed starting VM {} on {}: {}", ha.vmid, local_host, e);
                                let _ = fs::remove_file(&dst_cfg);
                            }
                        }
                    }
                }
            } else if is_failover && ha.resource_type == "ct" && !ha.ct_name.is_empty() {
                // Split-brain check: verify no alive non-fenced peer already has this CT running
                let mut ct_running_on: Option<String> = None;
                for peer in &cluster_nodes {
                    if peer.name == local_host || fenced_peers.contains(&peer.name) || is_loopback_host(&extract_host(&peer.endpoint)) {
                        continue;
                    }
                    if let Some(v) = peer_http_get(&peer.endpoint, pin_opt(&peer.tls_pin), "/api/v1/containers", None, None, Some(&cluster_token)).await {
                        let running_here = v
                            .get("data")
                            .and_then(|d| d.as_array())
                            .map(|arr| {
                                arr.iter().any(|item| {
                                    (item.get("ctid").and_then(|x| x.as_u64()) == Some(ha.vmid as u64)
                                        || item.get("name").and_then(|x| x.as_str()) == Some(ha.ct_name.as_str()))
                                        && item.get("state").and_then(|s| s.as_str()) == Some("running")
                                })
                            })
                            .unwrap_or(false);
                        if running_here {
                            ct_running_on = Some(peer.name.clone());
                            break;
                        }
                    }
                }
                if let Some(live_owner) = ct_running_on {
                    let mut updated = list_ha_resources();
                    if let Some(ent) = updated.iter_mut().find(|r| r.vmid == ha.vmid && r.resource_type == "ct") {
                        ent.owner_node = live_owner;
                        let _ = write_ha_atomic(&ha_path(), &serde_json::to_string_pretty(&updated).unwrap_or_default());
                    }
                    continue;
                }
                let shadow_ct_cfg = ha_config_cache_dir().join(format!("ct-{}.conf", ha.vmid));
                let Ok(raw_ct_cfg) = fs::read_to_string(&shadow_ct_cfg) else { continue };
                let rootfs_line = raw_ct_cfg
                    .lines()
                    .find_map(|l| l.trim().strip_prefix("lxc.rootfs.path = "))
                    .map(str::trim)
                    .unwrap_or("");
                let rootfs_clean = rootfs_line.strip_prefix("loop:").unwrap_or(rootfs_line);
                if rootfs_clean.is_empty() || !crate::storage_pools::is_shared_volume_path(rootfs_clean) || !Path::new(rootfs_clean).exists() {
                    continue;
                }
                let cnt = relocate_counts.entry(rk.clone()).or_insert(0);
                if *cnt < ha.max_relocate.max(1) {
                    *cnt += 1;
                    let ct_dir = Path::new("/var/lib/lxc").join(&ha.ct_name);
                    let _ = fs::create_dir_all(&ct_dir);
                    if fs::copy(&shadow_ct_cfg, ct_dir.join("config")).is_ok() {
                        match crate::lxc::container_action(&ha.ct_name, "start") {
                            Ok(()) => {
                                println!("HA failover: started CT {} ({}) on {} (from peer {})", ha.ct_name, ha.vmid, local_host, ha.owner_node);
                                let mut updated = list_ha_resources();
                                if let Some(ent) = updated.iter_mut().find(|r| r.vmid == ha.vmid && r.resource_type == "ct") {
                                    ent.owner_node = local_host.clone();
                                    let _ = write_ha_atomic(&ha_path(), &serde_json::to_string_pretty(&updated).unwrap_or_default());
                                }
                                push_ha_state_to_alive_peers(&cluster_nodes, &local_host, &fenced_peers).await;
                            }
                            Err(e) => {
                                eprintln!("HA failover: failed starting CT {} on {}: {}", ha.ct_name, local_host, e);
                                let _ = fs::remove_dir_all(&ct_dir);
                            }
                        }
                    }
                }
            }
        }
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct ClusterPeerOverview {
    pub name: String,
    pub endpoint: String,
    pub role: String,
    pub online: bool,
    pub telemetry: Option<serde_json::Value>,
    pub vms: Vec<serde_json::Value>,
    pub containers: Vec<serde_json::Value>,
    pub pools: Vec<serde_json::Value>,
}

async fn peer_http_get(
    endpoint: &str,
    tls_pin: Option<&str>,
    path: &str,
    cookie: Option<&str>,
    auth: Option<&str>,
    cluster_token: Option<&str>,
) -> Option<serde_json::Value> {
    let url = format!("{}{}", endpoint.trim_end_matches('/'), path);
    let mut hdrs = String::new();
    if let Some(h) = cookie.and_then(|c| curl_cfg_header("Cookie", c)) {
        hdrs.push_str(&h);
    }
    if let Some(h) = auth.and_then(|a| curl_cfg_header("Authorization", a)) {
        hdrs.push_str(&h);
    }
    if let Some(h) = cluster_token.filter(|s| !s.is_empty()).and_then(|t| curl_cfg_header("X-Cero-Cluster-Token", t)) {
        hdrs.push_str(&h);
    }
    let mut cmd = tokio::process::Command::new("curl");
    cmd.args(peer_curl_tls_args(endpoint, tls_pin, "-sf"));
    cmd.args(["--max-time", "3"]);
    if !hdrs.is_empty() {
        cmd.args(["-K", "-"]).stdin(std::process::Stdio::piped());
    }
    cmd.arg(&url).stdout(std::process::Stdio::piped()).stderr(std::process::Stdio::piped());
    let mut child = cmd.spawn().ok()?;
    if !hdrs.is_empty() {
        if let Some(mut sin) = child.stdin.take() {
            let _ = sin.write_all(hdrs.as_bytes()).await;
        }
    }
    let out = child.wait_with_output().await.ok()?;
    if !out.status.success() {
        return None;
    }
    serde_json::from_slice(&out.stdout).ok()
}

/// Seed instant cluster peer placeholders from local config so UI renders multi-node tree before live polling completes.
pub fn seed_peers_from_nodes(nodes: &[ClusterNode], local_host: &str) -> Vec<ClusterPeerOverview> {
    nodes
        .iter()
        .filter(|node| node.name != local_host && !is_loopback_host(&extract_host(&node.endpoint)))
        .map(|node| ClusterPeerOverview {
            name: node.name.clone(),
            endpoint: node.endpoint.clone(),
            role: node.role.clone(),
            online: false,
            telemetry: None,
            vms: Vec::new(),
            containers: Vec::new(),
            pools: Vec::new(),
        })
        .collect()
}

pub fn seed_cluster_peers_from_config() -> Vec<ClusterPeerOverview> {
    let Some(cl) = load_cluster() else { return Vec::new() };
    let local_host = fs::read_to_string("/etc/hostname")
        .map(|s| s.trim().to_string())
        .unwrap_or_else(|_| "cerove".into());
    seed_peers_from_nodes(&cl.nodes, &local_host)
}

/// Aggregate live telemetry, VMs, and CTs from all remote cluster peers for Single-Pane-of-Glass tree.
pub async fn fetch_cluster_peers(cookie: Option<&str>, auth: Option<&str>) -> Vec<ClusterPeerOverview> {
    let Some(cl) = load_cluster() else { return Vec::new() };
    let ctok = std::sync::Arc::new(cl.join_token);
    let local_host = fs::read_to_string("/etc/hostname")
        .map(|s| s.trim().to_string())
        .unwrap_or_else(|_| "cerove".into());
    let ck = cookie.map(str::to_string);
    let au = auth.map(str::to_string);
    let mut set = tokio::task::JoinSet::new();
    for (idx, node) in cl.nodes.into_iter().enumerate() {
        if node.name == local_host || is_loopback_host(&extract_host(&node.endpoint)) {
            continue;
        }
        let ck_i = ck.clone();
        let au_i = au.clone();
        let tok_i = std::sync::Arc::clone(&ctok);
        set.spawn(async move {
            let ck_ref = ck_i.as_deref();
            let au_ref = au_i.as_deref();
            let tel = peer_http_get(&node.endpoint, pin_opt(&node.tls_pin), "/api/v1/node/telemetry", ck_ref, au_ref, Some(&tok_i)).await;
            let online = tel.is_some();
            let (vms, containers, pools) = if online {
                let (vms_res, cts_res, pools_res) = tokio::join!(
                    peer_http_get(&node.endpoint, pin_opt(&node.tls_pin), "/api/v1/vms", ck_ref, au_ref, Some(&tok_i)),
                    peer_http_get(&node.endpoint, pin_opt(&node.tls_pin), "/api/v1/containers", ck_ref, au_ref, Some(&tok_i)),
                    peer_http_get(&node.endpoint, pin_opt(&node.tls_pin), "/api/v1/storage/pools", ck_ref, au_ref, Some(&tok_i)),
                );
                (
                    vms_res.and_then(|v| v.get("data").and_then(|d| d.as_array()).cloned()).unwrap_or_default(),
                    cts_res.and_then(|v| v.get("data").and_then(|d| d.as_array()).cloned()).unwrap_or_default(),
                    pools_res.and_then(|v| v.get("data").and_then(|d| d.as_array()).cloned()).unwrap_or_default(),
                )
            } else {
                (Vec::new(), Vec::new(), Vec::new())
            };
            (
                idx,
                ClusterPeerOverview {
                    name: node.name,
                    endpoint: node.endpoint,
                    role: node.role,
                    online,
                    telemetry: tel.and_then(|v| v.get("telemetry").cloned()),
                    vms,
                    containers,
                    pools,
                },
            )
        });
    }
    let mut indexed = Vec::new();
    while let Some(res) = set.join_next().await {
        if let Ok(item) = res {
            indexed.push(item);
        }
    }
    indexed.sort_by_key(|(idx, _)| *idx);
    indexed.into_iter().map(|(_, v)| v).collect()
}

/// Forward an API call from the local coordinator to a remote cluster peer node.
pub async fn proxy_peer_api(
    node_name: &str,
    method: &str,
    api_path: &str,
    body: Option<serde_json::Value>,
    cookie: Option<&str>,
    auth: Option<&str>,
) -> Result<serde_json::Value, String> {
    let cl = load_cluster().ok_or_else(|| "Cluster not configured".to_string())?;
    let peer = cl
        .nodes
        .iter()
        .find(|n| n.name == node_name)
        .ok_or_else(|| format!("Cluster node '{node_name}' not found"))?;
    validate_peer_proxy_path(api_path)?;
    let m = match method.to_uppercase().as_str() {
        "GET" => "GET",
        "POST" => "POST",
        "PUT" => "PUT",
        "DELETE" => "DELETE",
        _ => return Err("Unsupported HTTP method".into()),
    };
    let url = format!("{}{}", peer.endpoint.trim_end_matches('/'), api_path);
    let mut hdrs = String::new();
    if let Some(h) = cookie.and_then(|c| curl_cfg_header("Cookie", c)) {
        hdrs.push_str(&h);
    }
    if let Some(h) = auth.and_then(|a| curl_cfg_header("Authorization", a)) {
        hdrs.push_str(&h);
    }
    if !cl.join_token.is_empty() {
        if let Some(h) = curl_cfg_header("X-Cero-Cluster-Token", &cl.join_token) {
            hdrs.push_str(&h);
        }
    }
    let max_time = if api_path.contains("/download")
        || api_path.contains("/oci")
        || api_path.contains("/updates/upgrade")
        || api_path.contains("/migrate")
        || api_path.contains("/backup")
        || api_path.contains("/restore")
        || api_path.contains("/templates")
        || api_path.contains("/iso")
    {
        "300"
    } else {
        "30"
    };
    let mut cmd = tokio::process::Command::new("curl");
    cmd.args(peer_curl_tls_args(&peer.endpoint, pin_opt(&peer.tls_pin), "-sS"));
    cmd.args(["--max-time", max_time, "-X", m, "-H", "Content-Type: application/json"]);
    if !hdrs.is_empty() {
        cmd.args(["-K", "-"]).stdin(std::process::Stdio::piped());
    }
    if let Some(b) = body {
        cmd.args(["-d", &b.to_string()]);
    }
    cmd.arg(&url).stdout(std::process::Stdio::piped()).stderr(std::process::Stdio::piped());
    let mut child = cmd.spawn().map_err(|e| format!("peer proxy failed: {e}"))?;
    if !hdrs.is_empty() {
        if let Some(mut sin) = child.stdin.take() {
            let _ = sin.write_all(hdrs.as_bytes()).await;
        }
    }
    let out = child.wait_with_output().await.map_err(|e| format!("peer proxy failed: {e}"))?;
    if !out.status.success() {
        return Err(String::from_utf8_lossy(&out.stderr).trim().to_string());
    }
    serde_json::from_slice(&out.stdout)
        .map_err(|_| format!("Invalid JSON from peer '{node_name}'"))
}

/// Forward a multipart upload from coordinator to a peer node.
static PROXY_TMP_SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(1);

fn proxy_tmp_id() -> String {
    let ns = SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_nanos()).unwrap_or(0);
    let seq = PROXY_TMP_SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    format!("{}-{ns}-{seq}", std::process::id())
}

pub async fn proxy_peer_upload(
    node_name: &str,
    api_path: &str,
    bytes: &[u8],
    filename: &str,
    cookie: Option<&str>,
    auth: Option<&str>,
) -> Result<serde_json::Value, String> {
    let cl = load_cluster().ok_or_else(|| "Cluster not configured".to_string())?;
    let peer = cl
        .nodes
        .iter()
        .find(|n| n.name == node_name)
        .ok_or_else(|| format!("Cluster node '{node_name}' not found"))?;
    validate_peer_proxy_path(api_path)?;
    let safe_name: String = filename
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_'))
        .collect();
    let fname = if safe_name.is_empty() { "upload.bin".to_string() } else { safe_name };
    let tmp_path = format!("/run/cero-ve/proxy-up-{}.tmp", proxy_tmp_id());
    crate::auth::write_secret_file(Path::new(&tmp_path), "")?;
    fs::write(&tmp_path, bytes).map_err(|e| format!("Failed writing proxy temp file: {e}"))?;

    let mut hdrs = String::new();
    if let Some(h) = cookie.and_then(|c| curl_cfg_header("Cookie", c)) {
        hdrs.push_str(&h);
    }
    if let Some(h) = auth.and_then(|a| curl_cfg_header("Authorization", a)) {
        hdrs.push_str(&h);
    }
    if !cl.join_token.is_empty() {
        if let Some(h) = curl_cfg_header("X-Cero-Cluster-Token", &cl.join_token) {
            hdrs.push_str(&h);
        }
    }
    let url = format!("{}{}", peer.endpoint.trim_end_matches('/'), api_path);
    let mut cmd = tokio::process::Command::new("curl");
    cmd.args(peer_curl_tls_args(&peer.endpoint, pin_opt(&peer.tls_pin), "-sS"));
    cmd.args(["--max-time", "300", "-F", &format!("file=@{tmp_path};filename={fname}")]);
    if !hdrs.is_empty() {
        cmd.args(["-K", "-"]).stdin(std::process::Stdio::piped());
    }
    cmd.arg(&url).stdout(std::process::Stdio::piped()).stderr(std::process::Stdio::piped());
    let mut child = cmd.spawn().map_err(|e| {
        let _ = fs::remove_file(&tmp_path);
        format!("peer upload failed: {e}")
    })?;
    if !hdrs.is_empty() {
        if let Some(mut sin) = child.stdin.take() {
            let _ = sin.write_all(hdrs.as_bytes()).await;
        }
    }
    let out = child.wait_with_output().await;
    let _ = fs::remove_file(&tmp_path);
    let out = out.map_err(|e| format!("peer upload failed: {e}"))?;
    if !out.status.success() {
        return Err(String::from_utf8_lossy(&out.stderr).trim().to_string());
    }
    serde_json::from_slice(&out.stdout).map_err(|_| format!("Invalid JSON from peer '{node_name}'"))
}

/// Forward a binary file download from a peer node (e.g. backups or exports).
pub async fn proxy_peer_download_bytes(
    node_name: &str,
    api_path: &str,
    cookie: Option<&str>,
    auth: Option<&str>,
) -> Result<(Vec<u8>, Option<String>), String> {
    let cl = load_cluster().ok_or_else(|| "Cluster not configured".to_string())?;
    let peer = cl
        .nodes
        .iter()
        .find(|n| n.name == node_name)
        .ok_or_else(|| format!("Cluster node '{node_name}' not found"))?;
    validate_peer_proxy_path(api_path)?;
    let mut hdrs = String::new();
    if let Some(h) = cookie.and_then(|c| curl_cfg_header("Cookie", c)) {
        hdrs.push_str(&h);
    }
    if let Some(h) = auth.and_then(|a| curl_cfg_header("Authorization", a)) {
        hdrs.push_str(&h);
    }
    if !cl.join_token.is_empty() {
        if let Some(h) = curl_cfg_header("X-Cero-Cluster-Token", &cl.join_token) {
            hdrs.push_str(&h);
        }
    }
    let hdr_file = format!("/run/cero-ve/proxy-dl-{}.hdr", proxy_tmp_id());
    let _ = fs::create_dir_all("/run/cero-ve");
    let url = format!("{}{}", peer.endpoint.trim_end_matches('/'), api_path);
    let mut cmd = tokio::process::Command::new("curl");
    cmd.args(peer_curl_tls_args(&peer.endpoint, pin_opt(&peer.tls_pin), "-sS"));
    cmd.args(["--max-time", "300", "-D", &hdr_file]);
    if !hdrs.is_empty() {
        cmd.args(["-K", "-"]).stdin(std::process::Stdio::piped());
    }
    cmd.arg(&url).stdout(std::process::Stdio::piped()).stderr(std::process::Stdio::piped());
    let mut child = cmd.spawn().map_err(|e| format!("peer download failed: {e}"))?;
    if !hdrs.is_empty() {
        if let Some(mut sin) = child.stdin.take() {
            let _ = sin.write_all(hdrs.as_bytes()).await;
        }
    }
    let out = child.wait_with_output().await.map_err(|e| format!("peer download failed: {e}"))?;
    let ctype = fs::read_to_string(&hdr_file)
        .ok()
        .and_then(|raw| {
            raw.lines()
                .find_map(|l| l.split_once(':').filter(|(k, _)| k.eq_ignore_ascii_case("content-type")).map(|(_, v)| v.trim().to_string()))
        });
    let _ = fs::remove_file(&hdr_file);
    if !out.status.success() {
        return Err(String::from_utf8_lossy(&out.stderr).trim().to_string());
    }
    Ok((out.stdout, ctype))
}

/// Migrate an LXC container to a cluster peer node via rsync over SSH.
pub fn ct_criu_preflight(name: &str) -> serde_json::Value {
    let clean = match sanitize_tag(name) {
        Ok(c) => c,
        Err(e) => return serde_json::json!({ "ready": false, "error": e }),
    };
    let has_criu = std::process::Command::new("which").arg("criu").output().map(|o| o.status.success()).unwrap_or(false);
    let has_lxc_cp = std::process::Command::new("which").arg("lxc-checkpoint").output().map(|o| o.status.success()).unwrap_or(false);
    let running = crate::lxc::list_containers()
        .unwrap_or_default()
        .iter()
        .any(|c| c.name == clean && c.state == "running");
    let mut blockers = Vec::new();
    if !has_criu { blockers.push("criu binary not installed on host"); }
    if !has_lxc_cp { blockers.push("lxc-checkpoint binary not installed on host"); }
    if !running { blockers.push("container is not currently running"); }
    serde_json::json!({
        "name": clean,
        "ready": blockers.is_empty(),
        "criu_installed": has_criu,
        "lxc_checkpoint_installed": has_lxc_cp,
        "running": running,
        "blockers": blockers,
    })
}

pub async fn migrate_ct_live_criu(name: &str, target_node: &str) -> Result<String, String> {
    let clean = sanitize_tag(name)?;
    let pre = ct_criu_preflight(&clean);
    if pre.get("ready").and_then(|v| v.as_bool()) != Some(true) {
        return Err(format!(
            "Live CRIU migration preflight failed for '{clean}': {}",
            pre.get("blockers").cloned().unwrap_or_else(|| serde_json::json!([]))
        ));
    }
    let state = load_cluster().ok_or_else(|| "Cluster not configured".to_string())?;
    let peer = state.nodes.iter().find(|n| n.name == target_node)
        .ok_or_else(|| format!("Peer node '{target_node}' not found"))?;
    let host = extract_host(&peer.endpoint);
    let local_host = fs::read_to_string("/etc/hostname").map(|s| s.trim().to_string()).unwrap_or_else(|_| "cerove".into());
    if host.is_empty() || peer.name == local_host || is_loopback_host(&host) {
        return Err(format!("Refusing live CT migration to local/loopback '{host}'"));
    }
    // Confirm target also has criu + lxc-checkpoint before checkpointing source.
    let remote_chk = tokio::process::Command::new("ssh")
        .args(["-o", "BatchMode=yes", "-o", "ConnectTimeout=5", "-o", cluster_ssh_strict(&host), "-o", cluster_ssh_kh(&host), &format!("root@{host}"), "which criu lxc-checkpoint >/dev/null 2>&1"])
        .status()
        .await
        .map(|s| s.success())
        .unwrap_or(false);
    if !remote_chk {
        return Err(format!("Target node '{target_node}' is missing criu or lxc-checkpoint (install criu or use cold migration)"));
    }
    let dump_dir = format!("/var/tmp/cero-criu-{clean}");
    let _ = fs::remove_dir_all(&dump_dir);
    fs::create_dir_all(&dump_dir).map_err(|e| e.to_string())?;
    let cp_out = tokio::process::Command::new("lxc-checkpoint")
        .args(["-n", &clean, "-D", &dump_dir, "-s"])
        .output()
        .await
        .map_err(|e| format!("lxc-checkpoint dump failed: {e}"))?;
    if !cp_out.status.success() {
        let _ = fs::remove_dir_all(&dump_dir);
        return Err(format!("CRIU checkpoint failed: {}", String::from_utf8_lossy(&cp_out.stderr).trim()));
    }
    let ssh_opt = format!("ssh {}", cluster_ssh_opts_str(&host));
    let sync_ct = tokio::process::Command::new("rsync")
        .args(["-aHAX", "--numeric-ids", "-e", &ssh_opt, &format!("/var/lib/lxc/{clean}/"), &format!("root@{host}:/var/lib/lxc/{clean}/")])
        .output()
        .await
        .map_err(|e| format!("rsync CT failed: {e}"))?;
    let sync_cp = tokio::process::Command::new("rsync")
        .args(["-a", "-e", &ssh_opt, &format!("{dump_dir}/"), &format!("root@{host}:{dump_dir}/")])
        .output()
        .await
        .map_err(|e| format!("rsync CRIU dump failed: {e}"))?;
    if !sync_ct.status.success() || !sync_cp.status.success() {
        let _ = tokio::process::Command::new("lxc-checkpoint").args(["-n", &clean, "-D", &dump_dir, "-r"]).status().await;
        let _ = fs::remove_dir_all(&dump_dir);
        return Err("Failed syncing CT rootfs or CRIU checkpoint to target (attempted source restore)".into());
    }
    let restore = tokio::process::Command::new("ssh")
        .args(["-o", "BatchMode=yes", "-o", cluster_ssh_strict(&host), "-o", cluster_ssh_kh(&host), &format!("root@{host}"), &format!("lxc-checkpoint -n '{clean}' -D '{dump_dir}' -r && rm -rf '{dump_dir}'")])
        .output()
        .await
        .map_err(|e| format!("remote restore failed: {e}"))?;
    if !restore.status.success() {
        let _ = tokio::process::Command::new("lxc-checkpoint").args(["-n", &clean, "-D", &dump_dir, "-r"]).status().await;
        let _ = fs::remove_dir_all(&dump_dir);
        return Err(format!("Remote CRIU restore failed: {}", String::from_utf8_lossy(&restore.stderr).trim()));
    }
    let _ = fs::remove_dir_all(&dump_dir);
    Ok(format!("Live CRIU-migrated CT '{clean}' to '{target_node}'"))
}

pub async fn migrate_ct_to_peer(name: &str, target_node: &str, restart_on_target: bool) -> Result<String, String> {
    let clean = sanitize_tag(name)?;
    let state = load_cluster().ok_or_else(|| "Cluster not configured".to_string())?;
    let peer = state
        .nodes
        .iter()
        .find(|n| n.name == target_node)
        .ok_or_else(|| format!("Peer node '{target_node}' not found"))?;
    let host = extract_host(&peer.endpoint);
    let local_host = fs::read_to_string("/etc/hostname")
        .map(|s| s.trim().to_string())
        .unwrap_or_else(|_| "cerove".into());
    if host.is_empty() || peer.name == local_host || is_loopback_host(&host) {
        return Err(format!("Refusing CT migration to local/loopback endpoint '{host}': sync cluster or fix node endpoint first"));
    }
    let ct_dir = format!("/var/lib/lxc/{clean}/");
    if !Path::new(&ct_dir).exists() {
        return Err(format!("Container '{clean}' not found"));
    }
    let ct_info = crate::lxc::list_containers()
        .unwrap_or_default()
        .into_iter()
        .find(|c| c.name == clean);
    let was_running = ct_info.as_ref().map(|c| c.state == "running").unwrap_or(false);
    let mut raw_vols: Vec<(String, bool)> = Vec::new();
    if let Some(ref c) = ct_info {
        if c.rootfs_path.ends_with(".raw") && Path::new(&c.rootfs_path).exists() {
            let shared = crate::storage_pools::is_shared_volume_path(&c.rootfs_path);
            raw_vols.push((c.rootfs_path.clone(), shared));
        }
        for row in &c.mp_volumes {
            if let Some(mp_p) = row.split('|').nth(1) {
                if mp_p.ends_with(".raw") && Path::new(mp_p).exists() {
                    let shared = crate::storage_pools::is_shared_volume_path(mp_p);
                    raw_vols.push((mp_p.to_string(), shared));
                }
            }
        }
    }
    let has_shared_vol = raw_vols.iter().any(|(_, sh)| *sh);
    if has_shared_vol {
        let _ = tokio::process::Command::new("ssh")
            .args([
                "-o", "BatchMode=yes",
                "-o", "ConnectTimeout=5",
                "-o", cluster_ssh_strict(&host), "-o", cluster_ssh_kh(&host),
                &format!("root@{host}"),
                "cero storage sync-mounts >/dev/null 2>&1 || true",
            ])
            .status()
            .await;
        for (rv, is_shared) in &raw_vols {
            if !*is_shared {
                continue;
            }
            let esc = rv.replace('\'', "'\\''");
            let ok = tokio::process::Command::new("ssh")
                .args([
                    "-o", "BatchMode=yes",
                    "-o", "ConnectTimeout=5",
                    "-o", cluster_ssh_strict(&host), "-o", cluster_ssh_kh(&host),
                    &format!("root@{host}"),
                    &format!("test -f '{esc}'"),
                ])
                .status()
                .await
                .map(|s| s.success())
                .unwrap_or(false);
            if !ok {
                return Err(format!("Shared CT volume {rv} is not mounted/accessible on {target_node}; sync storage pools first"));
            }
        }
    }
    let rbd_ref = crate::lxc::read_ct_rbd_marker(&clean);
    if let Some(ref rbd) = rbd_ref {
        let spec = format!("{}/{}", rbd.pool, rbd.image);
        let chk = tokio::process::Command::new("ssh")
            .args([
                "-o", "BatchMode=yes",
                "-o", "ConnectTimeout=5",
                "-o", cluster_ssh_strict(&host), "-o", cluster_ssh_kh(&host),
                &format!("root@{host}"),
                &format!("rbd info '{spec}' >/dev/null"),
            ])
            .output()
            .await
            .map_err(|e| format!("Remote RBD check failed: {e}"))?;
        if !chk.status.success() {
            return Err(format!("Target node '{target_node}' cannot access shared RBD image '{spec}'"));
        }
        let _ = tokio::process::Command::new("lxc-stop").args(["-n", &clean, "-t", "10"]).status().await;
        crate::lxc::rbd_unmap_if_mapped(&rbd.pool, &rbd.image);
        let sync = tokio::process::Command::new("rsync")
            .args([
                "-aHAX", "--numeric-ids",
                "-e", &format!("ssh {}", cluster_ssh_opts_str(&host)),
                &ct_dir, &format!("root@{host}:/var/lib/lxc/{clean}/"),
            ])
            .output()
            .await
            .map_err(|e| format!("rsync config failed: {e}"))?;
        if !sync.status.success() {
            if was_running {
                let _ = crate::lxc::container_action(&clean, "start");
            }
            return Err(String::from_utf8_lossy(&sync.stderr).trim().to_string());
        }
        if restart_on_target && was_running {
            let st_out = tokio::process::Command::new("ssh")
                .args([
                    "-o", "BatchMode=yes",
                    "-o", cluster_ssh_strict(&host), "-o", cluster_ssh_kh(&host),
                    &format!("root@{host}"),
                    &format!("(test -e '/dev/rbd/{spec}' || rbd map '{spec}') && lxc-start -n '{clean}' -d"),
                ])
                .output()
                .await
                .map_err(|e| format!("ssh rbd map/lxc-start on {target_node} failed: {e}"))?;
            if !st_out.status.success() {
                let _ = crate::lxc::container_action(&clean, "start");
                return Err(format!("Target RBD CT start failed on {target_node}: {}", String::from_utf8_lossy(&st_out.stderr).trim()));
            }
        }
        // Shared RBD image stays intact; delete only source node config dir.
        let _ = fs::remove_dir_all(format!("/var/lib/lxc/{clean}"));
        let _ = fs::remove_dir_all(format!("/var/lib/cero-ve/snapshots/ct-{clean}"));
        if let Some(ref c) = ct_info {
            let mut ha_list = list_ha_resources();
            if let Some(ent) = ha_list.iter_mut().find(|r| r.vmid == c.ctid && r.resource_type == "ct") {
                ent.owner_node = target_node.to_string();
                let _ = write_ha_atomic(&ha_path(), &serde_json::to_string_pretty(&ha_list).unwrap_or_default());
                push_ha_state_to_alive_peers(&state.nodes, &local_host, &[]).await;
            }
        }
        return Ok(format!("Shared RBD CT '{clean}' ({spec}) moved zero-copy to {target_node} ({host})"));
    }
    let lvm_ref = crate::lxc::read_ct_lvm_marker(&clean);
    let zfs_ref: Option<(String, String)> = if lvm_ref.is_none() {
        ct_info.as_ref().and_then(|c| {
            if c.rootfs_path.ends_with(".raw") {
                None
            } else {
                let ds = crate::lxc::zfs_dataset_for_mountpoint(&c.rootfs_path)?;
                if !ds.chars().all(|ch| ch.is_ascii_alphanumeric() || matches!(ch, '.' | '_' | '-' | '/')) {
                    return None;
                }
                let pool = ds.split('/').next()?.to_string();
                Some((pool, ds))
            }
        })
    } else {
        None
    };
    let zfs_snap_name = if let Some((ref pool, ref _ds)) = zfs_ref {
        let chk = tokio::process::Command::new("ssh")
            .args([
                "-o", "BatchMode=yes",
                "-o", "ConnectTimeout=5",
                "-o", cluster_ssh_strict(&host), "-o", cluster_ssh_kh(&host),
                &format!("root@{host}"),
                &format!("zpool list -H -o name '{pool}'"),
            ])
            .output()
            .await
            .map_err(|e| format!("Remote ZFS pool check failed: {e}"))?;
        if !chk.status.success() {
            return Err(format!("Target node '{target_node}' does not have ZFS pool '{pool}'"));
        }
        let ts = SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0);
        Some(format!("cero-mig-{ts}"))
    } else {
        None
    };
    let lvm_size_mb = if let Some(ref lvm) = lvm_ref {
        let src_dev = format!("/dev/{}/{}", lvm.vg, lvm.lv);
        let (sz_b, _) = crate::lxc::query_lvm_lv_bytes_pct(&src_dev)
            .ok_or_else(|| format!("Source LVM volume '{src_dev}' not found"))?;
        let pool_spec = format!("{}/{}", lvm.vg, lvm.thin);
        let check = tokio::process::Command::new("ssh")
            .args([
                "-o", "BatchMode=yes",
                "-o", "ConnectTimeout=5",
                "-o", cluster_ssh_strict(&host), "-o", cluster_ssh_kh(&host),
                &format!("root@{host}"),
                &format!("lvs --noheadings --nosuffix -o data_percent '{pool_spec}'"),
            ])
            .output()
            .await
            .map_err(|e| format!("Remote lvmthin check failed: {e}"))?;
        if !check.status.success() {
            return Err(format!("Target node '{target_node}' does not have LVM-Thin pool '{pool_spec}'"));
        }
        let pct = String::from_utf8_lossy(&check.stdout).trim().parse::<f64>().unwrap_or(0.0);
        if pct >= 98.0 {
            return Err(format!("Target LVM-Thin pool '{pool_spec}' on '{target_node}' is {pct:.1}% full"));
        }
        Some(sz_b.div_ceil(1024 * 1024).max(16))
    } else {
        None
    };
    let _ = tokio::process::Command::new("lxc-stop")
        .args(["-n", &clean, "-t", "10"])
        .status()
        .await;
    if let (Some((_pool, ref zfs_ds)), Some(ref snap)) = (&zfs_ref, &zfs_snap_name) {
        let snap_spec = format!("{zfs_ds}@{snap}");
        let mk_snap = tokio::process::Command::new("zfs")
            .args(["snapshot", &snap_spec])
            .output()
            .await
            .map_err(|e| format!("zfs snapshot failed: {e}"))?;
        if !mk_snap.status.success() {
            if was_running {
                let _ = crate::lxc::container_action(&clean, "start");
            }
            return Err(format!("zfs snapshot failed: {}", String::from_utf8_lossy(&mk_snap.stderr).trim()));
        }
        let send_cmd = format!(
            "set -o pipefail; zfs send '{snap_spec}' | zstd -1 -T0 -c | ssh {} root@{host} \"zstd -dc | zfs receive -F '{zfs_ds}'\"", cluster_ssh_opts_str(&host)
        );
        let st = tokio::process::Command::new("bash")
            .args(["-c", &send_cmd])
            .output()
            .await
            .map_err(|e| format!("ZFS CT stream failed: {e}"))?;
        let _ = tokio::process::Command::new("zfs").args(["destroy", &snap_spec]).status().await;
        if !st.status.success() {
            let _ = tokio::process::Command::new("ssh")
                .args([
                    "-o", "BatchMode=yes",
                    "-o", cluster_ssh_strict(&host), "-o", cluster_ssh_kh(&host),
                    &format!("root@{host}"),
                    &format!("zfs destroy -r '{zfs_ds}' >/dev/null 2>&1 || true"),
                ])
                .status()
                .await;
            if was_running {
                let _ = crate::lxc::container_action(&clean, "start");
            }
            return Err(format!("ZFS transfer failed: {}", String::from_utf8_lossy(&st.stderr).trim()));
        }
        let _ = tokio::process::Command::new("ssh")
            .args([
                "-o", "BatchMode=yes",
                "-o", cluster_ssh_strict(&host), "-o", cluster_ssh_kh(&host),
                &format!("root@{host}"),
                &format!("zfs destroy '{snap_spec}' >/dev/null 2>&1 || true"),
            ])
            .status()
            .await;
    }
    if let (Some(ref lvm), Some(sz_mb)) = (&lvm_ref, lvm_size_mb) {
        let dev = format!("/dev/{}/{}", lvm.vg, lvm.lv);
        let pool_spec = format!("{}/{}", lvm.vg, lvm.thin);
        let cr = tokio::process::Command::new("ssh")
            .args([
                "-o", "BatchMode=yes",
                "-o", "ConnectTimeout=5",
                "-o", cluster_ssh_strict(&host), "-o", cluster_ssh_kh(&host),
                &format!("root@{host}"),
                &format!("lvremove -f '{dev}' >/dev/null 2>&1 || true; lvcreate -V {sz_mb}M -T '{pool_spec}' -n '{}'", lvm.lv),
            ])
            .output()
            .await
            .map_err(|e| format!("Remote lvcreate failed: {e}"))?;
        if !cr.status.success() {
            if was_running {
                let _ = crate::lxc::container_action(&clean, "start");
            }
            return Err(format!("Remote lvcreate failed: {}", String::from_utf8_lossy(&cr.stderr).trim()));
        }
        let stream_cmd = format!(
            "set -o pipefail; dd if='{dev}' bs=4M status=none | zstd -1 -T0 -c | ssh {} root@{host} \"zstd -dc | dd of='{dev}' bs=4M conv=sparse status=none && sync\"", cluster_ssh_opts_str(&host)
        );
        let st = tokio::process::Command::new("bash")
            .args(["-c", &stream_cmd])
            .output()
            .await
            .map_err(|e| format!("lvmthin stream failed: {e}"))?;
        if !st.status.success() {
            let _ = tokio::process::Command::new("ssh")
                .args([
                    "-o", "BatchMode=yes",
                    "-o", cluster_ssh_strict(&host), "-o", cluster_ssh_kh(&host),
                    &format!("root@{host}"),
                    &format!("lvremove -f '{dev}' >/dev/null 2>&1 || true"),
                ])
                .status()
                .await;
            if was_running {
                let _ = crate::lxc::container_action(&clean, "start");
            }
            return Err(format!("lvmthin transfer failed: {}", String::from_utf8_lossy(&st.stderr).trim()));
        }
    }
    let sync = tokio::process::Command::new("rsync")
        .args([
            "-aHAX",
            "--numeric-ids",
            "-e",
            &format!("ssh {}", cluster_ssh_opts_str(&host)),
            &ct_dir,
            &format!("root@{host}:/var/lib/lxc/{clean}/"),
        ])
        .output()
        .await
        .map_err(|e| format!("rsync failed: {e}"))?;
    if !sync.status.success() {
        if was_running {
            let _ = crate::lxc::container_action(&clean, "start");
        }
        return Err(String::from_utf8_lossy(&sync.stderr).trim().to_string());
    }
    for (rv, is_shared) in &raw_vols {
        if *is_shared {
            continue;
        }
        let parent = Path::new(rv).parent().map(|p| p.to_string_lossy().to_string()).unwrap_or_else(|| "/var/lib/cero-ve/images".into());
        let _ = tokio::process::Command::new("ssh")
            .args([
                "-o", "BatchMode=yes",
                "-o", cluster_ssh_strict(&host), "-o", cluster_ssh_kh(&host),
                &format!("root@{host}"),
                &format!("mkdir -p '{}'", parent.replace('\'', "'\\''")),
            ])
            .status()
            .await;
        let rs_raw = tokio::process::Command::new("rsync")
            .args([
                "-a",
                "--sparse",
                "-e",
                &format!("ssh {}", cluster_ssh_opts_str(&host)),
                rv,
                &format!("root@{host}:{rv}"),
            ])
            .output()
            .await
            .map_err(|e| format!("rsync volume {rv} failed: {e}"))?;
        if !rs_raw.status.success() {
            if was_running {
                let _ = crate::lxc::container_action(&clean, "start");
            }
            return Err(String::from_utf8_lossy(&rs_raw.stderr).trim().to_string());
        }
    }
    let ct_snap_dir = format!("/var/lib/cero-ve/snapshots/ct-{clean}/");
    if Path::new(&ct_snap_dir).exists() {
        let _ = tokio::process::Command::new("ssh")
            .args([
                "-o", "BatchMode=yes",
                "-o", cluster_ssh_strict(&host), "-o", cluster_ssh_kh(&host),
                &format!("root@{host}"),
                &format!("mkdir -p /var/lib/cero-ve/snapshots/ct-{clean}"),
            ])
            .status()
            .await;
        let _ = tokio::process::Command::new("rsync")
            .args([
                "-a",
                "-e", &format!("ssh {}", cluster_ssh_opts_str(&host)),
                &ct_snap_dir,
                &format!("root@{host}:/var/lib/cero-ve/snapshots/ct-{clean}/"),
            ])
            .status()
            .await;
    }
    let _ = tokio::process::Command::new("ssh")
        .args([
            "-o", "BatchMode=yes",
            "-o", cluster_ssh_strict(&host), "-o", cluster_ssh_kh(&host),
            &format!("root@{host}"),
            "grep -q '^root:' /etc/subuid 2>/dev/null || echo 'root:100000:65536' >> /etc/subuid; grep -q '^root:' /etc/subgid 2>/dev/null || echo 'root:100000:65536' >> /etc/subgid",
        ])
        .status()
        .await;
    if restart_on_target && was_running {
        let st_out = tokio::process::Command::new("ssh")
            .args([
                "-o", "BatchMode=yes",
                "-o", cluster_ssh_strict(&host), "-o", cluster_ssh_kh(&host),
                &format!("root@{host}"),
                &format!("lxc-start -n {clean} -d"),
            ])
            .output()
            .await
            .map_err(|e| format!("ssh lxc-start on {target_node} failed: {e}"))?;
        if !st_out.status.success() {
            let _ = crate::lxc::container_action(&clean, "start");
            return Err(format!("Target CT start failed on {target_node}: {}", String::from_utf8_lossy(&st_out.stderr).trim()));
        }
    }
    if has_shared_vol {
        // Keep shared .raw volume intact; remove only source node container config and local volumes
        let _ = fs::remove_dir_all(format!("/var/lib/lxc/{clean}"));
        let _ = fs::remove_dir_all(format!("/var/lib/cero-ve/snapshots/ct-{clean}"));
        for (rv, is_shared) in &raw_vols {
            if !*is_shared {
                let _ = fs::remove_file(rv);
            }
        }
    } else if let Some((ref _pool, ref zfs_ds)) = zfs_ref {
        let _ = fs::remove_dir_all(format!("/var/lib/lxc/{clean}"));
        let _ = fs::remove_dir_all(format!("/var/lib/cero-ve/snapshots/ct-{clean}"));
        let _ = tokio::process::Command::new("zfs").args(["destroy", "-r", zfs_ds]).status().await;
    } else {
        let _ = crate::lxc::container_action(&clean, "destroy");
    }
    if let Some(ref c) = ct_info {
        let mut ha_list = list_ha_resources();
        if let Some(ent) = ha_list.iter_mut().find(|r| r.vmid == c.ctid && r.resource_type == "ct") {
            ent.owner_node = target_node.to_string();
            let _ = write_ha_atomic(&ha_path(), &serde_json::to_string_pretty(&ha_list).unwrap_or_default());
            push_ha_state_to_alive_peers(&state.nodes, &local_host, &[]).await;
        }
    }
    Ok(format!("CT '{clean}' ({} volume(s)) migrated to {target_node} ({host})", raw_vols.len() + usize::from(lvm_ref.is_some() || zfs_ref.is_some()) + 1))
}

/// Stream a full cross-node CT clone directly to target peer without staging a second full local disk copy.
/// Returns Ok(None) for dir/raw backends so caller can fall back to local clone + migrate.
pub async fn stream_clone_ct_to_peer(
    src_name: &str,
    dst_name: &str,
    target_id: Option<u32>,
    target_node: &str,
) -> Result<Option<String>, String> {
    let s = sanitize_tag(src_name)?;
    let d = sanitize_tag(dst_name)?;
    let state = load_cluster().ok_or_else(|| "Cluster not configured".to_string())?;
    let peer = state
        .nodes
        .iter()
        .find(|n| n.name == target_node)
        .ok_or_else(|| format!("Target node '{target_node}' not found in cluster"))?;
    let host = extract_host(&peer.endpoint);
    if host.is_empty() || is_loopback_host(&host) {
        return Err(format!("Invalid remote endpoint '{host}' for '{target_node}'"));
    }
    let raw_cfg = fs::read_to_string(format!("/var/lib/lxc/{s}/config"))
        .map_err(|e| format!("Source CT '{s}' config not readable: {e}"))?;
    let new_id = if let Some(cid) = target_id {
        if let Some(owner) = crate::kvm::guest_id_in_use(cid) {
            return Err(format!("Guest ID {cid} is already used by {owner}"));
        }
        cid
    } else {
        crate::kvm::next_vm_id(&list_vms().unwrap_or_default())
    };
    let is_running = crate::lxc::find_ct_pid(&s).is_some();

    if let Some(rbd) = crate::lxc::read_ct_rbd_marker(&s) {
        let new_img = format!("ct-{new_id}-disk-0");
        let src_spec = format!("{}/{}", rbd.pool, rbd.image);
        let dst_spec = format!("{}/{}", rbd.pool, new_img);
        let snap_ref = format!("{src_spec}@xcln_{new_id}");
        let s_out = {
            let _freeze = if is_running { Some(crate::lxc::CtFreezeGuard::freeze(&s)?) } else { None };
            std::process::Command::new("rbd").args(["snap", "create", &snap_ref]).output().map_err(|e| e.to_string())
        }?;
        if !s_out.status.success() {
            return Err(String::from_utf8_lossy(&s_out.stderr).trim().to_string());
        }
        let cp = std::process::Command::new("rbd").args(["cp", "--no-progress", &snap_ref, &dst_spec]).output().map_err(|e| e.to_string());
        let _ = std::process::Command::new("rbd").args(["snap", "rm", &snap_ref]).status();
        let cp_out = cp?;
        if !cp_out.status.success() {
            let _ = std::process::Command::new("rbd").args(["rm", "--no-progress", &dst_spec]).status();
            return Err(String::from_utf8_lossy(&cp_out.stderr).trim().to_string());
        }
        let dev = crate::lxc::rbd_dev_path(&rbd.pool, &new_img);
        let mut cfg_text = crate::lxc::rewrite_cloned_ct_config(&raw_cfg, &d, new_id, Some(&format!("lxc.rootfs.path = {dev}")), &[]);
        cfg_text.push_str(&format!("\n# cero-rbd: {dst_spec}\n"));
        let mut child = tokio::process::Command::new("ssh")
            .args([
                "-o", "BatchMode=yes", "-o", cluster_ssh_strict(&host), "-o", cluster_ssh_kh(&host),
                &format!("root@{host}"),
                &format!("mkdir -p '/var/lib/lxc/{d}' && cat > '/var/lib/lxc/{d}/config' && (test -e '{dev}' || rbd map '{dst_spec}')"),
            ])
            .stdin(std::process::Stdio::piped())
            .spawn()
            .map_err(|e| format!("ssh write remote RBD CT config failed: {e}"))?;
        if let Some(mut sin) = child.stdin.take() {
            sin.write_all(cfg_text.as_bytes()).await.map_err(|e| e.to_string())?;
        }
        if !child.wait().await.map(|x| x.success()).unwrap_or(false) {
            let _ = std::process::Command::new("rbd").args(["rm", "--no-progress", &dst_spec]).status();
            return Err(format!("Failed writing RBD CT config on '{target_node}'"));
        }
        return Ok(Some(format!("Direct-cloned RBD CT '{s}' -> '{d}' (ID {new_id}, {dst_spec}) on {target_node}")));
    }

    if let Some(lvm) = crate::lxc::read_ct_lvm_marker(&s) {
        let src_dev = format!("/dev/{}/{}", lvm.vg, lvm.lv);
        let (sz_b, _) = crate::lxc::query_lvm_lv_bytes_pct(&src_dev)
            .ok_or_else(|| format!("Source LVM volume '{src_dev}' not found"))?;
        let sz_mb = sz_b.div_ceil(1024 * 1024).max(16);
        let pool_spec = format!("{}/{}", lvm.vg, lvm.thin);
        let new_lv = format!("ct-{new_id}-disk-0");
        let dst_dev = format!("/dev/{}/{}", lvm.vg, new_lv);
        let chk = tokio::process::Command::new("ssh")
            .args([
                "-o", "BatchMode=yes", "-o", "ConnectTimeout=5", "-o", cluster_ssh_strict(&host), "-o", cluster_ssh_kh(&host),
                &format!("root@{host}"),
                &format!("lvs --noheadings --nosuffix -o data_percent '{pool_spec}'"),
            ])
            .output()
            .await
            .map_err(|e| format!("Remote lvmthin check failed: {e}"))?;
        if !chk.status.success() {
            return Err(format!("Target node '{target_node}' does not have LVM-Thin pool '{pool_spec}'"));
        }
        let pct = String::from_utf8_lossy(&chk.stdout).trim().parse::<f64>().unwrap_or(0.0);
        if pct >= 98.0 {
            return Err(format!("Target LVM-Thin pool '{pool_spec}' on '{target_node}' is {pct:.1}% full"));
        }
        let snap_lv = format!("{}_xcln_{new_id}", lvm.lv);
        let snap_dev = format!("/dev/{}/{snap_lv}", lvm.vg);
        let s_out = {
            let _freeze = if is_running { Some(crate::lxc::CtFreezeGuard::freeze(&s)?) } else { None };
            std::process::Command::new("lvcreate").args(["-s", "-n", &snap_lv, &src_dev]).output().map_err(|e| e.to_string())
        }?;
        if !s_out.status.success() {
            return Err(String::from_utf8_lossy(&s_out.stderr).trim().to_string());
        }
        let _ = std::process::Command::new("lvchange").args(["-ay", "-K", &snap_dev]).status();
        let cr = tokio::process::Command::new("ssh")
            .args([
                "-o", "BatchMode=yes", "-o", cluster_ssh_strict(&host), "-o", cluster_ssh_kh(&host),
                &format!("root@{host}"),
                &format!("lvremove -f '{dst_dev}' >/dev/null 2>&1 || true; lvcreate -V {sz_mb}M -T '{pool_spec}' -n '{new_lv}'"),
            ])
            .output()
            .await;
        if !matches!(cr, Ok(ref o) if o.status.success()) {
            let _ = std::process::Command::new("lvremove").args(["-f", &snap_dev]).status();
            return Err(format!("Remote lvcreate failed on '{target_node}'"));
        }
        let stream_cmd = format!(
            "set -o pipefail; dd if='{snap_dev}' bs=4M status=none | zstd -1 -T0 -c | ssh {} root@{host} \"zstd -dc | dd of='{dst_dev}' bs=4M conv=sparse status=none && sync\"", cluster_ssh_opts_str(&host)
        );
        let st = tokio::process::Command::new("bash").args(["-c", &stream_cmd]).output().await;
        let _ = std::process::Command::new("lvremove").args(["-f", &snap_dev]).status();
        let st_out = st.map_err(|e| format!("lvmthin stream clone failed: {e}"))?;
        if !st_out.status.success() {
            let _ = tokio::process::Command::new("ssh").args(["-o", "BatchMode=yes", "-o", cluster_ssh_strict(&host), "-o", cluster_ssh_kh(&host), &format!("root@{host}"), &format!("lvremove -f '{dst_dev}' >/dev/null 2>&1 || true")]).status().await;
            return Err(format!("Direct lvmthin clone stream failed: {}", String::from_utf8_lossy(&st_out.stderr).trim()));
        }
        let mut cfg_text = crate::lxc::rewrite_cloned_ct_config(&raw_cfg, &d, new_id, Some(&format!("lxc.rootfs.path = {dst_dev}")), &[]);
        cfg_text.push_str(&format!("\n# cero-lvmthin: {pool_spec}:{new_lv}\n"));
        let mut child = tokio::process::Command::new("ssh")
            .args([
                "-o", "BatchMode=yes", "-o", cluster_ssh_strict(&host), "-o", cluster_ssh_kh(&host),
                &format!("root@{host}"),
                &format!("mkdir -p '/var/lib/lxc/{d}' && cat > '/var/lib/lxc/{d}/config'"),
            ])
            .stdin(std::process::Stdio::piped())
            .spawn()
            .map_err(|e| e.to_string())?;
        if let Some(mut sin) = child.stdin.take() {
            sin.write_all(cfg_text.as_bytes()).await.map_err(|e| e.to_string())?;
        }
        if !child.wait().await.map(|x| x.success()).unwrap_or(false) {
            let _ = tokio::process::Command::new("ssh").args(["-o", "BatchMode=yes", "-o", cluster_ssh_strict(&host), "-o", cluster_ssh_kh(&host), &format!("root@{host}"), &format!("rm -rf '/var/lib/lxc/{d}'; lvremove -f '{dst_dev}' >/dev/null 2>&1 || true")]).status().await;
            return Err(format!("Failed writing lvmthin CT config on '{target_node}'"));
        }
        return Ok(Some(format!("Direct-streamed lvmthin CT '{s}' -> '{d}' (ID {new_id}, {dst_dev}) to {target_node}")));
    }

    let ct_info = crate::lxc::list_containers().unwrap_or_default().into_iter().find(|c| c.name == s);
    if let Some(ref c) = ct_info {
        if !c.rootfs_path.ends_with(".raw") {
            if let Some(src_ds) = crate::lxc::zfs_dataset_for_mountpoint(&c.rootfs_path) {
                if let Some(pool) = src_ds.split('/').next() {
                    let chk = tokio::process::Command::new("ssh")
                        .args(["-o", "BatchMode=yes", "-o", "ConnectTimeout=5", "-o", cluster_ssh_strict(&host), "-o", cluster_ssh_kh(&host), &format!("root@{host}"), &format!("zpool list -H -o name '{pool}'")])
                        .output()
                        .await
                        .map_err(|e| format!("Remote ZFS pool check failed: {e}"))?;
                    if !chk.status.success() {
                        return Err(format!("Target node '{target_node}' does not have ZFS pool '{pool}'"));
                    }
                    let dst_ds = format!("{pool}/subvol-{new_id}-disk-0");
                    let snap = format!("{src_ds}@cero-xcln-{new_id}");
                    let mk = {
                        let _freeze = if is_running { Some(crate::lxc::CtFreezeGuard::freeze(&s)?) } else { None };
                        std::process::Command::new("zfs").args(["snapshot", &snap]).output().map_err(|e| e.to_string())
                    }?;
                    if !mk.status.success() {
                        return Err(String::from_utf8_lossy(&mk.stderr).trim().to_string());
                    }
                    let send_cmd = format!(
                        "set -o pipefail; zfs send '{snap}' | zstd -1 -T0 -c | ssh {} root@{host} \"zstd -dc | zfs receive -F '{dst_ds}' && zfs destroy '{dst_ds}@cero-xcln-{new_id}'\"", cluster_ssh_opts_str(&host)
                    );
                    let st = tokio::process::Command::new("bash").args(["-c", &send_cmd]).output().await;
                    let _ = std::process::Command::new("zfs").args(["destroy", &snap]).status();
                    let st_out = st.map_err(|e| e.to_string())?;
                    if !st_out.status.success() {
                        let _ = tokio::process::Command::new("ssh").args(["-o", "BatchMode=yes", "-o", cluster_ssh_strict(&host), "-o", cluster_ssh_kh(&host), &format!("root@{host}"), &format!("zfs destroy -r '{dst_ds}' >/dev/null 2>&1 || true")]).status().await;
                        return Err(format!("Direct ZFS clone stream failed: {}", String::from_utf8_lossy(&st_out.stderr).trim()));
                    }
                    let cfg_text = crate::lxc::rewrite_cloned_ct_config(&raw_cfg, &d, new_id, Some(&format!("lxc.rootfs.path = dir:/{dst_ds}")), &[]);
                    let mut child = tokio::process::Command::new("ssh")
                        .args(["-o", "BatchMode=yes", "-o", cluster_ssh_strict(&host), "-o", cluster_ssh_kh(&host), &format!("root@{host}"), &format!("mkdir -p '/var/lib/lxc/{d}' && cat > '/var/lib/lxc/{d}/config'")])
                        .stdin(std::process::Stdio::piped())
                        .spawn()
                        .map_err(|e| e.to_string())?;
                    if let Some(mut sin) = child.stdin.take() {
                        sin.write_all(cfg_text.as_bytes()).await.map_err(|e| e.to_string())?;
                    }
                    if !child.wait().await.map(|x| x.success()).unwrap_or(false) {
                        let _ = tokio::process::Command::new("ssh").args(["-o", "BatchMode=yes", "-o", cluster_ssh_strict(&host), "-o", cluster_ssh_kh(&host), &format!("root@{host}"), &format!("rm -rf '/var/lib/lxc/{d}'; zfs destroy -r '{dst_ds}' >/dev/null 2>&1 || true")]).status().await;
                        return Err(format!("Failed writing ZFS CT config on '{target_node}'"));
                    }
                    return Ok(Some(format!("Direct-streamed ZFS CT '{s}' -> '{d}' (ID {new_id}, {dst_ds}) to {target_node}")));
                }
            }
        }
    }
    Ok(None)
}

/// Stream a stopped dir-backed qcow2 VM clone directly to target peer without local disk duplication.
/// Returns Ok(None) for running VMs or block volumes so caller falls back to clone + migrate.
pub async fn stream_clone_vm_to_peer(
    source_id: u32,
    new_name: &str,
    target_id: Option<u32>,
    target_storage: Option<&str>,
    target_node: &str,
) -> Result<Option<(crate::kvm::VmView, String)>, String> {
    let src = crate::kvm::get_vm_config(source_id)?;
    if crate::kvm::read_running_pid(source_id).is_some() || !src.volume_uri.is_empty() {
        return Ok(None);
    }
    if src.extra_disk_meta.iter().any(|m| !m.volume_uri.is_empty()) {
        return Ok(None);
    }
    let state = load_cluster().ok_or_else(|| "Cluster not configured".to_string())?;
    let peer = state
        .nodes
        .iter()
        .find(|n| n.name == target_node)
        .ok_or_else(|| format!("Target node '{target_node}' not found in cluster"))?;
    let host = extract_host(&peer.endpoint);
    if host.is_empty() || is_loopback_host(&host) {
        return Err(format!("Invalid remote endpoint '{host}' for '{target_node}'"));
    }
    let dst_storage = target_storage
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(sanitize_tag)
        .transpose()?
        .unwrap_or_else(|| src.storage.clone());
    if crate::storage_pools::list_pools().iter().any(|p| p.id == dst_storage && matches!(p.kind.as_str(), "lvmthin" | "rbd")) {
        return Ok(None);
    }
    let new_id = if let Some(cid) = target_id {
        if let Some(owner) = crate::kvm::guest_id_in_use(cid) {
            return Err(format!("Guest ID {cid} is already used by {owner}"));
        }
        cid
    } else {
        crate::kvm::next_vm_id(&list_vms().unwrap_or_default())
    };
    let src_disk = crate::kvm::vm_disk_path_for(source_id, &src.storage);
    if !src_disk.exists() {
        return Err(format!("Source disk for VM {source_id} not found"));
    }
    let dst_disk = crate::kvm::vm_disk_path_for(new_id, &dst_storage);
    let mut remote_files: Vec<String> = Vec::new();
    let mut stream_pairs = vec![(src_disk, dst_disk)];
    let mut new_meta = Vec::new();
    for (idx, _sz) in src.extra_disks.iter().enumerate() {
        let (st_i, bus_i) = crate::kvm::extra_disk_storage_and_bus(&src, idx);
        let ed_dst_st = target_storage.map(str::trim).filter(|s| !s.is_empty()).and_then(|s| sanitize_tag(s).ok()).unwrap_or(st_i.clone());
        let src_e = crate::kvm::vm_extra_disk_path_for(source_id, idx + 1, &st_i);
        if src_e.exists() {
            stream_pairs.push((src_e, crate::kvm::vm_extra_disk_path_for(new_id, idx + 1, &ed_dst_st)));
        }
        let base_meta = src.extra_disk_meta.get(idx).cloned().unwrap_or_default();
        new_meta.push(crate::kvm::ExtraDiskMeta { storage: ed_dst_st, bus: bus_i, volume_uri: String::new(), ..base_meta });
    }
    for (sp, dp) in &stream_pairs {
        let dst_s = dp.to_string_lossy().to_string();
        let parent = dp.parent().map(|p| p.to_string_lossy().to_string()).unwrap_or_else(|| "/var/lib/cero-ve/images".into());
        let cmd = format!(
            "set -o pipefail; zstd -1 -T0 -c '{}' | ssh {} root@{host} \"mkdir -p '{}' && zstd -dc > '{}'\"",
            sp.to_string_lossy().replace('\'', "'\\''"),
            cluster_ssh_opts_str(&host),
            parent.replace('\'', "'\\''"),
            dst_s.replace('\'', "'\\''")
        );
        let out = tokio::process::Command::new("bash").args(["-c", &cmd]).output().await.map_err(|e| e.to_string())?;
        if !out.status.success() {
            for rf in &remote_files {
                let _ = tokio::process::Command::new("ssh").args(["-o", "BatchMode=yes", "-o", cluster_ssh_strict(&host), "-o", cluster_ssh_kh(&host), &format!("root@{host}"), &format!("rm -f '{}'", rf.replace('\'', "'\\''"))]).status().await;
            }
            return Err(format!("Direct VM disk stream failed: {}", String::from_utf8_lossy(&out.stderr).trim()));
        }
        remote_files.push(dst_s);
    }
    let mut cloned = src.clone();
    cloned.id = new_id;
    cloned.name = if new_name.trim().is_empty() { format!("{}-clone", src.name) } else { new_name.trim().to_string() };
    cloned.storage = dst_storage;
    cloned.volume_uri = String::new();
    cloned.extra_disk_meta = new_meta;
    cloned.is_template = false;
    cloned.hibernated = false;
    cloned.protection = false;
    cloned.vnc_port = crate::kvm::allocate_vnc_port(new_id);
    cloned.mac_addr = crate::kvm::default_mac_for_id(new_id, 0);
    let json_txt = serde_json::to_string_pretty(&cloned).map_err(|e| e.to_string())?;
    let mut child = tokio::process::Command::new("ssh")
        .args(["-o", "BatchMode=yes", "-o", cluster_ssh_strict(&host), "-o", cluster_ssh_kh(&host), &format!("root@{host}"), &format!("mkdir -p /var/lib/cero-ve/vms && cat > /var/lib/cero-ve/vms/{new_id}.json")])
        .stdin(std::process::Stdio::piped())
        .spawn()
        .map_err(|e| e.to_string())?;
    if let Some(mut sin) = child.stdin.take() {
        sin.write_all(json_txt.as_bytes()).await.map_err(|e| e.to_string())?;
    }
    if !child.wait().await.map(|x| x.success()).unwrap_or(false) {
        for rf in &remote_files {
            let _ = tokio::process::Command::new("ssh").args(["-o", "BatchMode=yes", "-o", cluster_ssh_strict(&host), "-o", cluster_ssh_kh(&host), &format!("root@{host}"), &format!("rm -f '{}'", rf.replace('\'', "'\\''"))]).status().await;
        }
        return Err(format!("Failed writing VM config on '{target_node}'"));
    }
    let msg = format!("Direct-streamed VM {source_id} -> {new_id} ({} disk(s)) to {target_node}", remote_files.len());
    let view = crate::kvm::VmView {
        config: cloned,
        status: "stopped".into(),
        pid: None,
        mem_used_bytes: 0,
        cpu_usage_usec: 0,
        disk_io_bytes: 0,
        net_bytes: 0,
        disk_used_bytes: 0,
        uptime_secs: 0,
        guest_ips: Vec::new(),
    };
    Ok(Some((view, msg)))
}

fn extract_host(endpoint: &str) -> String {
    let stripped = endpoint
        .trim_start_matches("https://")
        .trim_start_matches("http://");
    let authority = stripped.split('/').next().unwrap_or("");
    if let Some(rest) = authority.strip_prefix('[') {
        return rest.split(']').next().unwrap_or("").to_string();
    }
    authority.split(':').next().unwrap_or("").to_string()
}

/// Migrate a VM (offline disk+config transfer via SSH/SCP, or QMP live TCP migration if online=true).
pub async fn migrate_vm_to_peer(vmid: u32, target_node: &str, online: bool) -> Result<String, String> {
    let state = load_cluster().ok_or_else(|| "Cluster not configured".to_string())?;
    let peer = state
        .nodes
        .iter()
        .find(|n| n.name == target_node)
        .ok_or_else(|| format!("Peer node '{target_node}' not found in cluster"))?;
    let host = extract_host(&peer.endpoint);
    let local_host = fs::read_to_string("/etc/hostname")
        .map(|s| s.trim().to_string())
        .unwrap_or_else(|_| "cerove".into());
    if host.is_empty() || peer.name == local_host || is_loopback_host(&host) {
        return Err(format!("Refusing VM migration to local/loopback endpoint '{host}': sync cluster or fix node endpoint first"));
    }

    let cfg = vm_config_path(vmid);
    let vm_cfg = crate::kvm::get_vm_config(vmid).ok();
    let vm_storage = vm_cfg
        .as_ref()
        .map(|c| c.storage.clone())
        .unwrap_or_else(|| "local".into());
    let disk = crate::kvm::vm_disk_path_for(vmid, &vm_storage);
    let primary_vol_uri = vm_cfg
        .as_ref()
        .map(|c| c.volume_uri.trim().to_string())
        .unwrap_or_default();
    let primary_is_rbd = primary_vol_uri.starts_with("rbd:");
    let primary_has_block = !primary_vol_uri.is_empty() && !primary_is_rbd;
    let primary_shared = primary_is_rbd
        || crate::storage_pools::is_shared_storage(&vm_storage)
        || crate::storage_pools::is_shared_volume_path(&disk.to_string_lossy());
    if !cfg.exists() || (!primary_is_rbd && !primary_has_block && !disk.exists())
        || (primary_has_block && !Path::new(&primary_vol_uri).exists())
    {
        return Err(format!("VM {vmid} files not found"));
    }

    // Build list of disks (primary + extra disks) with shared-storage flags & QEMU drive IDs
    let primary_drive_id = match vm_cfg.as_ref().map(|c| c.disk_bus.as_str()).unwrap_or("virtio") {
        "scsi" => "drive-scsi0",
        "sata" => "drive-sata0",
        _ => "drive-virtio0",
    }
    .to_string();
    let mut disk_transfers: Vec<(std::path::PathBuf, String, bool, String)> = Vec::new();
    if !primary_is_rbd {
        let src_p = if primary_has_block {
            std::path::PathBuf::from(&primary_vol_uri)
        } else {
            disk.clone()
        };
        let dst_p = src_p.to_string_lossy().to_string();
        disk_transfers.push((src_p, dst_p, primary_shared, primary_drive_id));
    }
    if let Some(ref c) = vm_cfg {
        for (idx, _) in c.extra_disks.iter().enumerate() {
            let (st, _) = crate::kvm::extra_disk_storage_and_bus(c, idx);
            let vol = c.extra_disk_meta.get(idx).map(|m| m.volume_uri.trim()).unwrap_or("");
            let p = if !vol.is_empty() && !vol.starts_with("rbd:") {
                std::path::PathBuf::from(vol)
            } else {
                crate::kvm::vm_extra_disk_path_for(vmid, idx + 1, &st)
            };
            if p.exists() {
                let ps = p.to_string_lossy().to_string();
                let is_sh = crate::storage_pools::is_shared_storage(&st)
                    || crate::storage_pools::is_shared_volume_path(&ps);
                disk_transfers.push((p, ps, is_sh, format!("drive-extra{}", idx + 1)));
            }
        }
    }

    if online {
        if let Some(ref c) = vm_cfg {
            if !c.pci_devices.is_empty() || !c.usb_devices.is_empty() || !c.virtiofs_shares.is_empty() {
                return Err(format!(
                    "Online migration of VM {vmid} blocked: detach host PCI/USB/virtiofs devices or use offline migration"
                ));
            }
        }
    }

    if !online && list_vms().unwrap_or_default().iter().any(|v| v.config.id == vmid && v.status == "running") {
        return Err(format!("Stop VM {vmid} before offline migration or enable Online migration"));
    }

    if disk_transfers.iter().any(|(_, _, sh, _)| *sh) {
        let _ = tokio::process::Command::new("ssh")
            .args([
                "-o", "BatchMode=yes",
                "-o", "ConnectTimeout=5",
                "-o", cluster_ssh_strict(&host), "-o", cluster_ssh_kh(&host),
                &format!("root@{host}"),
                "cero storage sync-mounts >/dev/null 2>&1 || true",
            ])
            .status()
            .await;
        for (_, dst_p, is_shared, _) in &disk_transfers {
            if !*is_shared {
                continue;
            }
            let esc = dst_p.replace('\'', "'\\''");
            let ok = tokio::process::Command::new("ssh")
                .args([
                    "-o", "BatchMode=yes",
                    "-o", "ConnectTimeout=5",
                    "-o", cluster_ssh_strict(&host), "-o", cluster_ssh_kh(&host),
                    &format!("root@{host}"),
                    &format!("test -f '{esc}'"),
                ])
                .status()
                .await
                .map(|s| s.success())
                .unwrap_or(false);
            if !ok {
                return Err(format!("Shared disk {dst_p} is not mounted/accessible on {target_node}; sync storage pools first"));
            }
        }
    }

    let scp_cfg = tokio::process::Command::new("scp")
        .args([
            "-o", "BatchMode=yes",
            "-o", "ConnectTimeout=5",
            "-o", cluster_ssh_strict(&host), "-o", cluster_ssh_kh(&host),
            &cfg.to_string_lossy(),
            &format!("root@{host}:/var/lib/cero-ve/vms/{vmid}.json"),
        ])
        .output()
        .await
        .map_err(|e| format!("scp config failed: {e}"))?;
    if !scp_cfg.status.success() {
        return Err(format!(
            "SSH key-based access to root@{host} required: {}",
            String::from_utf8_lossy(&scp_cfg.stderr).trim()
        ));
    }

    // Copy OVMF efivars, TPM2 state, and snapshot metadata if present
    let efivars_q = crate::kvm::vm_efivars_path(vmid);
    let efivars_raw = crate::kvm::vm_efivars_legacy_path(vmid);
    let efivars = if efivars_q.exists() { Some(efivars_q.clone()) } else if efivars_raw.exists() { Some(efivars_raw.clone()) } else { None };
    if let Some(ref efi_src) = efivars {
        let fname = efi_src.file_name().and_then(|n| n.to_str()).unwrap_or("efivars.qcow2");
        let _ = tokio::process::Command::new("scp")
            .args([
                "-o", "BatchMode=yes",
                "-o", "ConnectTimeout=5",
                "-o", cluster_ssh_strict(&host), "-o", cluster_ssh_kh(&host),
                &efi_src.to_string_lossy(),
                &format!("root@{host}:/var/lib/cero-ve/vms/{fname}"),
            ])
            .status()
            .await;
    }
    let snaps_meta = Path::new(DATA_ROOT).join("vms").join(format!("{vmid}.snaps.json"));
    if snaps_meta.exists() {
        let _ = tokio::process::Command::new("scp")
            .args([
                "-o", "BatchMode=yes",
                "-o", "ConnectTimeout=5",
                "-o", cluster_ssh_strict(&host), "-o", cluster_ssh_kh(&host),
                &snaps_meta.to_string_lossy(),
                &format!("root@{host}:/var/lib/cero-ve/vms/{vmid}.snaps.json"),
            ])
            .status()
            .await;
    }
    let tpm_dir = Path::new(DATA_ROOT).join("tpm").join(format!("vm-{vmid}"));
    if tpm_dir.exists() {
        let _ = tokio::process::Command::new("rsync")
            .args([
                "-a",
                "-e", &format!("ssh {}", cluster_ssh_opts_str(&host)),
                &format!("{}/", tpm_dir.to_string_lossy()),
                &format!("root@{host}:/var/lib/cero-ve/tpm/vm-{vmid}/"),
            ])
            .status()
            .await;
    }

    let mig_port: u16 = 49152 + ((vmid % 1000) as u16);
    let nbd_port: u16 = 50152 + ((vmid % 1000) as u16);
    if online {
        // Prepare empty sparse qcow2 skeletons for non-shared disks, then live-mirror over QMP NBD + RAM migrate
        let mut created_remote_disks: Vec<String> = Vec::new();
        let mut local_drive_ids: Vec<String> = Vec::new();
        let fallback_gb = vm_cfg.as_ref().map(|c| c.disk_gb).unwrap_or(20).max(1);
        for (src_p, dst_p, is_shared, drv_id) in &disk_transfers {
            if *is_shared {
                continue;
            }
            local_drive_ids.push(drv_id.clone());
            let parent = Path::new(dst_p).parent().map(|p| p.to_string_lossy().to_string()).unwrap_or_else(|| "/var/lib/cero-ve/images".into());
            let virt_size = std::process::Command::new("qemu-img")
                .args(["info", "--output=json", &src_p.to_string_lossy()])
                .output()
                .ok()
                .and_then(|o| serde_json::from_slice::<serde_json::Value>(&o.stdout).ok())
                .and_then(|v| v.get("virtual-size").and_then(|x| x.as_u64()))
                .unwrap_or_else(|| (fallback_gb as u64) * 1024 * 1024 * 1024);
            let esc_parent = parent.replace('\'', "'\\''");
            let esc_dst = dst_p.replace('\'', "'\\''");
            let prep = tokio::process::Command::new("ssh")
                .args([
                    "-o", "BatchMode=yes",
                    "-o", "ConnectTimeout=5",
                    "-o", cluster_ssh_strict(&host), "-o", cluster_ssh_kh(&host),
                    &format!("root@{host}"),
                    &format!("mkdir -p '{esc_parent}' && qemu-img create -f qcow2 '{esc_dst}' {virt_size}"),
                ])
                .output()
                .await
                .map_err(|e| format!("Remote disk skeleton create failed: {e}"))?;
            if !prep.status.success() {
                cleanup_remote_vm_migration(&host, vmid, &created_remote_disks).await;
                return Err(format!("Remote disk prepare failed: {}", String::from_utf8_lossy(&prep.stderr).trim()));
            }
            created_remote_disks.push(dst_p.clone());
        }
        let has_local_blk = !local_drive_ids.is_empty();
        let dc_opts = crate::system::get_datacenter_options();
        let secure_mig = dc_opts.migration_type != "insecure";
        let mut mig_host = host.clone();
        if !dc_opts.migration_network.trim().is_empty() {
            if let Ok(ip_out) = tokio::process::Command::new("ssh")
                .args([
                    "-o", "BatchMode=yes",
                    "-o", "ConnectTimeout=5",
                    "-o", cluster_ssh_strict(&host), "-o", cluster_ssh_kh(&host),
                    &format!("root@{host}"),
                    "ip -4 -o addr show scope global | awk '{print $4}'",
                ])
                .output()
                .await
            {
                for tok in String::from_utf8_lossy(&ip_out.stdout).lines() {
                    let candidate = tok.trim();
                    if crate::sdn::ip_matches_cidr(candidate, dc_opts.migration_network.trim()) {
                        if let Some(ip_only) = candidate.split('/').next() {
                            mig_host = ip_only.trim().to_string();
                            break;
                        }
                    }
                }
            }
        }
        let grab_free_port = |fallback: u16| {
            std::net::TcpListener::bind("127.0.0.1:0")
                .ok()
                .and_then(|l| l.local_addr().ok())
                .map(|a| a.port())
                .unwrap_or(fallback)
        };
        let local_mig_port = grab_free_port(49152 + (((vmid + 500) % 1000) as u16));
        let local_nbd_port = grab_free_port(50152 + (((vmid + 500) % 1000) as u16));
        #[cfg_attr(not(unix), allow(unused_variables))]
        let (tunnel_child, qmp_uri) = if secure_mig || has_local_blk {
            let mut ssh_args = vec![
                "-o".to_string(), "BatchMode=yes".into(),
                "-o".into(), "ExitOnForwardFailure=yes".into(),
                "-o".into(), "ConnectTimeout=5".into(),
                "-o".into(), cluster_ssh_strict(&host).into(), "-o".into(), cluster_ssh_kh(&host).into(),
                "-N".into(),
            ];
            if secure_mig {
                ssh_args.push("-L".into());
                ssh_args.push(format!("127.0.0.1:{local_mig_port}:127.0.0.1:{mig_port}"));
            }
            if has_local_blk {
                ssh_args.push("-L".into());
                ssh_args.push(format!("127.0.0.1:{local_nbd_port}:127.0.0.1:{nbd_port}"));
            }
            ssh_args.push(format!("root@{mig_host}"));
            let child = tokio::process::Command::new("ssh")
                .args(&ssh_args)
                .spawn()
                .map_err(|e| format!("Migration SSH tunnel failed: {e}"))?;
            tokio::time::sleep(std::time::Duration::from_millis(350)).await;
            let uri = if secure_mig {
                format!("tcp:127.0.0.1:{local_mig_port}")
            } else {
                format!("tcp:{mig_host}:{mig_port}")
            };
            (Some(child), uri)
        } else {
            (None, format!("tcp:{mig_host}:{mig_port}"))
        };
        let inc = tokio::process::Command::new("ssh")
            .args([
                "-o", "BatchMode=yes",
                "-o", "ConnectTimeout=5",
                "-o", cluster_ssh_strict(&host), "-o", cluster_ssh_kh(&host),
                &format!("root@{host}"),
                &format!("cero vm start-incoming {vmid} {mig_port}"),
            ])
            .output()
            .await
            .map_err(|e| format!("ssh start-incoming failed: {e}"))?;
        if !inc.status.success() {
            if let Some(mut tc) = tunnel_child {
                let _ = tc.kill().await;
            }
            cleanup_remote_vm_migration(&host, vmid, &created_remote_disks).await;
            return Err(format!("Remote incoming start failed: {}", String::from_utf8_lossy(&inc.stderr).trim()));
        }
        #[cfg(not(unix))]
        {
            if let Some(mut tc) = tunnel_child {
                let _ = tc.kill().await;
            }
            cleanup_remote_vm_migration(&host, vmid, &created_remote_disks).await;
            return Err(format!("Live migration of VM {vmid} requires Linux"));
        }
        #[cfg(unix)]
        {
        if has_local_blk {
            let nbd_out = tokio::process::Command::new("ssh")
                .args([
                    "-o", "BatchMode=yes",
                    "-o", "ConnectTimeout=5",
                    "-o", cluster_ssh_strict(&host), "-o", cluster_ssh_kh(&host),
                    &format!("root@{host}"),
                    &format!("cero vm nbd-export {vmid} {nbd_port} {}", local_drive_ids.join(" ")),
                ])
                .output()
                .await
                .map_err(|e| format!("ssh nbd-export failed: {e}"))?;
            if !nbd_out.status.success() {
                if let Some(mut tc) = tunnel_child {
                    let _ = tc.kill().await;
                }
                cleanup_remote_vm_migration(&host, vmid, &created_remote_disks).await;
                return Err(format!("Remote NBD export failed: {}", String::from_utf8_lossy(&nbd_out.stderr).trim()));
            }
        }
        let mut reader = match crate::kvm::qmp_connect_handshake(vmid).await {
            Ok(r) => r,
            Err(e) => {
                if let Some(mut tc) = tunnel_child {
                    let _ = tc.kill().await;
                }
                cleanup_remote_vm_migration(&host, vmid, &created_remote_disks).await;
                return Err(format!("VM {vmid} QMP unavailable for live migration: {e}"));
            }
        };
        if has_local_blk {
            for drv in &local_drive_ids {
                let mirror_cmd = format!(
                    "{{\"execute\":\"drive-mirror\",\"arguments\":{{\"device\":\"{drv}\",\"target\":\"nbd:127.0.0.1:{local_nbd_port}:exportname={drv}\",\"sync\":\"full\",\"format\":\"raw\",\"mode\":\"existing\"}}}}\n"
                );
                if reader.get_mut().write_all(mirror_cmd.as_bytes()).await.is_err()
                    || crate::kvm::qmp_read_reply(&mut reader, std::time::Duration::from_secs(5)).await.is_err()
                {
                    if let Some(mut tc) = tunnel_child {
                        let _ = tc.kill().await;
                    }
                    cleanup_remote_vm_migration(&host, vmid, &created_remote_disks).await;
                    return Err(format!("QMP drive-mirror failed for {drv}"));
                }
            }
            let mut mirror_ready = false;
            for _ in 0..600 {
                tokio::time::sleep(std::time::Duration::from_millis(500)).await;
                if reader.get_mut().write_all(b"{\"execute\":\"query-block-jobs\"}\n").await.is_err() {
                    break;
                }
                if let Ok(jobs_val) = crate::kvm::qmp_read_reply(&mut reader, std::time::Duration::from_secs(3)).await {
                    let jobs = jobs_val.as_array().cloned().unwrap_or_default();
                    let all_ready = local_drive_ids.iter().all(|drv| {
                        jobs.iter().any(|j| {
                            j.get("device").and_then(|d| d.as_str()) == Some(drv.as_str())
                                && j.get("ready").and_then(|r| r.as_bool()) == Some(true)
                        })
                    });
                    if all_ready {
                        mirror_ready = true;
                        break;
                    }
                }
            }
            if !mirror_ready {
                for drv in &local_drive_ids {
                    let _ = reader.get_mut().write_all(format!("{{\"execute\":\"block-job-cancel\",\"arguments\":{{\"device\":\"{drv}\"}}}}\n").as_bytes()).await;
                }
                if let Some(mut tc) = tunnel_child {
                    let _ = tc.kill().await;
                }
                cleanup_remote_vm_migration(&host, vmid, &created_remote_disks).await;
                return Err("Storage drive-mirror timed out before reaching ready state".into());
            }
        }
        let cmd = format!("{{\"execute\":\"migrate\",\"arguments\":{{\"uri\":\"{qmp_uri}\"}}}}\n");
        let _ = reader.get_mut().write_all(cmd.as_bytes()).await;
        let _ = reader.get_mut().flush().await;
        let _ = crate::kvm::qmp_read_reply(&mut reader, std::time::Duration::from_secs(3)).await;
        let mut done = false;
        let mut qmp_err: Option<String> = None;
        for _ in 0..600 {
            tokio::time::sleep(std::time::Duration::from_millis(500)).await;
            if reader.get_mut().write_all(b"{\"execute\":\"query-migrate\"}\n").await.is_err() {
                break;
            }
            if let Ok(rep) = crate::kvm::qmp_read_reply(&mut reader, std::time::Duration::from_secs(2)).await {
                let st = rep.get("status").and_then(|s| s.as_str()).unwrap_or("");
                if st == "completed" {
                    done = true;
                    break;
                }
                if st == "failed" || st == "cancelled" {
                    qmp_err = Some(format!("Live migration failed on QMP: {rep}"));
                    break;
                }
            }
        }
        let mut blk_complete_err: Option<String> = None;
        if has_local_blk {
            for drv in &local_drive_ids {
                let job_cmd = if done {
                    format!("{{\"execute\":\"block-job-complete\",\"arguments\":{{\"device\":\"{drv}\"}}}}\n")
                } else {
                    format!("{{\"execute\":\"block-job-cancel\",\"arguments\":{{\"device\":\"{drv}\"}}}}\n")
                };
                let _ = reader.get_mut().write_all(job_cmd.as_bytes()).await;
                if let Ok(rep) = crate::kvm::qmp_read_reply(&mut reader, std::time::Duration::from_secs(5)).await {
                    if done && rep.get("error").is_some() {
                        blk_complete_err = Some(format!("block-job-complete failed for '{drv}': {rep}"));
                    }
                } else if done {
                    blk_complete_err = Some(format!("block-job-complete timed out for '{drv}'"));
                }
            }
            let _ = tokio::process::Command::new("ssh")
                .args([
                    "-o", "BatchMode=yes",
                    "-o", "ConnectTimeout=5",
                    "-o", cluster_ssh_strict(&host), "-o", cluster_ssh_kh(&host),
                    &format!("root@{host}"),
                    &format!("cero vm nbd-stop {vmid} >/dev/null 2>&1 || true"),
                ])
                .status()
                .await;
        }
        if let Some(mut tc) = tunnel_child {
            let _ = tc.kill().await;
        }
        if !done || blk_complete_err.is_some() {
            if !done {
                cleanup_remote_vm_migration(&host, vmid, &created_remote_disks).await;
            }
            return Err(blk_complete_err.or(qmp_err).unwrap_or_else(|| "Live migration timed out before QMP completion (source VM preserved)".into()));
        }
        let _ = crate::kvm::stop_vm(vmid, true);
        let _ = fs::remove_file(&cfg);
        let _ = fs::remove_file(&efivars_q);
        let _ = fs::remove_file(&efivars_raw);
        let _ = fs::remove_file(&snaps_meta);
        let _ = fs::remove_dir_all(&tpm_dir);
        for (src_p, _, is_shared, _) in &disk_transfers {
            if !*is_shared {
                let s_str = src_p.to_string_lossy();
                if s_str.starts_with("rbd:") || s_str.starts_with("/dev/") {
                    eprintln!("cero-ve migrate: skipping file unlink for block volume '{s_str}' (remove manually if needed)");
                } else {
                    let _ = fs::remove_file(src_p);
                }
            }
        }
        let mut ha_list = list_ha_resources();
        if let Some(ent) = ha_list.iter_mut().find(|r| r.vmid == vmid && r.resource_type == "vm") {
            ent.owner_node = target_node.to_string();
            let _ = write_ha_atomic(&ha_path(), &serde_json::to_string_pretty(&ha_list).unwrap_or_default());
            push_ha_state_to_alive_peers(&state.nodes, &local_host, &[]).await;
        }
        return Ok(format!("Live migration completed to {target_node} ({host}:{mig_port})"));
        }
    }

    if list_vms().unwrap_or_default().iter().any(|v| v.config.id == vmid && v.status == "running") {
        return Err(format!("Stop VM {vmid} before offline migration or enable Online migration"));
    }
    let mut offline_dst_disks: Vec<String> = Vec::new();
    for (src_p, dst_p, is_shared, _) in &disk_transfers {
        if *is_shared {
            continue;
        }
        if dst_p.starts_with("/dev/zvol/") {
            let ds = dst_p.trim_start_matches("/dev/zvol/");
            let snap = format!("{ds}@ceromig");
            let snap_out = tokio::process::Command::new("zfs")
                .args(["snapshot", &snap])
                .output()
                .await
                .map_err(|e| format!("zfs snapshot failed: {e}"))?;
            if !snap_out.status.success() {
                cleanup_remote_vm_migration(&host, vmid, &offline_dst_disks).await;
                return Err(format!("zfs snapshot failed ({snap}): {}", String::from_utf8_lossy(&snap_out.stderr).trim()));
            }
            let send_cmd = format!(
                "zfs send '{}' | ssh {} root@{host} zfs recv -F '{}'",
                snap.replace('\'', "'\\''"),
                cluster_ssh_opts_str(&host),
                ds.replace('\'', "'\\''")
            );
            let out = tokio::process::Command::new("bash")
                .args(["-o", "pipefail", "-c", &send_cmd])
                .output()
                .await;
            let _ = tokio::process::Command::new("zfs").args(["destroy", &snap]).status().await;
            let out = match out {
                Ok(o) => o,
                Err(e) => {
                    cleanup_remote_vm_migration(&host, vmid, &offline_dst_disks).await;
                    return Err(format!("zfs send failed: {e}"));
                }
            };
            if !out.status.success() {
                cleanup_remote_vm_migration(&host, vmid, &offline_dst_disks).await;
                return Err(format!("zfs send failed ({ds}): {}", String::from_utf8_lossy(&out.stderr).trim()));
            }
            continue;
        } else if !src_p.is_file() && dst_p.starts_with("/dev/") {
            let sz_out = match tokio::process::Command::new("blockdev")
                .args(["--getsize64", &src_p.to_string_lossy()])
                .output()
                .await
            {
                Ok(o) => o,
                Err(e) => {
                    cleanup_remote_vm_migration(&host, vmid, &offline_dst_disks).await;
                    return Err(format!("blockdev failed: {e}"));
                }
            };
            if !sz_out.status.success() {
                cleanup_remote_vm_migration(&host, vmid, &offline_dst_disks).await;
                return Err(format!("Source block device {} is invalid or unreadable", src_p.display()));
            }
            let esc_dst = dst_p.replace('\'', "'\\''");
            let target_blk = tokio::process::Command::new("ssh")
                .args([
                    "-o", "BatchMode=yes",
                    "-o", "ConnectTimeout=5",
                    "-o", cluster_ssh_strict(&host), "-o", cluster_ssh_kh(&host),
                    &format!("root@{host}"),
                    &format!("test -b '{esc_dst}'"),
                ])
                .status()
                .await
                .map(|s| s.success())
                .unwrap_or(false);
            if !target_blk {
                cleanup_remote_vm_migration(&host, vmid, &offline_dst_disks).await;
                return Err(format!("Target block device {dst_p} does not exist on {target_node}; create target LV/volume first"));
            }
            let sh_cmd = format!(
                "dd if='{}' bs=4M status=none | gzip -1 | ssh {} root@{host} \"gzip -dc | dd of='{}' bs=4M conv=sparse status=none\"",
                src_p.display(), cluster_ssh_opts_str(&host), esc_dst
            );
            let out = match tokio::process::Command::new("bash")
                .args(["-o", "pipefail", "-c", &sh_cmd])
                .output()
                .await
            {
                Ok(o) => o,
                Err(e) => {
                    cleanup_remote_vm_migration(&host, vmid, &offline_dst_disks).await;
                    return Err(format!("block transfer failed: {e}"));
                }
            };
            if !out.status.success() {
                cleanup_remote_vm_migration(&host, vmid, &offline_dst_disks).await;
                return Err(format!("block transfer failed ({dst_p}): {}", String::from_utf8_lossy(&out.stderr).trim()));
            }
            continue;
        }
        let parent = Path::new(dst_p).parent().map(|p| p.to_string_lossy().to_string()).unwrap_or_else(|| "/var/lib/cero-ve/images".into());
        let _ = tokio::process::Command::new("ssh")
            .args([
                "-o", "BatchMode=yes",
                "-o", cluster_ssh_strict(&host), "-o", cluster_ssh_kh(&host),
                &format!("root@{host}"),
                &format!("mkdir -p '{}'", parent.replace('\'', "'\\''")),
            ])
            .status()
            .await;
        let scp_disk = match tokio::process::Command::new("scp")
            .args([
                "-o", "BatchMode=yes",
                "-o", "ConnectTimeout=5",
                "-o", cluster_ssh_strict(&host), "-o", cluster_ssh_kh(&host),
                &src_p.to_string_lossy(),
                &format!("root@{host}:{dst_p}"),
            ])
            .output()
            .await
        {
            Ok(o) => o,
            Err(e) => {
                cleanup_remote_vm_migration(&host, vmid, &offline_dst_disks).await;
                return Err(format!("scp disk failed: {e}"));
            }
        };
        if !scp_disk.status.success() {
            cleanup_remote_vm_migration(&host, vmid, &offline_dst_disks).await;
            return Err(format!("scp disk failed ({}): {}", src_p.display(), String::from_utf8_lossy(&scp_disk.stderr).trim()));
        }
        offline_dst_disks.push(dst_p.clone());
    }
    let _ = fs::remove_file(&cfg);
    let _ = fs::remove_file(&efivars_q);
    let _ = fs::remove_file(&efivars_raw);
    let _ = fs::remove_file(&snaps_meta);
    let _ = fs::remove_dir_all(&tpm_dir);
    for (src_p, dst_p, is_shared, _) in &disk_transfers {
        if !*is_shared {
            if dst_p.starts_with("/dev/zvol/") {
                let ds = dst_p.trim_start_matches("/dev/zvol/");
                let _ = tokio::process::Command::new("zfs").args(["destroy", "-r", ds]).status().await;
            } else if src_p.is_file() {
                let _ = fs::remove_file(src_p);
            }
        }
    }
    let mut ha_list = list_ha_resources();
    if let Some(ent) = ha_list.iter_mut().find(|r| r.vmid == vmid && r.resource_type == "vm") {
        ent.owner_node = target_node.to_string();
        let _ = write_ha_atomic(&ha_path(), &serde_json::to_string_pretty(&ha_list).unwrap_or_default());
        push_ha_state_to_alive_peers(&state.nodes, &local_host, &[]).await;
    }
    let disk_cnt = if primary_is_rbd { disk_transfers.len() + 1 } else { disk_transfers.len() };
    Ok(format!("VM {vmid} migrated ({disk_cnt} disk(s)) to {target_node} ({host})"))
}

async fn cleanup_remote_vm_migration(host: &str, vmid: u32, remote_disks: &[String]) {
    let mut rm_parts = vec![
        format!("'/var/lib/cero-ve/vms/{vmid}.json'"),
        format!("'/var/lib/cero-ve/vms/vm-{vmid}-efivars.qcow2'"),
        format!("'/var/lib/cero-ve/vms/{vmid}.snaps.json'"),
    ];
    for p in remote_disks {
        rm_parts.push(format!("'{}'", p.replace('\'', "'\\''")));
    }
    let _ = tokio::process::Command::new("ssh")
        .args([
            "-o", "BatchMode=yes",
            "-o", "ConnectTimeout=5",
            "-o", cluster_ssh_strict(&host), "-o", cluster_ssh_kh(&host),
            &format!("root@{host}"),
            &format!(
                "cero vm stop {vmid} >/dev/null 2>&1 || true; rm -f {} && rm -rf '/var/lib/cero-ve/tpm/vm-{vmid}'",
                rm_parts.join(" ")
            ),
        ])
        .status()
        .await;
}

struct SyncLockGuard(std::path::PathBuf);

impl SyncLockGuard {
    fn acquire(path: &Path) -> Result<Self, String> {
        if let Some(parent) = path.parent() {
            let _ = fs::create_dir_all(parent);
        }
        if let Ok(meta) = fs::metadata(path) {
            let owner_dead = fs::read_to_string(path)
                .ok()
                .and_then(|s| s.trim().parse::<u32>().ok())
                .map(|pid| !Path::new(&format!("/proc/{pid}")).exists())
                .unwrap_or(false);
            let stale = owner_dead
                || meta.modified()
                    .ok()
                    .and_then(|m| m.elapsed().ok())
                    .map(|d| d.as_secs() > 120)
                    .unwrap_or(false);
            if stale {
                let _ = fs::remove_file(path);
            }
        }
        use std::io::Write;
        let mut f = fs::OpenOptions::new()
            .create_new(true)
            .write(true)
            .open(path)
            .map_err(|_| "Cluster sync already in progress".to_string())?;
        let _ = write!(f, "{}", std::process::id());
        Ok(Self(path.to_path_buf()))
    }
}

impl Drop for SyncLockGuard {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.0);
    }
}

fn atomic_write_file(path: &Path, contents: &[u8]) -> Result<(), String> {
    if let Some(parent) = path.parent() {
        let _ = fs::create_dir_all(parent);
    }
    let tmp = path.with_extension(format!("cero-tmp.{}", std::process::id()));
    fs::write(&tmp, contents).map_err(|e| format!("write temp {}: {e}", tmp.display()))?;
    fs::rename(&tmp, path).map_err(|e| {
        let _ = fs::remove_file(&tmp);
        format!("rename {} -> {}: {e}", tmp.display(), path.display())
    })
}

pub fn should_push_cluster_version(local_ver: u64, peer_ver: u64) -> bool {
    local_ver >= peer_ver
}

pub async fn sync_cluster_configs() -> Result<usize, String> {
    let _lock = SyncLockGuard::acquire(Path::new("/run/cero-ve/cluster-sync.lock"))?;
    let mut state = load_cluster().ok_or_else(|| "Cluster not configured".to_string())?;
    let local_host = fs::read_to_string("/etc/hostname")
        .map(|s| s.trim().to_string())
        .unwrap_or_else(|_| "cerove".into());
    let is_primary = state
        .nodes
        .iter()
        .find(|n| n.name == local_host)
        .map(|n| n.role == "primary")
        .unwrap_or(false);
    if !is_primary {
        return Ok(0);
    }
    ensure_cluster_write_quorum()?;
    let _ = tokio::task::spawn_blocking(crate::storage_pools::ensure_remote_pools_mounted).await;
    let peer_hosts: Vec<String> = state
        .nodes
        .iter()
        .filter(|n| n.role != "primary")
        .map(|n| extract_host(&n.endpoint))
        .filter(|h| !is_loopback_host(h))
        .collect();
    if let Some(prim) = state.nodes.iter_mut().find(|n| n.role == "primary") {
        if is_loopback_host(&extract_host(&prim.endpoint)) {
            let fixed = detect_primary_endpoint(None, &peer_hosts);
            if !is_loopback_host(&extract_host(&fixed)) {
                prim.endpoint = fixed;
                let _ = save_cluster(&state);
            }
        }
    }

    // Reconcile per-node live guest IDs so deleted VMs/CTs are pruned automatically
    let active_nodes: std::collections::HashSet<String> = state.nodes.iter().map(|n| n.name.clone()).collect();
    let by_node_path = Path::new(DATA_ROOT).join("cluster-guests-by-node.json");
    let mut by_node: std::collections::HashMap<String, Vec<u32>> = fs::read_to_string(&by_node_path)
        .ok()
        .and_then(|s| serde_json::from_str(&s).ok())
        .unwrap_or_default();
    by_node.retain(|node, _| active_nodes.contains(node));

    let mut local_ids: Vec<u32> = list_vms().unwrap_or_default().into_iter().map(|v| v.config.id).collect();
    if let Ok(cts) = crate::lxc::list_containers() {
        local_ids.extend(cts.into_iter().map(|c| c.ctid));
    }
    local_ids.sort_unstable();
    local_ids.dedup();
    by_node.insert(local_host.clone(), local_ids);

    // Seed pinned SSH host keys and refresh TLS SPKI pins over SSH before syncing cluster.json.
    let _ = seed_cluster_known_hosts(&state, &local_host);
    let mut pins_changed = false;
    if let Some(local_pin) = local_tls_spki_pin() {
        if let Some(me) = state.nodes.iter_mut().find(|n| n.name == local_host) {
            if me.tls_pin != local_pin {
                me.tls_pin = local_pin;
                pins_changed = true;
            }
        }
    }
    for node in state.nodes.iter_mut().filter(|n| n.role != "primary") {
        let host = extract_host(&node.endpoint);
        if is_loopback_host(&host) {
            continue;
        }
        if let Ok(out) = tokio::process::Command::new("ssh")
            .args([
                "-o", "BatchMode=yes",
                "-o", "ConnectTimeout=5",
                "-o", cluster_ssh_strict(&host),
                "-o", cluster_ssh_kh(&host),
                &format!("root@{host}"),
                "openssl x509 -in /etc/cero-ve/tls/cert.pem -pubkey -noout 2>/dev/null | openssl pkey -pubin -outform der 2>/dev/null | openssl dgst -sha256 -binary | openssl base64 -A",
            ])
            .output()
            .await
        {
            if out.status.success() {
                let candidate = format!("sha256//{}", String::from_utf8_lossy(&out.stdout).trim());
                if validate_tls_pin(&candidate) && node.tls_pin != candidate {
                    node.tls_pin = candidate;
                    pins_changed = true;
                }
            }
        }
    }
    if pins_changed {
        let _ = save_cluster(&state);
    }
    let _ = seed_cluster_known_hosts(&state, &local_host);

    let ctok = state.join_token.clone();
    for node in state.nodes.iter().filter(|n| n.role != "primary") {
        if let (Some(vm_val), Some(ct_val)) = (
            peer_http_get(&node.endpoint, pin_opt(&node.tls_pin), "/api/v1/vms", None, None, Some(&ctok)).await,
            peer_http_get(&node.endpoint, pin_opt(&node.tls_pin), "/api/v1/containers", None, None, Some(&ctok)).await,
        ) {
            let mut ids: Vec<u32> = vm_val
                .get("data")
                .and_then(|d| d.as_array())
                .map(|arr| {
                    arr.iter()
                        .filter_map(|v| v.get("config").and_then(|c| c.get("id")).and_then(|x| x.as_u64()).map(|n| n as u32))
                        .collect()
                })
                .unwrap_or_default();
            if let Some(arr) = ct_val.get("data").and_then(|d| d.as_array()) {
                ids.extend(arr.iter().filter_map(|c| c.get("ctid").and_then(|x| x.as_u64()).map(|n| n as u32)));
            }
            ids.sort_unstable();
            ids.dedup();
            by_node.insert(node.name.clone(), ids);
        }
    }
    let _ = atomic_write_file(&by_node_path, serde_json::to_string(&by_node).unwrap_or_default().as_bytes());

    let mut guest_ids: Vec<u32> = by_node.values().flatten().copied().collect();
    guest_ids.sort_unstable();
    guest_ids.dedup();
    let _ = atomic_write_file(Path::new("/var/lib/cero-ve/cluster-guests.json"), serde_json::to_string(&guest_ids).unwrap_or_default().as_bytes());

    let prev_ver: u64 = fs::read_to_string("/etc/cero-ve/cluster.version")
        .ok()
        .and_then(|s| s.trim().parse().ok())
        .unwrap_or(0);
    let local_ver = prev_ver + 1;
    let _ = atomic_write_file(Path::new("/etc/cero-ve/cluster.version"), local_ver.to_string().as_bytes());

    let sync_files = [
        (crate::auth::MASTER_KEY_FILE, crate::auth::MASTER_KEY_FILE),
        ("/var/lib/cero-ve/cluster.json", "/var/lib/cero-ve/cluster.json"),
        ("/var/lib/cero-ve/cluster-guests.json", "/var/lib/cero-ve/cluster-guests.json"),
        ("/var/lib/cero-ve/cluster-guests-by-node.json", "/var/lib/cero-ve/cluster-guests-by-node.json"),
        ("/var/lib/cero-ve/ha.json", "/var/lib/cero-ve/ha.json"),
        ("/var/lib/cero-ve/ha-groups.json", "/var/lib/cero-ve/ha-groups.json"),
        ("/var/lib/cero-ve/ha-affinity.json", "/var/lib/cero-ve/ha-affinity.json"),
        ("/var/lib/cero-ve/firewall.json", "/var/lib/cero-ve/firewall.json"),
        ("/var/lib/cero-ve/fw-aliases.json", "/var/lib/cero-ve/fw-aliases.json"),
        ("/var/lib/cero-ve/fw-groups.json", "/var/lib/cero-ve/fw-groups.json"),
        ("/var/lib/cero-ve/fw-ipsets.json", "/var/lib/cero-ve/fw-ipsets.json"),
        ("/var/lib/cero-ve/fw-options.json", "/var/lib/cero-ve/fw-options.json"),
        ("/var/lib/cero-ve/fw-guest-options.json", "/var/lib/cero-ve/fw-guest-options.json"),
        ("/etc/cero-ve/acl.json", "/etc/cero-ve/acl.json"),
        ("/etc/cero-ve/groups.json", "/etc/cero-ve/groups.json"),
        ("/etc/cero-ve/users.json", "/etc/cero-ve/users.json"),
        ("/etc/cero-ve/realms.json", "/etc/cero-ve/realms.json"),
        ("/etc/cero-ve/sdn.json", "/etc/cero-ve/sdn.json"),
        ("/etc/cero-ve/backup-schedules.json", "/etc/cero-ve/backup-schedules.json"),
        ("/etc/cero-ve/pbs-jobs.json", "/etc/cero-ve/pbs-jobs.json"),
        ("/etc/cero-ve/esxi-sources.json", "/etc/cero-ve/esxi-sources.json"),
        ("/etc/cero-ve/webauthn.json", "/etc/cero-ve/webauthn.json"),
        ("/etc/cero-ve/mappings.json", "/etc/cero-ve/mappings.json"),
        ("/etc/cero-ve/cpu-models.json", "/etc/cero-ve/cpu-models.json"),
        ("/etc/cero-ve/resource-pools.json", "/etc/cero-ve/resource-pools.json"),
        ("/etc/cero-ve/ha-watchdog.json", "/etc/cero-ve/ha-watchdog.json"),
        ("/etc/cero-ve/ha-maintenance.json", "/etc/cero-ve/ha-maintenance.json"),
        (STONITH_FILE, STONITH_FILE),
        ("/etc/cero-ve/qdevice.json", "/etc/cero-ve/qdevice.json"),
        ("/etc/cero-ve/security.json", "/etc/cero-ve/security.json"),
        ("/etc/cero-ve/tokens.json", "/etc/cero-ve/tokens.json"),
        ("/etc/cero-ve/notifications.json", "/etc/cero-ve/notifications.json"),
        ("/etc/cero-ve/waf-config.json", "/etc/cero-ve/waf-config.json"),
        ("/var/lib/cero-ve/waf-temp-bans.json", "/var/lib/cero-ve/waf-temp-bans.json"),
        ("/etc/cero-ve/metric-server.json", "/etc/cero-ve/metric-server.json"),
        ("/etc/cero-ve/replication.json", "/etc/cero-ve/replication.json"),
        ("/var/lib/cero-ve/datacenter.json", "/var/lib/cero-ve/datacenter.json"),
        ("/etc/corosync/corosync.conf", "/etc/corosync/corosync.conf"),
        ("/etc/corosync/authkey", "/etc/corosync/authkey"),
        (CLUSTER_KNOWN_HOSTS, CLUSTER_KNOWN_HOSTS),
    ];
    let version_files = [
        ("/etc/cero-ve/cluster.version", "/etc/cero-ve/cluster.version"),
        (CLUSTER_MANIFEST_FILE, CLUSTER_MANIFEST_FILE),
    ];
    let ha_cfg_dir = ha_config_cache_dir();
    let _ = fs::create_dir_all(&ha_cfg_dir);
    for ha in list_ha_resources().into_iter().filter(|h| h.enabled && h.resource_type == "ct" && !h.ct_name.is_empty()) {
        let dst_ct = ha_cfg_dir.join(format!("ct-{}.conf", ha.vmid));
        if ha.owner_node.is_empty() || ha.owner_node == local_host {
            let src_ct = Path::new("/var/lib/lxc").join(&ha.ct_name).join("config");
            if src_ct.exists() {
                let _ = fs::copy(&src_ct, &dst_ct);
            }
        } else if let Some(owner_peer) = state.nodes.iter().find(|n| n.name == ha.owner_node) {
            let ohost = extract_host(&owner_peer.endpoint);
            if !ohost.is_empty() && !is_loopback_host(&ohost) {
                let _ = tokio::process::Command::new("scp")
                    .args([
                        "-o", "BatchMode=yes",
                        "-o", "ConnectTimeout=5",
                        "-o", cluster_ssh_strict(&ohost), "-o", cluster_ssh_kh(&ohost),
                        &format!("root@{ohost}:/var/lib/lxc/{}/config", ha.ct_name),
                        &dst_ct.to_string_lossy(),
                    ])
                    .status()
                    .await;
            }
        }
    }
    for ha in list_ha_resources().into_iter().filter(|h| h.enabled && h.resource_type == "vm") {
        let dst_cfg = ha_cfg_dir.join(format!("vm-{}.json", ha.vmid));
        let dst_efi = ha_cfg_dir.join(format!("vm-{}-efivars.qcow2", ha.vmid));
        if ha.owner_node.is_empty() || ha.owner_node == local_host {
            let src_cfg = vm_config_path(ha.vmid);
            if src_cfg.exists() {
                let _ = fs::copy(&src_cfg, &dst_cfg);
            }
            let src_efi = crate::kvm::vm_efivars_path(ha.vmid);
            if src_efi.exists() {
                let _ = fs::copy(&src_efi, &dst_efi);
            }
        } else if let Some(owner_peer) = state.nodes.iter().find(|n| n.name == ha.owner_node) {
            let ohost = extract_host(&owner_peer.endpoint);
            if !ohost.is_empty() && !is_loopback_host(&ohost) {
                let _ = tokio::process::Command::new("scp")
                    .args([
                        "-o", "BatchMode=yes",
                        "-o", "ConnectTimeout=5",
                        "-o", cluster_ssh_strict(&ohost), "-o", cluster_ssh_kh(&ohost),
                        &format!("root@{ohost}:/var/lib/cero-ve/vms/{}.json", ha.vmid),
                        &dst_cfg.to_string_lossy(),
                    ])
                    .status()
                    .await;
                let _ = tokio::process::Command::new("scp")
                    .args([
                        "-o", "BatchMode=yes",
                        "-o", "ConnectTimeout=5",
                        "-o", cluster_ssh_strict(&ohost), "-o", cluster_ssh_kh(&ohost),
                        &format!("root@{ohost}:/var/lib/cero-ve/vms/vm-{}-efivars.qcow2", ha.vmid),
                        &dst_efi.to_string_lossy(),
                    ])
                    .status()
                    .await;
            }
        }
    }
    let mut dynamic_sync: Vec<(String, String)> = Vec::new();
    if let Ok(entries) = fs::read_dir("/etc/cero-ve") {
        for entry in entries.flatten() {
            let name = entry.file_name().to_string_lossy().to_string();
            if name.starts_with("cifs-") && name.ends_with(".cred") && entry.path().is_file() {
                let p = entry.path().to_string_lossy().to_string();
                dynamic_sync.push((p.clone(), p));
            }
        }
    }
    if let Ok(entries) = fs::read_dir(&ha_cfg_dir) {
        for entry in entries.flatten() {
            if entry.path().is_file() {
                let name = entry.file_name().to_string_lossy().to_string();
                let src = entry.path().to_string_lossy().to_string();
                dynamic_sync.push((src, format!("/var/lib/cero-ve/ha-configs/{name}")));
            }
        }
    }
    let manifest_refs: Vec<(&str, &str)> = sync_files
        .iter()
        .copied()
        .chain(dynamic_sync.iter().map(|(a, b)| (a.as_str(), b.as_str())))
        .collect();
    let manifest = build_config_manifest(local_ver, &manifest_refs);
    let _ = atomic_write_file(
        Path::new(CLUSTER_MANIFEST_FILE),
        serde_json::to_string_pretty(&manifest).unwrap_or_default().as_bytes(),
    );
    let _has_corosync_sync = Path::new("/etc/corosync/corosync.conf").exists() || Path::new("/etc/corosync/authkey").exists();
    let mut synced = 0usize;
    for node in state.nodes.iter().filter(|n| n.role != "primary") {
        let host = extract_host(&node.endpoint);
        if is_loopback_host(&host) {
            continue;
        }
        let pre = tokio::process::Command::new("ssh")
            .args([
                "-o", "BatchMode=yes",
                "-o", "ConnectTimeout=5",
                "-o", cluster_ssh_strict(&host), "-o", cluster_ssh_kh(&host),
                &format!("root@{host}"),
                "mkdir -p /etc/corosync /etc/cero-ve /var/lib/cero-ve/ha-configs && (cat /etc/cero-ve/cluster.version 2>/dev/null || echo 0)",
            ])
            .output()
            .await;
        if let Ok(po) = pre {
            let peer_ver: u64 = String::from_utf8_lossy(&po.stdout).trim().lines().last().and_then(|s| s.trim().parse().ok()).unwrap_or(0);
            if !should_push_cluster_version(local_ver, peer_ver) {
                continue;
            }
        }
        let mut mv_cmds: Vec<String> = Vec::new();
        let mut coro_check_cmds: Vec<String> = Vec::new();
        let mut all_ok = true;
        let mut any_sent = false;
        for (src, dst) in manifest_refs.iter().copied() {
            if !Path::new(src).exists() {
                continue;
            }
            let tmp_dst = format!("{dst}.cero-tmp");
            let ok = tokio::process::Command::new("scp")
                .args([
                    "-p",
                    "-o", "BatchMode=yes",
                    "-o", "ConnectTimeout=5",
                    "-o", cluster_ssh_strict(&host), "-o", cluster_ssh_kh(&host),
                    src,
                    &format!("root@{host}:{tmp_dst}"),
                ])
                .status()
                .await
                .map(|s| s.success())
                .unwrap_or(false);
            if ok {
                if dst == "/etc/corosync/corosync.conf" || dst == "/etc/corosync/authkey" {
                    // Only restart Corosync when its config or authkey bytes actually changed to avoid quorum flaps.
                    coro_check_cmds.push(format!("if ! cmp -s '{tmp_dst}' '{dst}' 2>/dev/null; then coro_changed=1; fi; mv -f '{tmp_dst}' '{dst}'"));
                } else {
                    mv_cmds.push(format!("mv -f '{tmp_dst}' '{dst}'"));
                }
                any_sent = true;
            } else {
                all_ok = false;
            }
        }
        // Only stamp cluster.version and SHA-256 manifest on peer when every config file transferred and verified cleanly.
        let mut stamp_cmds: Vec<String> = Vec::new();
        if all_ok && any_sent {
            for (src, dst) in version_files {
                if !Path::new(src).exists() {
                    continue;
                }
                let tmp_dst = format!("{dst}.cero-tmp");
                let ok = tokio::process::Command::new("scp")
                    .args([
                        "-p",
                        "-o", "BatchMode=yes",
                        "-o", "ConnectTimeout=5",
                        "-o", cluster_ssh_strict(&host), "-o", cluster_ssh_kh(&host),
                        src,
                        &format!("root@{host}:{tmp_dst}"),
                    ])
                    .status()
                    .await
                    .map(|s| s.success())
                    .unwrap_or(false);
                if ok {
                    stamp_cmds.push(format!("mv -f '{tmp_dst}' '{dst}'"));
                }
            }
        }
        if any_sent {
            let mut all_cmds = Vec::with_capacity(mv_cmds.len() + coro_check_cmds.len() + 1);
            all_cmds.push("coro_changed=0".to_string());
            all_cmds.extend(coro_check_cmds);
            all_cmds.extend(mv_cmds);
            let mv_line = all_cmds.join("; ");
            let stamp_block = if !stamp_cmds.is_empty() && all_ok {
                let verify = build_sha256_check_cmd(&manifest);
                format!("if {verify}; then {}; else echo 'SHA256_VERIFY_FAILED' >&2; exit 42; fi;", stamp_cmds.join(" && "))
            } else {
                String::new()
            };
            let reload_coro = if _has_corosync_sync {
                "if [ \"$coro_changed\" = 1 ]; then systemctl enable corosync >/dev/null 2>&1 || true; systemctl reload-or-restart corosync >/dev/null 2>&1 || true; fi;"
            } else {
                ""
            };
            let ok_apply = tokio::process::Command::new("ssh")
                .args([
                    "-o", "BatchMode=yes",
                    "-o", "ConnectTimeout=5",
                    "-o", cluster_ssh_strict(&host), "-o", cluster_ssh_kh(&host),
                    &format!("root@{host}"),
                    &format!("{mv_line}; {stamp_block} chmod 600 /etc/cero-ve/.master.key /etc/cero-ve/*.json /etc/cero-ve/admin.conf /etc/cero-ve/cifs-*.cred 2>/dev/null || true; chmod 400 /etc/corosync/authkey 2>/dev/null || true; {reload_coro} cero cluster apply-synced >/dev/null 2>&1 || cero storage sync-mounts >/dev/null 2>&1 || true"),
                ])
                .status()
                .await
                .map(|s| s.success())
                .unwrap_or(false);
            if all_ok && ok_apply {
                synced += 1;
            }
        }
    }
    Ok(synced)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn guards_cluster_version_and_sync_lock() {
        assert!(should_push_cluster_version(5, 5));
        assert!(should_push_cluster_version(6, 5));
        assert!(!should_push_cluster_version(4, 5));
        let lp = std::env::temp_dir().join(format!("cero-lock-test-{}.lock", std::process::id()));
        let _ = fs::remove_file(&lp);
        {
            let _g1 = SyncLockGuard::acquire(&lp).expect("acquire 1");
            assert!(SyncLockGuard::acquire(&lp).is_err());
        }
        let _g2 = SyncLockGuard::acquire(&lp).expect("acquire after drop");
    }

    #[test]
    fn hardens_curl_headers_and_proxy_paths() {
        assert_eq!(
            curl_cfg_header("Cookie", "a=\"b\"\\c"),
            Some("header = \"Cookie: a=\\\"b\\\"\\\\c\"\n".to_string())
        );
        assert_eq!(curl_cfg_header("Cookie", "bad\nurl = http://evil"), None);
        assert!(validate_peer_proxy_path("/api/v1/vms/101/start").is_ok());
        assert!(validate_peer_proxy_path("/api/v1/tasks/cero2%3A101%3Abackup").is_ok());
        assert!(validate_peer_proxy_path("/api/v1/node/services/systemd-journald@cero1/restart").is_ok());
        assert!(validate_peer_proxy_path("/api/v1/vms/101/%2e%2e/%2e%2e/users").is_err());
        assert!(validate_peer_proxy_path("/api/v1/vms/101/%2fetc%2fpasswd").is_err());
        assert!(validate_peer_proxy_path("/api/v1/vms/101/%00bad").is_err());
        assert!(validate_peer_proxy_path("/api/v1/vms/101/../users").is_err());
        assert!(validate_peer_proxy_path("/api/v1/vms/101/start evil").is_err());
    }

    #[test]
    fn picks_cluster_ip_and_evaluates_quorum_cleanly() {
        assert!(is_loopback_host("127.0.0.1"));
        assert!(is_loopback_host("localhost"));
        assert!(!is_loopback_host("192.168.56.11"));
        let ips = vec!["10.0.2.16".into(), "192.168.56.11".into()];
        let peers = vec!["192.168.56.12".into()];
        assert_eq!(pick_preferred_cluster_ip(&ips, &peers).as_deref(), Some("192.168.56.11"));
        assert_eq!(pick_preferred_cluster_ip(&ips, &[]).as_deref(), Some("192.168.56.11"));
        assert!(evaluate_cluster_quorum(1, 0, false, false, 0));
        assert!(evaluate_cluster_quorum(3, 2, false, false, 0));
        assert!(evaluate_cluster_quorum(3, 1, false, false, 0));
        assert!(!evaluate_cluster_quorum(3, 0, false, false, 0));
        assert!(!evaluate_cluster_quorum(3, 2, true, false, 3));
        assert!(evaluate_cluster_quorum(3, 0, true, true, 3));
        // Default single-node Debian corosync.conf must not grant quorum to an isolated member of a 3-node cluster.
        assert!(!evaluate_cluster_quorum(3, 0, true, true, 1));
        assert!(evaluate_cluster_quorum(3, 1, true, true, 1));
    }

    #[test]
    fn gates_quorum_mutations_and_hashes_manifest() {
        assert!(!is_quorum_gated_mutation("GET", "/api/v1/ha"));
        assert!(!is_quorum_gated_mutation("POST", "/api/v1/auth/login"));
        assert!(!is_quorum_gated_mutation("POST", "/api/v1/cluster/corosync-init"));
        assert!(!is_quorum_gated_mutation("POST", "/api/v1/cluster/sync"));
        assert!(!is_quorum_gated_mutation("PUT", "/api/v1/ha/watchdog"));
        assert!(!is_quorum_gated_mutation("POST", "/api/v1/vms/101/stop"));
        assert!(!is_quorum_gated_mutation("POST", "/api/v1/containers/web/shutdown"));
        assert!(!is_quorum_gated_mutation("POST", "/api/v1/files/mkdir"));
        assert!(is_quorum_gated_mutation("POST", "/api/v1/ha"));
        assert!(is_quorum_gated_mutation("POST", "/api/v1/users"));
        assert!(is_quorum_gated_mutation("POST", "/api/v1/vms"));
        assert!(is_quorum_gated_mutation("POST", "/api/v1/containers"));
        assert!(is_quorum_gated_mutation("PUT", "/api/v1/firewall/options"));
        assert!(is_quorum_gated_mutation("DELETE", "/api/v1/storage/pools/foo"));
        assert_eq!(
            sha256_hex_bytes(b"cero"),
            "976393f9a9d6098bc0381cbadef78ba472fc5d2069ebc04f65b608d04144d2e1"
        );
        assert_eq!(evaluate_cached_quorum(r#"{"quorate":true,"updated_at":100}"#, 120, 60), Some(true));
        assert_eq!(evaluate_cached_quorum(r#"{"quorate":false,"updated_at":100}"#, 120, 60), Some(false));
        assert_eq!(evaluate_cached_quorum(r#"{"quorate":true,"updated_at":100}"#, 200, 60), Some(false));
        let mut fm = std::collections::BTreeMap::new();
        fm.insert("/etc/cero-ve/acl.json".into(), "abcd".into());
        let mf = ClusterConfigManifest { version: 3, generated_at: 1, files: fm };
        assert!(build_sha256_check_cmd(&mf).contains("abcd  /etc/cero-ve/acl.json\\n"));
    }

    #[test]
    fn serializes_ha_watchdog_config() {
        let def: HaWatchdogConfig = serde_json::from_str("{}").unwrap();
        assert!(!def.softdog_enabled);
        let on = HaWatchdogConfig { softdog_enabled: true };
        let j = serde_json::to_string(&on).unwrap();
        let back: HaWatchdogConfig = serde_json::from_str(&j).unwrap();
        assert!(back.softdog_enabled);

        let maint: HaMaintenanceState = serde_json::from_str("{}").unwrap();
        assert!(maint.maintenance_nodes.is_empty());

        let grp: HaGroup = serde_json::from_str(r#"{"name":"g1","nodes":["n1","n2"]}"#).unwrap();
        assert!(!grp.nofailback);
        assert!(grp.priorities.is_empty());

        let ha: HaResource = serde_json::from_str(r#"{"vmid":100,"desired_state":"started","max_restart":3,"enabled":true}"#).unwrap();
        assert_eq!(ha.max_relocate, 1);
    }

    #[test]
    fn seeds_cluster_peers_skipping_local_and_loopback() {
        let nodes = vec![
            ClusterNode {
                name: "cero1".into(),
                endpoint: "https://192.168.56.11:8006".into(),
                role: "primary".into(),
                status: "online".into(),
                tls_pin: String::new(),
                added_at: 1,
            },
            ClusterNode {
                name: "looppeer".into(),
                endpoint: "https://127.0.0.1:8006".into(),
                role: "node".into(),
                status: "online".into(),
                tls_pin: String::new(),
                added_at: 2,
            },
            ClusterNode {
                name: "cero2".into(),
                endpoint: "https://192.168.56.12:8006".into(),
                role: "node".into(),
                status: "online".into(),
                tls_pin: String::new(),
                added_at: 3,
            },
            ClusterNode {
                name: "cero3".into(),
                endpoint: "https://192.168.56.13:8006".into(),
                role: "node".into(),
                status: "online".into(),
                tls_pin: String::new(),
                added_at: 4,
            },
        ];
        let seeded = seed_peers_from_nodes(&nodes, "cero1");
        assert_eq!(seeded.len(), 2);
        assert_eq!(seeded[0].name, "cero2");
        assert_eq!(seeded[1].name, "cero3");
        assert!(!seeded[0].online);
        assert!(seeded[0].vms.is_empty());
    }

    #[test]
    fn validates_tls_spki_pin_and_curl_args() {
        let good = "sha256//AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=";
        assert!(validate_tls_pin(good));
        assert!(!validate_tls_pin("sha256//short"));
        assert!(!validate_tls_pin("md5//AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="));
        assert!(!validate_tls_pin("sha256//AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"));

        let pinned = peer_curl_tls_args_with_client("https://192.168.56.22:8006", Some(good), "-sf", None, None);
        assert_eq!(pinned, vec!["-sf", "-k", "--pinnedpubkey", good]);

        let mtls = peer_curl_tls_args_with_client("https://192.168.56.22:8006", Some(good), "-sf", Some("/tmp/c.pem"), Some("/tmp/c.key"));
        assert_eq!(mtls, vec!["-sf", "-k", "--pinnedpubkey", good, "--cert", "/tmp/c.pem", "--key", "/tmp/c.key"]);

        let unpinned = peer_curl_tls_args_with_client("https://192.168.56.22:8006", None, "-s", None, None);
        assert_eq!(unpinned, vec!["-s", "-k"]);

        let bad_pin = peer_curl_tls_args_with_client("https://192.168.56.22:8006", Some("--insecure"), "-s", None, None);
        assert_eq!(bad_pin, vec!["-s", "-k"]);

        let http = peer_curl_tls_args_with_client("http://192.168.56.22:8006", Some(good), "-sf", Some("/tmp/c.pem"), Some("/tmp/c.key"));
        assert_eq!(http, vec!["-sf"]);

        assert_eq!(normalize_serial("00:AB:CD:01"), "abcd01");
        assert_eq!(normalize_serial("0000"), "0");

        if std::process::Command::new("openssl").arg("version").output().map(|o| o.status.success()).unwrap_or(false) {
            let td = std::env::temp_dir().join(format!("cero-der-test-{}", std::process::id()));
            let _ = std::fs::create_dir_all(&td);
            let kp = td.join("k.pem");
            let cp = td.join("c.pem");
            let ok = std::process::Command::new("openssl")
                .args(["req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256", "-nodes", "-days", "1", "-subj", "/CN=cero-lab9", "-keyout", &kp.to_string_lossy(), "-out", &cp.to_string_lossy()])
                .output()
                .map(|o| o.status.success())
                .unwrap_or(false);
            if ok {
                let parsed = read_pem_cert_cn_serial(&cp.to_string_lossy()).expect("DER parser must parse openssl cert");
                assert_eq!(parsed.0, "cero-lab9");
                assert!(!parsed.1.is_empty() && parsed.1 != "0");
            }
            let _ = std::fs::remove_dir_all(&td);
        }

        let legacy: ClusterNode = serde_json::from_str(
            r#"{"name":"n1","endpoint":"https://192.168.56.21:8006","role":"member","status":"online","added_at":1}"#
        ).unwrap();
        assert!(legacy.tls_pin.is_empty());
    }

    #[test]
    fn validates_stonith_and_qdevice_corosync_conf() {
        let ok_ipmi = StonithDevice {
            node: "node2".into(),
            kind: "ipmi".into(),
            host: "192.168.10.22".into(),
            username: "admin".into(),
            password: "pw".into(),
            tls_verify: true,
            ca_cert_path: String::new(),
            enabled: true,
        };
        assert!(validate_stonith_device(&ok_ipmi).is_ok());
        let bad_rf = StonithDevice {
            kind: "redfish".into(),
            host: "http://192.168.10.22".into(),
            tls_verify: true,
            ..ok_ipmi.clone()
        };
        assert!(validate_stonith_device(&bad_rf).is_err());
        let bad_flag = StonithDevice { host: "-H".into(), ..ok_ipmi };
        assert!(validate_stonith_device(&bad_flag).is_err());

        let cl = ClusterState {
            cluster_name: "c2".into(),
            join_token: "t".into(),
            nodes: vec![
                ClusterNode { name: "n1".into(), endpoint: "https://192.168.56.21:8006".into(), role: "primary".into(), status: "online".into(), added_at: 1, tls_pin: String::new() },
                ClusterNode { name: "n2".into(), endpoint: "https://192.168.56.22:8006".into(), role: "member".into(), status: "online".into(), added_at: 2, tls_pin: String::new() },
            ],
            require_mtls: false,
        };
        let qd = crate::enterprise::QDeviceConfig { host: "192.168.56.99".into(), port: 5403, algorithm: "ffsplit".into() };
        let with_qd = crate::enterprise::render_corosync_conf_with_qdevice(&cl, Some(&qd));
        assert!(with_qd.contains("model: net") && with_qd.contains("host: 192.168.56.99") && !with_qd.contains("two_node: 1"));
        let without_qd = crate::enterprise::render_corosync_conf_with_qdevice(&cl, None);
        assert!(without_qd.contains("two_node: 1"));
    }

    #[test]
    fn sync_lock_reclaims_dead_pid_immediately() {
        let p = std::env::temp_dir().join(format!("cero-sync-lock-test-{}", std::process::id()));
        let _ = fs::remove_file(&p);
        #[cfg(target_os = "linux")]
        {
            fs::write(&p, "999999999").unwrap();
            let g = SyncLockGuard::acquire(&p).expect("dead pid lock should be reclaimed");
            assert!(SyncLockGuard::acquire(&p).is_err(), "live lock must block");
            drop(g);
            assert!(!p.exists(), "drop must remove lock");
        }
        let _ = fs::remove_file(&p);
    }

    #[test]
    fn ssh_policy_fails_closed_for_known_cluster_peers() {
        assert_eq!(cluster_ssh_strict_for(true, true, true), "StrictHostKeyChecking=yes");
        assert_eq!(cluster_ssh_strict_for(false, true, true), "StrictHostKeyChecking=yes");
        assert_eq!(cluster_ssh_strict_for(false, true, false), "StrictHostKeyChecking=accept-new");
        assert_eq!(cluster_ssh_strict_for(false, false, true), "StrictHostKeyChecking=accept-new");
        assert_eq!(cluster_ssh_kh_for(false, true, true), "UserKnownHostsFile=/etc/cero-ve/cluster-known-hosts");
    }

    #[test]
    fn config_store_crdt_converges_deterministically() {
        let p_a = std::env::temp_dir().join(format!("cero-kv-a-{}.json", std::process::id()));
        let p_b = std::env::temp_dir().join(format!("cero-kv-b-{}.json", std::process::id()));
        let _ = fs::remove_file(&p_a);
        let _ = fs::remove_file(&p_b);
        let ea = config_store_put_at(&p_a, "node-a", "net/mtu", serde_json::json!(9000)).unwrap();
        let eb = config_store_put_at(&p_b, "node-b", "net/mtu", serde_json::json!(1500)).unwrap();
        assert_eq!(ea.lamport_ts, eb.lamport_ts);
        // Tie-break by origin_node ("node-b" > "node-a") converges identically on both nodes.
        let mut st_a = load_config_store_at(&p_a);
        let mut st_b = load_config_store_at(&p_b);
        assert_eq!(merge_kv_entries(&mut st_a, &[eb.clone()]), 1);
        assert_eq!(merge_kv_entries(&mut st_b, &[ea]), 0);
        assert_eq!(st_a.entries["net/mtu"].value, serde_json::json!(1500));
        assert_eq!(st_b.entries["net/mtu"].value, serde_json::json!(1500));
        assert!(validate_kv_key("../bad").is_err());
        let _ = fs::remove_file(&p_a);
        let _ = fs::remove_file(&p_b);
    }

    #[test]
    fn repin_host_rejects_invalid_and_loopback() {
        assert_eq!(validate_repin_host("192.168.56.22").unwrap(), "192.168.56.22");
        assert_eq!(validate_repin_host("node-2.local").unwrap(), "node-2.local");
        assert!(validate_repin_host("").is_err());
        assert!(validate_repin_host("127.0.0.1").is_err());
        assert!(validate_repin_host("-oProxyCommand=x").is_err());
        assert!(validate_repin_host("host;rm").is_err());
    }
}

// --- Multi-Master Distributed Config Store (pmxcfs-lite, Lamport-Clock LWW CRDT) ---

pub const CONFIG_STORE_PATH: &str = "/var/lib/cero-ve/config-store.json";

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct ConfigEntry {
    pub key: String,
    pub value: serde_json::Value,
    pub lamport_ts: u64,
    pub origin_node: String,
    #[serde(default)]
    pub deleted: bool,
    pub updated_at: u64,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
pub struct ConfigStoreState {
    #[serde(default)]
    pub clock: u64,
    #[serde(default)]
    pub entries: std::collections::BTreeMap<String, ConfigEntry>,
}

pub fn validate_kv_key(key: &str) -> Result<String, String> {
    let t = key.trim();
    let ok = !t.is_empty()
        && t.len() <= 128
        && t.as_bytes()[0].is_ascii_alphanumeric()
        && !t.contains("..")
        && !t.contains("//")
        && t.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '.' | '/' | ':' | '-'));
    if !ok {
        return Err(format!("Invalid config store key '{t}'"));
    }
    Ok(t.to_string())
}

pub fn load_config_store_at(path: &Path) -> ConfigStoreState {
    fs::read_to_string(path)
        .ok()
        .and_then(|s| serde_json::from_str(&s).ok())
        .unwrap_or_default()
}

pub fn save_config_store_at(path: &Path, st: &ConfigStoreState) -> Result<(), String> {
    if let Some(p) = path.parent() {
        let _ = fs::create_dir_all(p);
    }
    let json = serde_json::to_string_pretty(st).map_err(|e| e.to_string())?;
    atomic_write_file(path, json.as_bytes())
}

pub fn merge_kv_entries(state: &mut ConfigStoreState, incoming: &[ConfigEntry]) -> usize {
    let mut applied = 0usize;
    for ent in incoming {
        if validate_kv_key(&ent.key).is_err() {
            continue;
        }
        state.clock = state.clock.max(ent.lamport_ts);
        let replace = match state.entries.get(&ent.key) {
            None => true,
            Some(cur) => (ent.lamport_ts, ent.origin_node.as_str()) > (cur.lamport_ts, cur.origin_node.as_str()),
        };
        if replace {
            state.entries.insert(ent.key.clone(), ent.clone());
            applied += 1;
        }
    }
    applied
}

fn local_node_name() -> String {
    fs::read_to_string("/etc/hostname")
        .map(|s| s.trim().to_string())
        .unwrap_or_else(|_| "cerove".into())
}

pub fn config_store_put_at(path: &Path, node_id: &str, key: &str, value: serde_json::Value) -> Result<ConfigEntry, String> {
    let clean = validate_kv_key(key)?;
    let mut st = load_config_store_at(path);
    st.clock = st.clock.saturating_add(1);
    let entry = ConfigEntry {
        key: clean.clone(),
        value,
        lamport_ts: st.clock,
        origin_node: node_id.to_string(),
        deleted: false,
        updated_at: SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default().as_secs(),
    };
    st.entries.insert(clean, entry.clone());
    save_config_store_at(path, &st)?;
    Ok(entry)
}

pub fn config_store_delete_at(path: &Path, node_id: &str, key: &str) -> Result<ConfigEntry, String> {
    let clean = validate_kv_key(key)?;
    let mut st = load_config_store_at(path);
    st.clock = st.clock.saturating_add(1);
    let entry = ConfigEntry {
        key: clean.clone(),
        value: serde_json::Value::Null,
        lamport_ts: st.clock,
        origin_node: node_id.to_string(),
        deleted: true,
        updated_at: SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default().as_secs(),
    };
    st.entries.insert(clean, entry.clone());
    save_config_store_at(path, &st)?;
    Ok(entry)
}

pub fn config_store_list(include_deleted: bool) -> Vec<ConfigEntry> {
    load_config_store_at(Path::new(CONFIG_STORE_PATH))
        .entries
        .into_values()
        .filter(|e| include_deleted || !e.deleted)
        .collect()
}

pub fn config_store_get(key: &str) -> Option<ConfigEntry> {
    let clean = validate_kv_key(key).ok()?;
    load_config_store_at(Path::new(CONFIG_STORE_PATH))
        .entries
        .remove(&clean)
        .filter(|e| !e.deleted)
}

pub fn config_store_put(key: &str, value: serde_json::Value) -> Result<ConfigEntry, String> {
    ensure_cluster_write_quorum()?;
    config_store_put_at(Path::new(CONFIG_STORE_PATH), &local_node_name(), key, value)
}

pub fn config_store_delete(key: &str) -> Result<ConfigEntry, String> {
    ensure_cluster_write_quorum()?;
    config_store_delete_at(Path::new(CONFIG_STORE_PATH), &local_node_name(), key)
}

pub fn config_store_merge(incoming: &[ConfigEntry]) -> Result<(usize, ConfigStoreState), String> {
    let p = Path::new(CONFIG_STORE_PATH);
    let mut st = load_config_store_at(p);
    let applied = merge_kv_entries(&mut st, incoming);
    if applied > 0 {
        save_config_store_at(p, &st)?;
    }
    Ok((applied, st))
}

pub async fn sync_config_store() -> Result<serde_json::Value, String> {
    let Some(cl) = load_cluster() else {
        let st = load_config_store_at(Path::new(CONFIG_STORE_PATH));
        return Ok(serde_json::json!({ "peers_synced": 0, "merged_entries": 0, "clock": st.clock }));
    };
    let me = local_node_name();
    let p = Path::new(CONFIG_STORE_PATH);
    let mut peers_synced = 0usize;
    let mut merged_entries = 0usize;
    for node in cl.nodes.iter().filter(|n| n.name != me && !is_loopback_host(&extract_host(&n.endpoint))) {
        let local_st = load_config_store_at(p);
        let payload = serde_json::to_string(&serde_json::json!({ "entries": local_st.entries.values().collect::<Vec<_>>() }))
            .map_err(|e| e.to_string())?;
        let url = format!("{}/api/v1/cluster/kv/merge", node.endpoint.trim_end_matches('/'));
        let mut cmd = tokio::process::Command::new("curl");
        cmd.args(peer_curl_tls_args(&node.endpoint, pin_opt(&node.tls_pin), "-sf"));
        cmd.args(["--max-time", "5", "-X", "POST", "-H", "Content-Type: application/json", "-K", "-", "--data-binary", &payload, &url])
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped());
        let Ok(mut child) = cmd.spawn() else { continue; };
        if let Some(mut sin) = child.stdin.take() {
            if let Some(hdr) = curl_cfg_header("X-Cero-Cluster-Token", &cl.join_token) {
                let _ = sin.write_all(hdr.as_bytes()).await;
            }
        }
        let Ok(out) = child.wait_with_output().await else { continue; };
        if !out.status.success() {
            continue;
        }
        if let Ok(resp) = serde_json::from_slice::<serde_json::Value>(&out.stdout) {
            if let Some(arr) = resp.get("entries").and_then(|v| serde_json::from_value::<Vec<ConfigEntry>>(v.clone()).ok()) {
                let (m, _) = config_store_merge(&arr)?;
                merged_entries += m;
            }
            peers_synced += 1;
        }
    }
    let final_st = load_config_store_at(p);
    Ok(serde_json::json!({ "peers_synced": peers_synced, "merged_entries": merged_entries, "clock": final_st.clock }))
}
