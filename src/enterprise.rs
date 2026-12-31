use serde::{Deserialize, Serialize};
use std::fs;
use std::path::Path;
use std::process::Command;

use crate::cluster::load_cluster;
use crate::kvm::sanitize_tag;

const REALMS_FILE: &str = "/etc/cero-ve/realms.json";
const ACME_FILE: &str = "/etc/cero-ve/acme.json";

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuthRealm {
    pub name: String,
    pub kind: String, // "ldap" | "ad" | "oidc"
    pub endpoint: String,
    pub base_dn_or_client: String,
    #[serde(default)]
    pub client_secret: String,
    pub default_role: String,
    #[serde(default)]
    pub tls_verify: bool,
    #[serde(default)]
    pub ca_cert_path: String,
    #[serde(default)]
    pub group_role_map: std::collections::BTreeMap<String, String>,
}

#[derive(Debug, Deserialize)]
pub struct AddRealmRequest {
    pub name: String,
    pub kind: String,
    pub endpoint: String,
    pub base_dn_or_client: String,
    pub client_secret: Option<String>,
    pub default_role: Option<String>,
    pub tls_verify: Option<bool>,
    pub ca_cert_path: Option<String>,
    pub group_role_map: Option<std::collections::BTreeMap<String, String>>,
}

fn default_acme_challenge() -> String {
    "http-01".into()
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct AcmeConfig {
    pub domain: String,
    pub email: String,
    pub enabled: bool,
    #[serde(default = "default_acme_challenge")]
    pub challenge_type: String, // "http-01" | "dns-01"
    #[serde(default)]
    pub dns_provider: String, // "cloudflare" | "digitalocean" | "route53" | "rfc2136"
    #[serde(default)]
    pub dns_api_token: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct CephOverview {
    pub installed: bool,
    pub health: String,
    pub summary: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct QuorumStatus {
    pub corosync_installed: bool,
    pub quorate: bool,
    pub expected_votes: usize,
    pub raw: String,
}

// --- Ceph Distributed Storage ---

pub fn ceph_status() -> CephOverview {
    let Ok(out) = Command::new("timeout").args(["-k", "2", "5", "ceph", "-s"]).output() else {
        return CephOverview {
            installed: false,
            health: "NOT_INSTALLED".into(),
            summary: "Ceph CLI not installed. Click 'Install Ceph' or run apt install ceph.".into(),
        };
    };
    if out.status.code() == Some(127) {
        return CephOverview {
            installed: false,
            health: "NOT_INSTALLED".into(),
            summary: "Ceph CLI not installed. Click 'Install Ceph' or run apt install ceph.".into(),
        };
    }
    let text = String::from_utf8_lossy(&out.stdout).to_string();
    let health = if text.contains("HEALTH_OK") {
        "HEALTH_OK"
    } else if text.contains("HEALTH_WARN") {
        "HEALTH_WARN"
    } else if out.status.success() {
        "HEALTH_ERR"
    } else {
        "UNCONFIGURED"
    };
    CephOverview {
        installed: true,
        health: health.into(),
        summary: if text.trim().is_empty() {
            String::from_utf8_lossy(&out.stderr).trim().to_string()
        } else {
            text
        },
    }
}

pub async fn install_ceph() -> Result<(), String> {
    let _ = tokio::process::Command::new("dpkg")
        .env("DEBIAN_FRONTEND", "noninteractive")
        .args(["--configure", "-a"])
        .status()
        .await;
    let _ = tokio::process::Command::new("apt-get")
        .env("DEBIAN_FRONTEND", "noninteractive")
        .args(["update", "-q"])
        .status()
        .await;
    let out = tokio::process::Command::new("apt-get")
        .env("DEBIAN_FRONTEND", "noninteractive")
        .args(["install", "-y", "ceph"])
        .output()
        .await
        .map_err(|e| format!("apt-get install ceph failed: {e}"))?;
    if !out.status.success() {
        return Err(String::from_utf8_lossy(&out.stderr).trim().to_string());
    }
    Ok(())
}

pub fn create_ceph_osd(device: &str) -> Result<String, String> {
    let dev = crate::raid::ensure_disk_safe_to_wipe(device)?;
    let keyring_ok = fs::read_to_string("/var/lib/ceph/bootstrap-osd/ceph.keyring")
        .map(|s| s.contains("key ="))
        .unwrap_or(false);
    if !keyring_ok && Path::new("/etc/ceph/ceph.client.admin.keyring").exists() {
        let _ = fs::create_dir_all("/var/lib/ceph/bootstrap-osd");
        let got = Command::new("ceph")
            .args([
                "auth",
                "get",
                "client.bootstrap-osd",
                "-o",
                "/var/lib/ceph/bootstrap-osd/ceph.keyring",
            ])
            .status()
            .map(|s| s.success())
            .unwrap_or(false);
        if !got {
            let _ = Command::new("ceph")
                .args([
                    "auth",
                    "get-or-create",
                    "client.bootstrap-osd",
                    "mon",
                    "allow profile bootstrap-osd",
                    "-o",
                    "/var/lib/ceph/bootstrap-osd/ceph.keyring",
                ])
                .status();
        }
        let _ = Command::new("chmod").args(["600", "/var/lib/ceph/bootstrap-osd/ceph.keyring"]).status();
        let _ = Command::new("chown").args(["-R", "ceph:ceph", "/var/lib/ceph/bootstrap-osd"]).status();
    }
    let out = Command::new("ceph-volume")
        .args(["lvm", "create", "--data", &dev])
        .output()
        .map_err(|e| format!("ceph-volume failed: {e}"))?;
    if !out.status.success() {
        return Err(String::from_utf8_lossy(&out.stderr).trim().to_string());
    }
    Ok(String::from_utf8_lossy(&out.stdout).trim().to_string())
}

#[derive(Debug, Clone, Serialize)]
pub struct CephPoolView {
    pub id: String,
    pub name: String,
}

pub fn list_ceph_pools() -> Vec<CephPoolView> {
    let Ok(out) = Command::new("timeout").args(["-k", "2", "5", "ceph", "osd", "lspools"]).output() else {
        return Vec::new();
    };
    if !out.status.success() {
        return Vec::new();
    }
    String::from_utf8_lossy(&out.stdout)
        .lines()
        .filter_map(|l| {
            let mut p = l.split_whitespace();
            let id = p.next()?.to_string();
            let name = p.next()?.to_string();
            Some(CephPoolView { id, name })
        })
        .collect()
}

fn pick_ceph_mon_ip(ips: &[String], public_network: &str) -> String {
    let prefix = if let Some((net, bits_str)) = public_network.trim().split_once('/') {
        let octs: Vec<&str> = net.split('.').collect();
        match bits_str.parse::<u32>().ok() {
            Some(24) if octs.len() >= 3 => Some(format!("{}.{}.{}.", octs[0], octs[1], octs[2])),
            Some(16) if octs.len() >= 2 => Some(format!("{}.{}.", octs[0], octs[1])),
            Some(8) if !octs.is_empty() => Some(format!("{}.", octs[0])),
            _ => None,
        }
    } else {
        None
    };
    let non_loop: Vec<&String> = ips
        .iter()
        .filter(|s| !s.is_empty() && !s.starts_with("127.") && *s != "::1")
        .collect();
    if let Some(ref pfx) = prefix {
        if let Some(hit) = non_loop.iter().find(|ip| ip.starts_with(pfx.as_str())) {
            return (*hit).clone();
        }
    }
    non_loop
        .first()
        .map(|s| (*s).clone())
        .unwrap_or_else(|| "127.0.0.1".into())
}

pub fn bootstrap_ceph_mon(public_network: &str) -> Result<String, String> {
    let host = fs::read_to_string("/etc/hostname")
        .map(|s| s.trim().to_string())
        .unwrap_or_else(|_| "cerove".into());
    let fsid = fs::read_to_string("/proc/sys/kernel/random/uuid")
        .map(|s| s.trim().to_string())
        .unwrap_or_else(|_| "00000000-0000-4000-8000-000000000001".into());
    let ips: Vec<String> = Command::new("hostname")
        .arg("-I")
        .output()
        .ok()
        .map(|o| {
            String::from_utf8_lossy(&o.stdout)
                .split_whitespace()
                .map(String::from)
                .collect()
        })
        .unwrap_or_default();
    let ip = pick_ceph_mon_ip(&ips, public_network);
    let net = if public_network.trim().is_empty() {
        format!("{ip}/24")
    } else {
        let t = public_network.trim();
        if !t.contains('/') || !t.chars().all(|c| c.is_ascii_hexdigit() || matches!(c, '.' | ':' | '/')) {
            return Err("Invalid Ceph public_network CIDR".into());
        }
        t.to_string()
    };
    let _ = fs::create_dir_all("/etc/ceph");
    let conf = format!(
        "[global]\nfsid = {fsid}\nmon initial members = {host}\nmon host = {ip}\npublic network = {net}\nauth cluster required = cephx\nauth service required = cephx\nauth client required = cephx\nosd pool default size = 2\nosd pool default min size = 1\n"
    );
    fs::write("/etc/ceph/ceph.conf", conf).map_err(|e| e.to_string())?;
    let script = format!(
        "set -e; \
         trap 'rm -f /tmp/ceph.mon.keyring /tmp/monmap' EXIT; \
         umask 077; \
         ceph-authtool --create-keyring /tmp/ceph.mon.keyring --gen-key -n mon. --cap mon 'allow *'; \
         ceph-authtool --create-keyring /etc/ceph/ceph.client.admin.keyring --gen-key -n client.admin --cap mon 'allow *' --cap osd 'allow *' --cap mds 'allow *' --cap mgr 'allow *'; \
         ceph-authtool /tmp/ceph.mon.keyring --import-keyring /etc/ceph/ceph.client.admin.keyring; \
         monmaptool --create --add {host} {ip} --fsid {fsid} /tmp/monmap --clobber; \
         mkdir -p /var/lib/ceph/mon/ceph-{host} /var/lib/ceph/mgr/ceph-{host} /var/lib/ceph/bootstrap-osd /var/lib/ceph/bootstrap-mds /var/lib/ceph/bootstrap-mgr; \
         ceph-mon --mkfs -i {host} --monmap /tmp/monmap --keyring /tmp/ceph.mon.keyring; \
         chown -R ceph:ceph /var/lib/ceph /etc/ceph || true; \
         systemctl enable --now ceph-mon@{host}; \
         (ceph auth get client.bootstrap-osd -o /var/lib/ceph/bootstrap-osd/ceph.keyring || ceph auth get-or-create client.bootstrap-osd mon 'allow profile bootstrap-osd' -o /var/lib/ceph/bootstrap-osd/ceph.keyring); \
         chmod 600 /var/lib/ceph/bootstrap-osd/ceph.keyring; \
         ceph auth get-or-create mgr.{host} mon 'allow profile mgr' osd 'allow *' mds 'allow *' -o /var/lib/ceph/mgr/ceph-{host}/keyring; \
         chown -R ceph:ceph /var/lib/ceph/mgr/ceph-{host} /var/lib/ceph/bootstrap-osd /var/lib/ceph/bootstrap-mds /var/lib/ceph/bootstrap-mgr || true; \
         systemctl enable --now ceph-mgr@{host}; \
         ceph mon enable-msgr2 >/dev/null 2>&1 || true; \
         ceph config set mon auth_allow_insecure_global_id_reclaim false >/dev/null 2>&1 || true"
    );
    let out = Command::new("bash")
        .args(["-c", &script])
        .output()
        .map_err(|e| format!("ceph MON/MGR bootstrap failed: {e}"))?;
    if !out.status.success() {
        return Err(String::from_utf8_lossy(&out.stderr).trim().to_string());
    }
    Ok(format!("Ceph MON + MGR bootstrapped on {host} ({ip})"))
}

pub fn create_ceph_pool(name: &str, pg_num: u32, register_storage: bool) -> Result<String, String> {
    let clean = sanitize_tag(name)?;
    let pgs = pg_num.clamp(8, 512).to_string();
    let out = Command::new("ceph")
        .args(["osd", "pool", "create", &clean, &pgs])
        .output()
        .map_err(|e| format!("ceph pool create failed: {e}"))?;
    if !out.status.success() {
        return Err(String::from_utf8_lossy(&out.stderr).trim().to_string());
    }
    let _ = Command::new("rbd").args(["pool", "init", &clean]).status();
    if register_storage {
        let _ = crate::storage_pools::add_pool(crate::storage_pools::AddPoolRequest {
            id: clean.clone(),
            kind: "rbd".into(),
            target: clean.clone(),
            content: Some("images, rootdir".into()),
            username: None,
            password: None,
        });
    }
    Ok(format!("Created Ceph RBD pool '{clean}' ({pgs} PGs)"))
}

pub fn create_cephfs(name: &str) -> Result<String, String> {
    let clean = sanitize_tag(name)?;
    let host = fs::read_to_string("/etc/hostname")
        .map(|s| s.trim().to_string())
        .unwrap_or_else(|_| "cerove".into());
    let script = format!(
        "set -e; \
         ceph osd pool create {clean}_data 32; \
         ceph osd pool create {clean}_meta 32; \
         OSD_CNT=$(ceph osd ls 2>/dev/null | wc -l); \
         if [ \"$OSD_CNT\" -le 1 ]; then \
           ceph osd pool set {clean}_data size 1 --yes-i-really-mean-it || true; \
           ceph osd pool set {clean}_data min_size 1 || true; \
           ceph osd pool set {clean}_meta size 1 --yes-i-really-mean-it || true; \
           ceph osd pool set {clean}_meta min_size 1 || true; \
         fi; \
         ceph fs new {clean} {clean}_meta {clean}_data; \
         mkdir -p /var/lib/ceph/mds/ceph-{host}; \
         ceph auth get-or-create mds.{host} mon 'profile mds' mgr 'profile mds' mds 'allow *' osd 'allow *' -o /var/lib/ceph/mds/ceph-{host}/keyring; \
         chown -R ceph:ceph /var/lib/ceph/mds/ceph-{host} || true; \
         systemctl enable --now ceph-mds@{host}; \
         for i in $(seq 1 30); do ceph mds stat 2>/dev/null | grep -q 'up:active' && break; sleep 1; done; \
         ceph auth print-key client.admin | tr -d '\\r\\n' > /etc/ceph/admin.secret; \
         chmod 600 /etc/ceph/admin.secret; \
         MON_HOST=$(awk -F= '/^[[:space:]]*mon host[[:space:]]*=/{{gsub(/[[:space:]]/,\"\",$2); print $2; exit}}' /etc/ceph/ceph.conf); \
         [ -n \"$MON_HOST\" ] || MON_HOST=$(hostname -I | awk '{{print $1}}'); \
         mkdir -p /mnt/cero-cephfs/{clean}; \
         (mount -t ceph \"admin@.{clean}=/\" /mnt/cero-cephfs/{clean} -o \"mon_addr=${{MON_HOST}},secretfile=/etc/ceph/admin.secret\" \
          || mount -t ceph \"${{MON_HOST}}:/\" /mnt/cero-cephfs/{clean} -o \"name=admin,secretfile=/etc/ceph/admin.secret,fs={clean}\" \
          || mount -t ceph \"${{MON_HOST}}:6789:/\" /mnt/cero-cephfs/{clean} -o \"name=admin,secretfile=/etc/ceph/admin.secret\" \
          || mount -t ceph \":/\" /mnt/cero-cephfs/{clean} -o \"name=admin,secretfile=/etc/ceph/admin.secret\" \
          || ceph-fuse -r / /mnt/cero-cephfs/{clean}); \
         mountpoint -q /mnt/cero-cephfs/{clean} || {{ echo 'CephFS mount failed at /mnt/cero-cephfs/{clean}' >&2; exit 1; }}"
    );
    let out = Command::new("bash")
        .args(["-c", &script])
        .output()
        .map_err(|e| format!("cephfs create failed: {e}"))?;
    if !out.status.success() {
        return Err(String::from_utf8_lossy(&out.stderr).trim().to_string());
    }
    let _ = crate::storage_pools::add_pool(crate::storage_pools::AddPoolRequest {
        id: format!("cephfs-{clean}"),
        kind: "cephfs".into(),
        target: format!("/mnt/cero-cephfs/{clean}"),
        content: Some("iso, vztmpl, backups".into()),
        username: None,
        password: None,
    });
    Ok(format!("Created CephFS '{clean}' + MDS on {host}"))
}

#[derive(Debug, Deserialize)]
pub struct UpdateCephPoolRequest {
    pub size: Option<u32>,
    pub min_size: Option<u32>,
    pub pg_num: Option<u32>,
}

pub fn validate_ceph_osd_action(action: &str, weight: Option<f64>) -> Result<(), String> {
    match action {
        "out" | "in" | "down" | "destroy" => Ok(()),
        "reweight" => match weight {
            Some(w) if w.is_finite() && (0.0..=100.0).contains(&w) => Ok(()),
            _ => Err("CRUSH reweight requires a finite weight between 0.0 and 100.0".into()),
        },
        _ => Err("Unsupported OSD action (use out, in, down, reweight, or destroy)".into()),
    }
}

pub fn validate_ceph_pool_update(req: &UpdateCephPoolRequest) -> Result<(), String> {
    if req.size.is_none() && req.min_size.is_none() && req.pg_num.is_none() {
        return Err("Provide at least one of size, min_size, or pg_num".into());
    }
    if let Some(s) = req.size {
        if !(1..=8).contains(&s) {
            return Err("Pool size must be between 1 and 8".into());
        }
        if let Some(ms) = req.min_size {
            if ms < 1 || ms > s {
                return Err("Pool min_size must be between 1 and size".into());
            }
        }
    } else if let Some(ms) = req.min_size {
        if !(1..=8).contains(&ms) {
            return Err("Pool min_size must be between 1 and 8".into());
        }
    }
    if let Some(pg) = req.pg_num {
        if !(8..=512).contains(&pg) {
            return Err("Pool pg_num must be between 8 and 512".into());
        }
    }
    Ok(())
}

pub fn ceph_osd_action(osd_id: u32, action: &str, weight: Option<f64>) -> Result<String, String> {
    validate_ceph_osd_action(action, weight)?;
    let osd_name = format!("osd.{osd_id}");
    let run = |args: &[&str]| -> Result<String, String> {
        let out = Command::new("ceph").args(args).output().map_err(|e| {
            if e.kind() == std::io::ErrorKind::NotFound {
                "Ceph CLI not installed on host".to_string()
            } else {
                format!("ceph command failed: {e}")
            }
        })?;
        if !out.status.success() {
            return Err(String::from_utf8_lossy(&out.stderr).trim().to_string());
        }
        Ok(String::from_utf8_lossy(&out.stdout).trim().to_string())
    };
    let id_s = osd_id.to_string();
    match action {
        "out" => { run(&["osd", "out", &id_s])?; Ok(format!("Marked {osd_name} out")) }
        "in" => { run(&["osd", "in", &id_s])?; Ok(format!("Marked {osd_name} in")) }
        "down" => { run(&["osd", "down", &id_s])?; Ok(format!("Marked {osd_name} down")) }
        "reweight" => {
            let w_s = format!("{:.4}", weight.unwrap_or(1.0));
            run(&["osd", "crush", "reweight", &osd_name, &w_s])?;
            Ok(format!("Reweighted {osd_name} to {w_s}"))
        }
        "destroy" => {
            let _ = run(&["osd", "out", &id_s]);
            let _ = run(&["osd", "down", &id_s]);
            run(&["osd", "purge", &id_s, "--yes-i-really-mean-it"])?;
            Ok(format!("Purged {osd_name}"))
        }
        _ => Err("Unsupported OSD action".into()),
    }
}

pub fn update_ceph_pool(name: &str, req: UpdateCephPoolRequest) -> Result<String, String> {
    let clean = sanitize_tag(name)?;
    validate_ceph_pool_update(&req)?;
    let mut changed = Vec::new();
    let run_set = |key: &str, val: String| -> Result<(), String> {
        let out = Command::new("ceph")
            .args(["osd", "pool", "set", &clean, key, &val])
            .output()
            .map_err(|e| {
                if e.kind() == std::io::ErrorKind::NotFound {
                    "Ceph CLI not installed on host".to_string()
                } else {
                    format!("ceph pool set failed: {e}")
                }
            })?;
        if !out.status.success() {
            return Err(String::from_utf8_lossy(&out.stderr).trim().to_string());
        }
        Ok(())
    };
    if let Some(s) = req.size { run_set("size", s.to_string())?; changed.push(format!("size={s}")); }
    if let Some(ms) = req.min_size { run_set("min_size", ms.to_string())?; changed.push(format!("min_size={ms}")); }
    if let Some(pg) = req.pg_num { run_set("pg_num", pg.to_string())?; changed.push(format!("pg_num={pg}")); }
    Ok(format!("Updated Ceph pool '{clean}': {}", changed.join(", ")))
}

pub fn delete_ceph_pool(name: &str) -> Result<String, String> {
    let clean = sanitize_tag(name)?;
    let _ = Command::new("ceph")
        .args(["tell", "mon.*", "injectargs", "--mon-allow-pool-delete=true"])
        .status();
    let out = Command::new("ceph")
        .args(["osd", "pool", "delete", &clean, &clean, "--yes-i-really-really-mean-it"])
        .output()
        .map_err(|e| format!("ceph pool delete failed: {e}"))?;
    if !out.status.success() {
        return Err(String::from_utf8_lossy(&out.stderr).trim().to_string());
    }
    let _ = crate::storage_pools::delete_pool(&clean);
    Ok(format!("Deleted Ceph pool '{clean}'"))
}

pub fn list_ceph_osds() -> Vec<serde_json::Value> {
    let Ok(out) = Command::new("timeout").args(["-k", "2", "5", "ceph", "osd", "tree", "-f", "json"]).output() else {
        return Vec::new();
    };
    if !out.status.success() {
        return Vec::new();
    }
    serde_json::from_slice::<serde_json::Value>(&out.stdout)
        .ok()
        .and_then(|v| v.get("nodes").and_then(|n| n.as_array()).cloned())
        .unwrap_or_default()
        .into_iter()
        .filter(|n| n.get("type").and_then(|t| t.as_str()) == Some("osd"))
        .collect()
}

pub fn update_ceph_conf_mons(conf: &str, members: &[String], hosts: &[String]) -> String {
    let mem_line = format!("mon initial members = {}", members.join(", "));
    let host_line = format!("mon host = {}", hosts.join(", "));
    let mut saw_mem = false;
    let mut saw_host = false;
    let mut out: Vec<String> = Vec::new();
    for line in conf.lines() {
        let t = line.trim();
        if t.starts_with("mon initial members") && t.contains('=') {
            out.push(mem_line.clone());
            saw_mem = true;
        } else if t.starts_with("mon host") && t.contains('=') {
            out.push(host_line.clone());
            saw_host = true;
        } else {
            out.push(line.to_string());
        }
    }
    if !saw_mem {
        out.push(mem_line);
    }
    if !saw_host {
        out.push(host_line);
    }
    out.join("\n") + "\n"
}

fn ceph_conf_list(conf: &str, key: &str) -> Vec<String> {
    conf.lines()
        .find_map(|l| {
            let (k, v) = l.split_once('=')?;
            if k.trim() == key {
                Some(
                    v.split(',')
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                        .map(String::from)
                        .collect(),
                )
            } else {
                None
            }
        })
        .unwrap_or_default()
}

pub async fn sync_ceph_to_cluster() -> Result<usize, String> {
    let cluster = load_cluster().ok_or_else(|| "Cluster not configured".to_string())?;
    if !std::path::Path::new("/etc/ceph/ceph.conf").exists() {
        return Err("Bootstrap Ceph MON on primary first".into());
    }
    let local_host = fs::read_to_string("/etc/hostname")
        .map(|s| s.trim().to_string())
        .unwrap_or_else(|_| "cerove".into());
    let mut conf = fs::read_to_string("/etc/ceph/ceph.conf").map_err(|e| e.to_string())?;
    let mut mon_members = ceph_conf_list(&conf, "mon initial members");
    let mut mon_hosts = ceph_conf_list(&conf, "mon host");
    let mut joined_peers: Vec<(String, String)> = Vec::new();
    let mut synced = 0usize;
    for node in &cluster.nodes {
        if node.name == local_host {
            continue;
        }
        let Ok(peer_name) = sanitize_tag(&node.name) else {
            continue;
        };
        let host = node
            .endpoint
            .trim_start_matches("https://")
            .trim_start_matches("http://")
            .split('/')
            .next()
            .unwrap_or("")
            .split(':')
            .next()
            .unwrap_or("")
            .to_string();
        if host.is_empty() || host == "127.0.0.1" || !host.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | ':' | '-')) {
            continue;
        }
        let _ = tokio::process::Command::new("ssh")
            .args(["-o", "BatchMode=yes", "-o", "ConnectTimeout=5", "-o", crate::cluster::cluster_ssh_strict(&host), "-o", crate::cluster::cluster_ssh_kh(&host), &format!("root@{host}"), "mkdir -p /etc/ceph /var/lib/ceph/bootstrap-osd"])
            .status()
            .await;
        for (src, dst) in [
            ("/etc/ceph/ceph.conf", "/etc/ceph/ceph.conf"),
            ("/etc/ceph/ceph.client.admin.keyring", "/etc/ceph/ceph.client.admin.keyring"),
            ("/etc/ceph/admin.secret", "/etc/ceph/admin.secret"),
            ("/var/lib/ceph/bootstrap-osd/ceph.keyring", "/var/lib/ceph/bootstrap-osd/ceph.keyring"),
        ] {
            if std::path::Path::new(src).exists() {
                let _ = tokio::process::Command::new("scp")
                    .args(["-o", "BatchMode=yes", "-o", "ConnectTimeout=5", "-o", crate::cluster::cluster_ssh_strict(&host), "-o", crate::cluster::cluster_ssh_kh(&host), src, &format!("root@{host}:{dst}")])
                    .status()
                    .await;
            }
        }
        let _ = tokio::process::Command::new("ssh")
            .args(["-o", "BatchMode=yes", "-o", "ConnectTimeout=5", "-o", crate::cluster::cluster_ssh_strict(&host), "-o", crate::cluster::cluster_ssh_kh(&host), &format!("root@{host}"), "chmod 600 /etc/ceph/admin.secret /var/lib/ceph/bootstrap-osd/ceph.keyring 2>/dev/null || true; chown -R ceph:ceph /var/lib/ceph /etc/ceph 2>/dev/null || true"])
            .status()
            .await;

        // Promote peer into a Ceph MON + MGR HA member when Ceph is installed and its MON keyring does not exist yet.
        let mon_state = tokio::process::Command::new("ssh")
            .args([
                "-o", "BatchMode=yes", "-o", "ConnectTimeout=5", "-o", crate::cluster::cluster_ssh_strict(&host), "-o", crate::cluster::cluster_ssh_kh(&host),
                &format!("root@{host}"),
                &format!("which ceph-mon >/dev/null 2>&1 || echo NO_CEPH; test -f '/var/lib/ceph/mon/ceph-{peer_name}/keyring' && echo HAS_MON || echo NEED_MON"),
            ])
            .output()
            .await;
        let state_txt = mon_state.map(|o| String::from_utf8_lossy(&o.stdout).to_string()).unwrap_or_default();
        if !state_txt.contains("NO_CEPH") && state_txt.contains("NEED_MON") {
            // Fetch monmap and mon keyring while cluster is still quorate; adding mon before mkfs deadlocks getmap.
            let add_out = tokio::process::Command::new("bash")
                .args([
                    "-c",
                    &format!(
                        "set -e; umask 077; \
                         timeout 20 ceph mon getmap -o /tmp/cero-monmap; \
                         timeout 20 ceph auth get mon. -o /tmp/cero-mon.keyring"
                    ),
                ])
                .output()
                .await
                .map_err(|e| format!("Failed preparing Ceph MON join for '{peer_name}': {e}"))?;
            if !add_out.status.success() {
                let _ = fs::remove_file("/tmp/cero-monmap");
                let _ = fs::remove_file("/tmp/cero-mon.keyring");
                return Err(format!("Ceph mon getmap failed for '{peer_name}': {}", String::from_utf8_lossy(&add_out.stderr).trim()));
            }
            let monmap_scp = tokio::process::Command::new("scp")
                .args(["-o", "BatchMode=yes", "-o", "ConnectTimeout=5", "-o", crate::cluster::cluster_ssh_strict(&host), "-o", crate::cluster::cluster_ssh_kh(&host), "/tmp/cero-monmap", "/tmp/cero-mon.keyring", &format!("root@{host}:/tmp/")])
                .status()
                .await;
            let _ = fs::remove_file("/tmp/cero-monmap");
            let _ = fs::remove_file("/tmp/cero-mon.keyring");
            if !matches!(monmap_scp, Ok(s) if s.success()) {
                return Err(format!("Failed copying Ceph monmap/keyring to '{peer_name}'"));
            }
            let mut next_members = mon_members.clone();
            if !next_members.iter().any(|m| m == &peer_name) {
                next_members.push(peer_name.clone());
            }
            let mut next_hosts = mon_hosts.clone();
            if !next_hosts.iter().any(|h| h == &host) {
                next_hosts.push(host.clone());
            }
            let next_conf = update_ceph_conf_mons(&conf, &next_members, &next_hosts);
            let _ = fs::write("/etc/ceph/ceph.conf", &next_conf);
            let _ = tokio::process::Command::new("scp")
                .args(["-o", "BatchMode=yes", "-o", "ConnectTimeout=5", "-o", crate::cluster::cluster_ssh_strict(&host), "-o", crate::cluster::cluster_ssh_kh(&host), "/etc/ceph/ceph.conf", &format!("root@{host}:/etc/ceph/ceph.conf")])
                .status()
                .await;
            let init_cmd = format!(
                "set -e; trap 'rm -f /tmp/cero-monmap /tmp/cero-mon.keyring' EXIT; umask 077; \
                 mkdir -p '/var/lib/ceph/mon/ceph-{peer_name}' '/var/lib/ceph/mgr/ceph-{peer_name}'; \
                 ceph-mon --mkfs -i '{peer_name}' --monmap /tmp/cero-monmap --keyring /tmp/cero-mon.keyring --public-addr '{host}'; \
                 chown -R ceph:ceph '/var/lib/ceph/mon/ceph-{peer_name}'; \
                 systemctl enable --now 'ceph-mon@{peer_name}'; \
                 for _ in $(seq 1 15); do timeout 5 ceph -s >/dev/null 2>&1 && break; sleep 1; done; \
                 timeout 20 ceph auth get-or-create 'mgr.{peer_name}' mon 'allow profile mgr' osd 'allow *' mds 'allow *' -o '/var/lib/ceph/mgr/ceph-{peer_name}/keyring'; \
                 chown -R ceph:ceph '/var/lib/ceph/mgr/ceph-{peer_name}'; \
                 systemctl enable --now 'ceph-mgr@{peer_name}'"
            );
            let mon_out = tokio::process::Command::new("ssh")
                .args(["-o", "BatchMode=yes", "-o", "ConnectTimeout=5", "-o", crate::cluster::cluster_ssh_strict(&host), "-o", crate::cluster::cluster_ssh_kh(&host), &format!("root@{host}"), &init_cmd])
                .output()
                .await
                .map_err(|e| format!("Failed starting Ceph MON/MGR on '{peer_name}': {e}"))?;
            if !mon_out.status.success() {
                let _ = fs::write("/etc/ceph/ceph.conf", &conf);
                return Err(format!("Ceph MON/MGR init failed on '{peer_name}': {}", String::from_utf8_lossy(&mon_out.stderr).trim()));
            }
            mon_members = next_members;
            mon_hosts = next_hosts;
            conf = next_conf;
        }
        joined_peers.push((peer_name, host));
        synced += 1;
    }
    if !joined_peers.is_empty() {
        let _ = tokio::process::Command::new("ceph").args(["mon", "enable-msgr2"]).status().await;
        for (_, host) in &joined_peers {
            let _ = tokio::process::Command::new("scp")
                .args(["-o", "BatchMode=yes", "-o", "ConnectTimeout=5", "-o", crate::cluster::cluster_ssh_strict(host), "-o", crate::cluster::cluster_ssh_kh(host), "/etc/ceph/ceph.conf", &format!("root@{host}:/etc/ceph/ceph.conf")])
                .status()
                .await;
        }
    }
    Ok(synced)
}

// --- Corosync Quorum ---

pub fn parse_corosync_expected_votes(raw: &str) -> usize {
    for line in raw.lines() {
        let t = line.trim();
        if let Some(rest) = t.strip_prefix("Expected votes:") {
            if let Ok(v) = rest.trim().parse::<usize>() {
                return v;
            }
        }
    }
    0
}

pub fn quorum_status() -> QuorumStatus {
    let Ok(out) = Command::new("corosync-quorumtool").arg("-s").output() else {
        return QuorumStatus {
            corosync_installed: false,
            quorate: false,
            expected_votes: 0,
            raw: "corosync not installed. Click 'Init Corosync Config' or apt install corosync.".into(),
        };
    };
    let text = String::from_utf8_lossy(&out.stdout).to_string();
    let quorate = text.contains("Quorate:          Yes") || text.contains("Quorate: Yes");
    let expected_votes = parse_corosync_expected_votes(&text);
    QuorumStatus {
        corosync_installed: true,
        quorate,
        expected_votes,
        raw: if text.trim().is_empty() {
            String::from_utf8_lossy(&out.stderr).trim().to_string()
        } else {
            text
        },
    }
}

const QDEVICE_FILE: &str = "/etc/cero-ve/qdevice.json";

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct QDeviceConfig {
    pub host: String,
    #[serde(default = "default_qdev_port")]
    pub port: u16,
    #[serde(default = "default_qdev_algo")]
    pub algorithm: String,
}

fn default_qdev_port() -> u16 {
    5403
}

fn default_qdev_algo() -> String {
    "ffsplit".into()
}

pub fn load_qdevice_config() -> Option<QDeviceConfig> {
    fs::read_to_string(QDEVICE_FILE)
        .ok()
        .and_then(|s| serde_json::from_str(&s).ok())
}

pub fn render_corosync_conf_with_qdevice(
    cluster: &crate::cluster::ClusterState,
    qdev: Option<&QDeviceConfig>,
) -> String {
    let mut conf = format!(
        "totem {{\n  version: 2\n  cluster_name: {}\n  transport: knet\n  crypto_cipher: aes256\n  crypto_hash: sha256\n}}\n\nnodelist {{\n",
        cluster.cluster_name
    );
    for (idx, n) in cluster.nodes.iter().enumerate() {
        let stripped = n
            .endpoint
            .trim_start_matches("https://")
            .trim_start_matches("http://")
            .split('/')
            .next()
            .unwrap_or("127.0.0.1");
        let addr = if let Some(v6) = stripped.strip_prefix('[') {
            v6.split(']').next().unwrap_or("127.0.0.1")
        } else {
            stripped.split(':').next().unwrap_or("127.0.0.1")
        };
        conf.push_str(&format!(
            "  node {{\n    ring0_addr: {addr}\n    name: {}\n    nodeid: {}\n  }}\n",
            n.name,
            idx + 1
        ));
    }
    if let Some(q) = qdev {
        conf.push_str(&format!(
            "}}\n\nquorum {{\n  provider: corosync_votequorum\n  device {{\n    model: net\n    votes: 1\n    net {{\n      host: {}\n      port: {}\n      algorithm: {}\n    }}\n  }}\n}}\n",
            q.host.trim(),
            q.port,
            q.algorithm.trim()
        ));
    } else if cluster.nodes.len() == 2 {
        conf.push_str("}\n\nquorum {\n  provider: corosync_votequorum\n  two_node: 1\n  wait_for_all: 1\n}\n");
    } else {
        conf.push_str("}\n\nquorum {\n  provider: corosync_votequorum\n}\n");
    }
    conf
}

pub fn render_corosync_conf() -> Result<String, String> {
    let cluster = load_cluster().ok_or_else(|| "Create a cluster first".to_string())?;
    let qdev = load_qdevice_config();
    Ok(render_corosync_conf_with_qdevice(&cluster, qdev.as_ref()))
}

pub fn configure_qdevice(host: &str, port: u16, algorithm: &str) -> Result<QDeviceConfig, String> {
    let h = host.trim();
    if h.is_empty() || h.starts_with('-') || !h.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | ':' | '-')) {
        return Err("Invalid QDevice host".into());
    }
    if port == 0 {
        return Err("Invalid QDevice port".into());
    }
    let algo = match algorithm.trim().to_ascii_lowercase().as_str() {
        "lms" => "lms",
        "ffsplit" | "" => "ffsplit",
        _ => return Err("QDevice algorithm must be 'ffsplit' or 'lms'".into()),
    };
    let cfg = QDeviceConfig {
        host: h.to_string(),
        port,
        algorithm: algo.into(),
    };
    let json = serde_json::to_string_pretty(&cfg).map_err(|e| e.to_string())?;
    crate::auth::write_secret_file(std::path::Path::new(QDEVICE_FILE), &json)?;
    Ok(cfg)
}

pub fn remove_qdevice() -> Result<(), String> {
    let _ = fs::remove_file(QDEVICE_FILE);
    Ok(())
}

pub fn qdevice_status() -> serde_json::Value {
    let installed = Command::new("which")
        .arg("corosync-qdevice")
        .output()
        .map(|o| o.status.success())
        .unwrap_or(false);
    let active = Command::new("systemctl")
        .args(["is-active", "corosync-qdevice"])
        .output()
        .map(|o| String::from_utf8_lossy(&o.stdout).trim() == "active")
        .unwrap_or(false);
    serde_json::json!({
        "installed": installed,
        "active": active,
        "config": load_qdevice_config(),
    })
}

pub fn init_corosync() -> Result<String, String> {
    let conf = render_corosync_conf()?;
    let _ = fs::create_dir_all("/etc/corosync");
    if !std::path::Path::new("/etc/corosync/authkey").exists() {
        let kg = Command::new("corosync-keygen")
            .arg("-l")
            .output()
            .map_err(|e| format!("corosync-keygen failed: {e}"))?;
        if !kg.status.success() {
            return Err(format!(
                "corosync-keygen failed: {}",
                String::from_utf8_lossy(&kg.stderr).trim()
            ));
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = fs::set_permissions("/etc/corosync/authkey", fs::Permissions::from_mode(0o400));
        }
    }
    fs::write("/etc/corosync/corosync.conf", &conf)
        .map_err(|e| format!("Failed writing /etc/corosync/corosync.conf: {e}"))?;
    let _ = Command::new("systemctl").args(["enable", "corosync"]).status();
    let rs = Command::new("systemctl")
        .args(["restart", "corosync"])
        .output()
        .map_err(|e| format!("systemctl restart corosync failed: {e}"))?;
    if !rs.status.success() {
        return Err(format!(
            "Failed restarting corosync: {}",
            String::from_utf8_lossy(&rs.stderr).trim()
        ));
    }
    Ok(conf)
}

pub fn read_or_render_corosync_conf() -> serde_json::Value {
    let path = "/etc/corosync/corosync.conf";
    if let Ok(text) = fs::read_to_string(path) {
        return serde_json::json!({ "path": path, "exists": true, "conf": text });
    }
    match render_corosync_conf() {
        Ok(preview) => serde_json::json!({ "path": path, "exists": false, "conf": preview }),
        Err(e) => serde_json::json!({ "path": path, "exists": false, "conf": "", "message": e }),
    }
}

pub fn ceph_crush_and_logs() -> serde_json::Value {
    let installed = Command::new("which")
        .arg("ceph")
        .output()
        .map(|o| o.status.success())
        .unwrap_or(false);
    if !installed {
        return serde_json::json!({
            "installed": false,
            "crush": "",
            "logs": "",
            "message": "Ceph CLI not installed on host"
        });
    }
    let crush = Command::new("ceph")
        .args(["osd", "tree"])
        .output()
        .map(|o| {
            let s = String::from_utf8_lossy(&o.stdout).trim().to_string();
            if s.is_empty() { String::from_utf8_lossy(&o.stderr).trim().to_string() } else { s }
        })
        .unwrap_or_default();
    let logs = Command::new("ceph")
        .args(["log", "last", "30"])
        .output()
        .map(|o| {
            let s = String::from_utf8_lossy(&o.stdout).trim().to_string();
            if s.is_empty() { String::from_utf8_lossy(&o.stderr).trim().to_string() } else { s }
        })
        .unwrap_or_default();
    serde_json::json!({ "installed": true, "crush": crush, "logs": logs, "message": "ok" })
}

pub fn validate_ceph_scrub_target(target: &str) -> Result<String, String> {
    let t = target.trim();
    if t.is_empty() || t == "all" || t == "*" {
        return Ok("*".into());
    }
    if let Some(id_s) = t.strip_prefix("osd.") {
        if !id_s.is_empty() && id_s.chars().all(|c| c.is_ascii_digit()) {
            return Ok(t.to_string());
        }
    }
    if let Some((pool_s, pg_hex)) = t.split_once('.') {
        if !pool_s.is_empty()
            && !pg_hex.is_empty()
            && pool_s.chars().all(|c| c.is_ascii_digit())
            && pg_hex.chars().all(|c| c.is_ascii_hexdigit())
        {
            return Ok(t.to_string());
        }
    }
    Err("Invalid scrub target (use 'all', 'osd.<id>', or '<pool>.<pg>')".into())
}

pub fn ceph_scrub(target: &str, deep: bool) -> Result<String, String> {
    let clean = validate_ceph_scrub_target(target)?;
    let verb = if deep { "deep-scrub" } else { "scrub" };
    let args: Vec<&str> = if clean == "*" {
        vec!["osd", verb, "*"]
    } else if clean.starts_with("osd.") {
        vec!["osd", verb, &clean]
    } else {
        vec!["pg", verb, &clean]
    };
    let out = Command::new("ceph")
        .args(&args)
        .output()
        .map_err(|e| format!("ceph CLI unavailable: {e}"))?;
    if !out.status.success() {
        let err = String::from_utf8_lossy(&out.stderr).trim().to_string();
        return Err(if err.is_empty() { format!("ceph {} failed", args.join(" ")) } else { err });
    }
    Ok(format!("Ceph {verb} requested for {clean}"))
}

pub fn ceph_rgw_status() -> serde_json::Value {
    let rgw_installed = Command::new("which")
        .arg("radosgw")
        .output()
        .map(|o| o.status.success())
        .unwrap_or(false);
    let rgw_active = Command::new("systemctl")
        .args(["is-active", "ceph-radosgw.target"])
        .output()
        .map(|o| String::from_utf8_lossy(&o.stdout).trim() == "active")
        .unwrap_or(false);
    let status_json = Command::new("timeout")
        .args(["-k", "2", "5", "ceph", "status", "-f", "json"])
        .output()
        .ok()
        .filter(|o| o.status.success())
        .and_then(|o| serde_json::from_slice::<serde_json::Value>(&o.stdout).ok());
    let pgmap = status_json.as_ref().and_then(|v| v.get("pgmap")).cloned();
    let monmap = status_json.as_ref().and_then(|v| v.get("monmap")).cloned();
    let mgrmap = status_json.as_ref().and_then(|v| v.get("mgrmap")).cloned();
    let health = status_json
        .as_ref()
        .and_then(|v| v.get("health").and_then(|h| h.get("status")))
        .and_then(|v| v.as_str())
        .unwrap_or("UNAVAILABLE");
    serde_json::json!({
        "rgw_installed": rgw_installed,
        "rgw_active": rgw_active,
        "health": health,
        "mon_count": monmap.as_ref().and_then(|m| m.get("num_mons")).and_then(|v| v.as_u64()).unwrap_or(0),
        "mgr_active": mgrmap.as_ref().and_then(|m| m.get("available")).and_then(|v| v.as_bool()).unwrap_or(false),
        "pg_summary": pgmap,
    })
}

pub fn validate_rbd_mirror_pool_mode(mode: &str) -> Result<&'static str, String> {
    match mode.trim().to_ascii_lowercase().as_str() {
        "disabled" => Ok("disabled"),
        "image" => Ok("image"),
        "pool" => Ok("pool"),
        other => Err(format!("Unsupported RBD mirror mode '{other}' (use disabled, image, or pool)")),
    }
}

pub fn ceph_rbd_mirror_status(pool: &str) -> Result<serde_json::Value, String> {
    let clean = crate::kvm::sanitize_tag(pool)?;
    let out = Command::new("timeout")
        .args(["-k", "2", "10", "rbd", "mirror", "pool", "status", &clean, "--format", "json"])
        .output()
        .map_err(|e| format!("rbd mirror pool status failed: {e}"))?;
    if !out.status.success() {
        return Err(String::from_utf8_lossy(&out.stderr).trim().to_string());
    }
    serde_json::from_slice(&out.stdout).map_err(|e| format!("Invalid rbd mirror JSON: {e}"))
}

pub fn ceph_rbd_mirror_enable(pool: &str, mode: &str) -> Result<String, String> {
    let clean = crate::kvm::sanitize_tag(pool)?;
    let m = validate_rbd_mirror_pool_mode(mode)?;
    let out = if m == "disabled" {
        Command::new("timeout").args(["-k", "2", "15", "rbd", "mirror", "pool", "disable", &clean]).output()
    } else {
        Command::new("timeout").args(["-k", "2", "15", "rbd", "mirror", "pool", "enable", &clean, m]).output()
    }
    .map_err(|e| format!("rbd mirror command failed: {e}"))?;
    if !out.status.success() {
        return Err(String::from_utf8_lossy(&out.stderr).trim().to_string());
    }
    Ok(format!("Set RBD mirror mode on pool '{clean}' to '{m}'"))
}

// --- External Auth Realms (LDAP / AD / OIDC) ---

pub fn list_realms() -> Vec<AuthRealm> {
    let mut list: Vec<AuthRealm> = fs::read_to_string(REALMS_FILE)
        .ok()
        .and_then(|s| serde_json::from_str(&s).ok())
        .unwrap_or_default();
    for r in &mut list {
        r.client_secret = crate::auth::unseal_secret_or_empty(&r.client_secret, "realms.client_secret");
    }
    list
}

fn save_realms(list: &[AuthRealm]) -> Result<(), String> {
    let mut disk = list.to_vec();
    for r in &mut disk {
        r.client_secret = crate::auth::seal_secret(&r.client_secret)?;
    }
    let json = serde_json::to_string_pretty(&disk).map_err(|e| e.to_string())?;
    crate::auth::write_secret_file(std::path::Path::new(REALMS_FILE), &json)
}

pub fn add_realm(req: AddRealmRequest) -> Result<AuthRealm, String> {
    let name = sanitize_tag(&req.name)?;
    let kind = match req.kind.trim() {
        "ldap" | "ad" | "oidc" => req.kind.trim().to_string(),
        _ => return Err("Realm type must be ldap, ad, or oidc".into()),
    };
    let endpoint = crate::auth::validate_realm_endpoint(&kind, &req.endpoint)?;
    let mut list = list_realms();
    if list.iter().any(|r| r.name == name) {
        return Err(format!("Realm '{name}' already exists"));
    }
    let ca_cert_path = crate::auth::validate_ca_cert_path(req.ca_cert_path.as_deref().unwrap_or(""))?;
    let item = AuthRealm {
        name,
        kind,
        endpoint,
        base_dn_or_client: req.base_dn_or_client.trim().to_string(),
        client_secret: req.client_secret.unwrap_or_default().trim().to_string(),
        default_role: req.default_role.unwrap_or_else(|| "PVEAuditor".into()),
        tls_verify: req.tls_verify.unwrap_or(true),
        ca_cert_path,
        group_role_map: req.group_role_map.unwrap_or_default(),
    };
    list.push(item.clone());
    save_realms(&list)?;
    Ok(item)
}

pub fn delete_realm(name: &str) -> Result<(), String> {
    let mut list = list_realms();
    list.retain(|r| r.name != name);
    save_realms(&list)
}

// --- ACME / Let's Encrypt TLS ---

pub fn get_acme_config() -> AcmeConfig {
    let mut cfg: AcmeConfig = fs::read_to_string(ACME_FILE)
        .ok()
        .and_then(|s| serde_json::from_str(&s).ok())
        .unwrap_or_default();
    cfg.dns_api_token = crate::auth::unseal_secret_or_empty(&cfg.dns_api_token, "acme.dns_api_token");
    cfg
}

pub fn save_acme_config(mut cfg: AcmeConfig) -> Result<AcmeConfig, String> {
    let domain = cfg.domain.trim();
    if !domain.is_empty()
        && !domain
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '*'))
    {
        return Err("Invalid domain name".into());
    }
    cfg.challenge_type = if cfg.challenge_type.trim() == "dns-01" {
        "dns-01".into()
    } else {
        "http-01".into()
    };
    let mut disk = cfg.clone();
    disk.dns_api_token = crate::auth::seal_secret(&disk.dns_api_token)?;
    let json = serde_json::to_string_pretty(&disk).map_err(|e| e.to_string())?;
    crate::auth::write_secret_file(std::path::Path::new(ACME_FILE), &json)?;
    Ok(cfg)
}

pub async fn renew_acme_cert() -> Result<String, String> {
    let cfg = get_acme_config();
    let domain = cfg.domain.trim();
    let email = cfg.email.trim();
    if domain.is_empty() || email.is_empty() || !email.contains('@') || email.starts_with('-') || domain.starts_with('-') {
        return Err("Configure valid ACME domain and email first".into());
    }
    let mut args: Vec<String> = vec![
        "certonly".into(),
        "--non-interactive".into(),
        "--agree-tos".into(),
        "-m".into(),
        email.into(),
        "-d".into(),
        domain.into(),
    ];
    if cfg.challenge_type == "dns-01" {
        let cred_file = "/etc/cero-ve/acme-dns.ini";
        match cfg.dns_provider.trim().to_lowercase().as_str() {
            "cloudflare" => {
                crate::auth::write_secret_file(std::path::Path::new(cred_file), &format!("dns_cloudflare_api_token = {}\n", cfg.dns_api_token.trim()))?;
                args.extend([
                    "--dns-cloudflare".to_string(),
                    "--dns-cloudflare-credentials".to_string(),
                    cred_file.to_string(),
                ]);
            }
            "digitalocean" => {
                crate::auth::write_secret_file(std::path::Path::new(cred_file), &format!("dns_digitalocean_token = {}\n", cfg.dns_api_token.trim()))?;
                args.extend([
                    "--dns-digitalocean".to_string(),
                    "--dns-digitalocean-credentials".to_string(),
                    cred_file.to_string(),
                ]);
            }
            "route53" => {
                args.push("--dns-route53".into());
            }
            "rfc2136" => {
                crate::auth::write_secret_file(std::path::Path::new(cred_file), &format!("{}\n", cfg.dns_api_token.trim()))?;
                args.extend([
                    "--dns-rfc2136".to_string(),
                    "--dns-rfc2136-credentials".to_string(),
                    cred_file.to_string(),
                ]);
            }
            other => {
                return Err(format!("Unsupported DNS-01 provider '{other}' (use cloudflare, digitalocean, route53, or rfc2136)"));
            }
        }
    } else {
        args.push("--standalone".into());
    }
    let out = tokio::process::Command::new("certbot")
        .args(&args)
        .output()
        .await
        .map_err(|e| format!("certbot not installed or failed: {e}"))?;
    if !out.status.success() {
        return Err(String::from_utf8_lossy(&out.stderr).trim().to_string());
    }
    let cert_dir = cfg.domain.trim().trim_start_matches("*.");
    let live = format!("/etc/letsencrypt/live/{cert_dir}");
    let _ = fs::create_dir_all("/etc/cero-ve/tls");
    fs::copy(format!("{live}/fullchain.pem"), "/etc/cero-ve/tls/cert.pem")
        .map_err(|e| format!("copy cert failed: {e}"))?;
    fs::copy(format!("{live}/privkey.pem"), "/etc/cero-ve/tls/key.pem")
        .map_err(|e| format!("copy key failed: {e}"))?;
    let _ = Command::new("chown")
        .args(["-R", "cero:cero", "/etc/cero-ve/tls"])
        .status();
    tokio::spawn(async {
        tokio::time::sleep(std::time::Duration::from_millis(500)).await;
        let _ = tokio::process::Command::new("systemctl")
            .args(["restart", "--no-block", "cero-proxy"])
            .status()
            .await;
    });
    Ok(format!("ACME ({}) certificate renewed for {}", cfg.challenge_type, cfg.domain))
}

/// Checks TLS cert expiry once daily; renews via ACME only when < 30 days remain.
pub async fn maybe_auto_renew_acme() -> Result<Option<String>, String> {
    let cfg = get_acme_config();
    if cfg.domain.trim().is_empty() || cfg.email.trim().is_empty() {
        return Ok(None);
    }
    let cert = "/etc/cero-ve/tls/cert.pem";
    if !std::path::Path::new(cert).exists() {
        return Ok(None);
    }
    let ok = tokio::process::Command::new("openssl")
        .args(["x509", "-checkend", "2592000", "-noout", "-in", cert])
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .status()
        .await
        .map(|s| s.success())
        .unwrap_or(true);
    if ok {
        return Ok(None);
    }
    renew_acme_cert().await.map(Some)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validates_ceph_osd_and_pool_ops() {
        assert!(validate_ceph_osd_action("out", None).is_ok());
        assert!(validate_ceph_osd_action("reweight", Some(1.5)).is_ok());
        assert!(validate_ceph_osd_action("reweight", Some(-0.1)).is_err());
        assert!(validate_ceph_osd_action("reweight", None).is_err());
        assert!(validate_ceph_osd_action("format", None).is_err());
        assert!(validate_ceph_pool_update(&UpdateCephPoolRequest { size: Some(3), min_size: Some(2), pg_num: Some(64) }).is_ok());
        assert!(validate_ceph_pool_update(&UpdateCephPoolRequest { size: Some(2), min_size: Some(3), pg_num: None }).is_err());
        assert!(validate_ceph_pool_update(&UpdateCephPoolRequest { size: None, min_size: None, pg_num: None }).is_err());
    }

    #[test]
    fn picks_ceph_mon_ip_by_subnet() {
        let ips = vec!["10.0.2.16".into(), "192.168.56.11".into()];
        assert_eq!(pick_ceph_mon_ip(&ips, "192.168.56.0/24"), "192.168.56.11");
        assert_eq!(pick_ceph_mon_ip(&ips, ""), "10.0.2.16");
        assert_eq!(pick_ceph_mon_ip(&["127.0.0.1".into()], ""), "127.0.0.1");
    }

    #[test]
    fn validates_ceph_scrub_targets() {
        assert_eq!(validate_ceph_scrub_target("all").unwrap(), "*");
        assert_eq!(validate_ceph_scrub_target("osd.0").unwrap(), "osd.0");
        assert_eq!(validate_ceph_scrub_target("2.1f").unwrap(), "2.1f");
        assert!(validate_ceph_scrub_target("--force").is_err());
        assert!(validate_ceph_scrub_target("osd.abc").is_err());
    }

    #[test]
    fn updates_ceph_conf_mon_members_and_hosts() {
        let base = "[global]\nfsid = abc\nmon initial members = lab1\nmon host = 192.168.56.21\n";
        let out = update_ceph_conf_mons(
            base,
            &["lab1".into(), "lab2".into(), "lab3".into()],
            &["192.168.56.21".into(), "192.168.56.22".into(), "192.168.56.23".into()],
        );
        assert!(out.contains("mon initial members = lab1, lab2, lab3"));
        assert!(out.contains("mon host = 192.168.56.21, 192.168.56.22, 192.168.56.23"));
    }
}
