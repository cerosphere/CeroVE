use serde::{Deserialize, Serialize};
use std::fs;
use std::path::Path;
use std::process::Command;

use crate::kvm::{sanitize_tag, DATA_ROOT};

const POOLS_FILE: &str = "/etc/cero-ve/storage.json";

fn default_pool_true() -> bool {
    true
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StoragePool {
    pub id: String,
    pub kind: String,
    pub target: String,
    pub mountpoint: String,
    pub content: String,
    #[serde(default = "default_pool_true")]
    pub enabled: bool,
    #[serde(default)]
    pub used_bytes: u64,
    #[serde(default)]
    pub total_bytes: u64,
}

#[derive(Debug, Deserialize)]
pub struct UpdatePoolRequest {
    pub content: Option<String>,
    pub enabled: Option<bool>,
}

#[derive(Debug, Deserialize)]
pub struct AddPoolRequest {
    pub id: String,
    pub kind: String,
    pub target: String,
    pub content: Option<String>,
    pub username: Option<String>,
    pub password: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct ZfsPoolInfo {
    pub name: String,
    pub size: String,
    pub alloc: String,
    pub free: String,
    pub health: String,
}

fn load_custom_pools() -> Vec<StoragePool> {
    fs::read_to_string(POOLS_FILE)
        .ok()
        .and_then(|s| serde_json::from_str(&s).ok())
        .unwrap_or_default()
}

fn save_custom_pools(list: &[StoragePool]) -> Result<(), String> {
    let json = serde_json::to_string_pretty(list).map_err(|e| e.to_string())?;
    crate::auth::write_secret_file(std::path::Path::new(POOLS_FILE), &json)
}

pub fn pool_root(storage_id: Option<&str>) -> std::path::PathBuf {
    pool_root_checked(storage_id).unwrap_or_else(|_| std::path::PathBuf::from(DATA_ROOT))
}

pub fn pool_root_checked(storage_id: Option<&str>) -> Result<std::path::PathBuf, String> {
    let id = storage_id.map(str::trim).unwrap_or("local");
    if id.is_empty() || id == "local" {
        return Ok(std::path::PathBuf::from(DATA_ROOT));
    }
    let p = load_custom_pools()
        .into_iter()
        .find(|p| p.id == id)
        .ok_or_else(|| format!("Storage pool '{id}' not found"))?;
    if !p.enabled {
        return Err(format!("Storage pool '{id}' is disabled"));
    }
    if p.kind == "lvmthin" || p.kind == "rbd" || p.mountpoint.starts_with("/dev/") || p.mountpoint.starts_with("rbd:") {
        return Err(format!("Storage pool '{id}' ({}) is block/object storage, not file-backed", p.kind));
    }
    if p.mountpoint.is_empty() {
        return Err(format!("Storage pool '{id}' has no mountpoint"));
    }
    Ok(std::path::PathBuf::from(p.mountpoint))
}

pub fn is_shared_storage_kind(kind: &str) -> bool {
    matches!(kind, "nfs" | "cifs" | "rbd" | "cephfs")
}

pub fn is_shared_storage(storage_id: &str) -> bool {
    let id = storage_id.trim();
    if id.is_empty() || id == "local" {
        return false;
    }
    load_custom_pools()
        .into_iter()
        .find(|p| p.id == id)
        .map(|p| is_shared_storage_kind(&p.kind))
        .unwrap_or(false)
}

pub fn is_shared_volume_path_in_pools(path: &str, pools: &[StoragePool]) -> bool {
    let p_trimmed = path.trim();
    if p_trimmed.is_empty() {
        return false;
    }
    if p_trimmed.starts_with("rbd:") {
        return true;
    }
    pools.iter().any(|pool| {
        if !is_shared_storage_kind(&pool.kind) || pool.mountpoint.trim().is_empty() {
            return false;
        }
        let mp = pool.mountpoint.trim().trim_end_matches('/');
        !mp.is_empty() && (p_trimmed == mp || p_trimmed.starts_with(&format!("{mp}/")))
    })
}

pub fn is_shared_volume_path(path: &str) -> bool {
    is_shared_volume_path_in_pools(path, &load_custom_pools())
}

/// Ensures all enabled remote storage pools (NFS/CIFS/CephFS) present in storage.json are mounted locally.
pub fn ensure_remote_pools_mounted() -> usize {
    let mut mounted = 0usize;
    for p in load_custom_pools() {
        if !p.enabled || !matches!(p.kind.as_str(), "nfs" | "cifs" | "cephfs") || p.mountpoint.trim().is_empty() {
            continue;
        }
        let already = Command::new("mountpoint")
            .args(["-q", &p.mountpoint])
            .status()
            .map(|s| s.success())
            .unwrap_or(false);
        if already {
            continue;
        }
        let _ = fs::create_dir_all(&p.mountpoint);
        let ok = if p.kind == "nfs" {
            let st = Command::new("timeout")
                .args(["8", "mount", "-t", "nfs", "-o", "hard,timeo=150,retrans=3", &p.target, &p.mountpoint])
                .status()
                .map(|s| s.success())
                .unwrap_or(false);
            if st {
                persist_fstab_pool(&p.id, &format!("{} {} nfs defaults,_netdev 0 0 # cero-pool:{}", p.target, p.mountpoint, p.id));
            }
            st
        } else if p.kind == "cephfs" {
            let fs_name = p.id.strip_prefix("cephfs-").unwrap_or(&p.id);
            let st = if Path::new("/etc/ceph/admin.secret").exists() {
                let mon_host = fs::read_to_string("/etc/ceph/ceph.conf")
                    .ok()
                    .and_then(|c| c.lines().find_map(|l| l.trim().strip_prefix("mon host").and_then(|r| r.split('=').nth(1)).map(|s| s.trim().to_string())))
                    .unwrap_or_default();
                let src = if mon_host.is_empty() { ":/".to_string() } else { format!("{mon_host}:/") };
                let opts = format!("name=admin,secretfile=/etc/ceph/admin.secret,fs={fs_name}");
                Command::new("timeout")
                    .args(["8", "mount", "-t", "ceph", &src, &p.mountpoint, "-o", &opts])
                    .status()
                    .map(|s| s.success())
                    .unwrap_or(false)
            } else {
                false
            };
            if st {
                persist_fstab_pool(&p.id, &format!(":/ {} ceph name=admin,secretfile=/etc/ceph/admin.secret,fs={fs_name},_netdev 0 0 # cero-pool:{}", p.mountpoint, p.id));
            }
            st
        } else {
            let cf = format!("/etc/cero-ve/cifs-{}.cred", p.id);
            let opts = if Path::new(&cf).exists() {
                format!("credentials={cf}")
            } else {
                "guest".to_string()
            };
            let st = Command::new("timeout")
                .args(["8", "mount", "-t", "cifs", &p.target, &p.mountpoint, "-o", &opts])
                .status()
                .map(|s| s.success())
                .unwrap_or(false);
            if st {
                persist_fstab_pool(&p.id, &format!("{} {} cifs {opts},_netdev 0 0 # cero-pool:{}", p.target, p.mountpoint, p.id));
            }
            st
        };
        if ok {
            mounted += 1;
        }
    }
    mounted
}

fn mount_usage(path: &str) -> (u64, u64) {
    if path.starts_with("/dev/") || path.starts_with("rbd:") || path.is_empty() {
        return (0, 0);
    }
    let Ok(out) = Command::new("timeout")
        .args(["5", "df", "-B1", "--output=used,size", path])
        .output()
    else {
        return (0, 0);
    };
    if !out.status.success() {
        return (0, 0);
    }
    if let Some(line) = String::from_utf8_lossy(&out.stdout).lines().nth(1) {
        let cols: Vec<&str> = line.split_whitespace().collect();
        if cols.len() >= 2 {
            let u = cols[0].parse::<u64>().unwrap_or(0);
            let t = cols[1].parse::<u64>().unwrap_or(0);
            return (u, t);
        }
    }
    (0, 0)
}

fn pool_usage(pool: &StoragePool) -> (u64, u64) {
    if pool.kind == "lvmthin" {
        if let Ok(out) = Command::new("lvs").args(["--noheadings", "--units", "b", "--nosuffix", "-o", "lv_size,data_percent", &pool.target]).output() {
            if out.status.success() {
                let s = String::from_utf8_lossy(&out.stdout);
                let cols: Vec<&str> = s.split_whitespace().collect();
                if cols.len() >= 2 {
                    let tot = cols[0].trim().parse::<f64>().unwrap_or(0.0) as u64;
                    let pct = cols[1].trim().parse::<f64>().unwrap_or(0.0);
                    return (((tot as f64) * pct / 100.0) as u64, tot);
                }
            }
        }
        return (0, 0);
    }
    if pool.kind == "rbd" {
        if let Ok(out) = Command::new("timeout").args(["-k", "2", "5", "ceph", "df", "-f", "json"]).output() {
            if out.status.success() {
                if let Ok(v) = serde_json::from_slice::<serde_json::Value>(&out.stdout) {
                    if let Some(arr) = v.get("pools").and_then(|x| x.as_array()) {
                        if let Some(hit) = arr.iter().find(|p| p.get("name").and_then(|n| n.as_str()) == Some(pool.target.as_str())) {
                            let used = hit.pointer("/stats/bytes_used").and_then(|x| x.as_u64()).unwrap_or(0);
                            let avail = hit.pointer("/stats/max_avail").and_then(|x| x.as_u64()).unwrap_or(0);
                            return (used, used.saturating_add(avail));
                        }
                    }
                }
            }
        }
        return (0, 0);
    }
    mount_usage(&pool.mountpoint)
}

pub fn list_pools() -> Vec<StoragePool> {
    let mut out = vec![StoragePool {
        id: "local".into(),
        kind: "dir".into(),
        target: DATA_ROOT.into(),
        mountpoint: DATA_ROOT.into(),
        content: "images, isos, backups, templates".into(),
        enabled: true,
        used_bytes: 0,
        total_bytes: 0,
    }];
    out.extend(load_custom_pools());
    for p in &mut out {
        if p.enabled {
            let (u, t) = pool_usage(p);
            p.used_bytes = u;
            p.total_bytes = t;
        }
    }
    out
}

fn persist_fstab_pool(id: &str, fstab_line: &str) {
    let raw = fs::read_to_string("/etc/fstab").unwrap_or_default();
    let tag = format!("# cero-pool:{id}");
    let mut lines: Vec<&str> = raw.lines().filter(|l| !l.contains(&tag)).collect();
    lines.push(fstab_line);
    let _ = fs::write("/etc/fstab", format!("{}\n", lines.join("\n")));
}

fn remove_fstab_pool(id: &str) {
    let Ok(raw) = fs::read_to_string("/etc/fstab") else { return };
    let tag = format!("# cero-pool:{id}");
    let lines: Vec<&str> = raw.lines().filter(|l| !l.contains(&tag)).collect();
    let _ = fs::write("/etc/fstab", format!("{}\n", lines.join("\n")));
}

pub fn add_pool(req: AddPoolRequest) -> Result<StoragePool, String> {
    let id = sanitize_tag(&req.id)?;
    if id == "local" {
        return Err("Cannot overwrite built-in 'local' pool".into());
    }
    let kind = match req.kind.trim() {
        "dir" | "nfs" | "cifs" | "zfs" | "lvmthin" | "rbd" | "cephfs" => req.kind.trim().to_string(),
        _ => return Err("Storage type must be dir, nfs, cifs, zfs, lvmthin, rbd, or cephfs".into()),
    };
    let target = req.target.trim().to_string();
    if target.is_empty() || target.contains('\n') || target.contains('\r') || target.chars().any(char::is_whitespace) {
        return Err("Invalid storage target (no spaces or newlines)".into());
    }
    let mut list = load_custom_pools();
    if list.iter().any(|p| p.id == id) {
        return Err(format!("Storage pool '{id}' already exists"));
    }

    let mountpoint = match kind.as_str() {
        "dir" => {
            if !target.starts_with('/') || target.contains("..") {
                return Err("Directory pool path must be an absolute path without '..'".into());
            }
            let norm = target.trim_end_matches('/');
            let forbidden = ["", "/", "/bin", "/boot", "/dev", "/etc", "/lib", "/lib64", "/proc", "/root", "/run", "/sbin", "/sys", "/usr", "/var/lib/cero-ve"];
            if forbidden.iter().any(|f| norm == *f) {
                return Err(format!("Refusing to use protected system directory '{target}' as storage pool"));
            }
            fs::create_dir_all(&target).map_err(|e| format!("Failed creating {target}: {e}"))?;
            target.clone()
        }
        "nfs" => {
            let mp = format!("/mnt/cero-storage/{id}");
            fs::create_dir_all(&mp).map_err(|e| e.to_string())?;
            let out = Command::new("timeout")
                .args(["15", "mount", "-t", "nfs", "-o", "hard,timeo=150,retrans=3", &target, &mp])
                .output()
                .map_err(|e| format!("mount nfs failed: {e}"))?;
            if !out.status.success() {
                return Err(String::from_utf8_lossy(&out.stderr).trim().to_string());
            }
            persist_fstab_pool(&id, &format!("{target} {mp} nfs defaults,_netdev 0 0 # cero-pool:{id}"));
            mp
        }
        "cifs" => {
            let mp = format!("/mnt/cero-storage/{id}");
            fs::create_dir_all(&mp).map_err(|e| e.to_string())?;
            let mut cred_file: Option<String> = None;
            let opts = match (
                req.username.as_deref().map(str::trim).filter(|s| !s.is_empty()),
                req.password.as_deref(),
            ) {
                (Some(u), Some(p)) => {
                    if u.contains('\n') || u.contains('\r') || u.contains(',') || u.chars().any(char::is_whitespace)
                        || p.contains('\n') || p.contains('\r')
                    {
                        return Err("CIFS credentials cannot contain newlines, commas in username, or whitespace in username".into());
                    }
                    let cf = format!("/etc/cero-ve/cifs-{id}.cred");
                    crate::auth::write_secret_file(Path::new(&cf), &format!("username={u}\npassword={p}\n"))
                        .map_err(|e| e.to_string())?;
                    cred_file = Some(cf.clone());
                    format!("credentials={cf}")
                }
                _ => "guest".into(),
            };
            let out = Command::new("timeout")
                .args(["15", "mount", "-t", "cifs", &target, &mp, "-o", &opts])
                .output()
                .map_err(|e| format!("mount cifs failed: {e}"))?;
            if !out.status.success() {
                if let Some(cf) = cred_file {
                    let _ = fs::remove_file(cf);
                }
                return Err(String::from_utf8_lossy(&out.stderr).trim().to_string());
            }
            persist_fstab_pool(&id, &format!("{target} {mp} cifs {opts},_netdev 0 0 # cero-pool:{id}"));
            mp
        }
        "zfs" => {
            let zpool = target.trim_matches('/');
            Command::new("zfs")
                .args(["get", "-H", "-o", "value", "mountpoint", zpool])
                .output()
                .ok()
                .filter(|o| o.status.success())
                .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string())
                .filter(|m| !m.is_empty() && m != "none" && m != "-")
                .unwrap_or_else(|| format!("/{zpool}"))
        }
        "rbd" => format!("rbd:{target}"),
        "cephfs" => {
            fs::create_dir_all(&target).map_err(|e| format!("Failed creating CephFS dir {target}: {e}"))?;
            target.clone()
        }
        _ => format!("/dev/{target}"),
    };

    let pool = StoragePool {
        id,
        kind,
        target,
        mountpoint,
        content: req
            .content
            .filter(|c| !c.trim().is_empty())
            .unwrap_or_else(|| "images, backups".into()),
        enabled: true,
        used_bytes: 0,
        total_bytes: 0,
    };
    list.push(pool.clone());
    save_custom_pools(&list)?;
    Ok(pool)
}

pub fn update_pool(id: &str, req: UpdatePoolRequest) -> Result<StoragePool, String> {
    let clean = sanitize_tag(id)?;
    if clean == "local" {
        return Err("Built-in 'local' pool cannot be modified here".into());
    }
    let mut list = load_custom_pools();
    let pool = list
        .iter_mut()
        .find(|p| p.id == clean)
        .ok_or_else(|| format!("Storage pool '{clean}' not found"))?;
    if let Some(ref c) = req.content {
        if !c.trim().is_empty() {
            pool.content = c.trim().to_string();
        }
    }
    if let Some(en) = req.enabled {
        pool.enabled = en;
    }
    let out = pool.clone();
    save_custom_pools(&list)?;
    Ok(out)
}

pub fn delete_pool(id: &str) -> Result<(), String> {
    if id == "local" {
        return Err("Cannot delete built-in 'local' pool".into());
    }
    let mut list = load_custom_pools();
    if let Some(pool) = list.iter().find(|p| p.id == id) {
        if (pool.kind == "nfs" || pool.kind == "cifs" || pool.kind == "cephfs") && Path::new(&pool.mountpoint).exists() {
            let _ = Command::new("umount").arg(&pool.mountpoint).status();
            remove_fstab_pool(id);
        }
        let _ = fs::remove_file(format!("/etc/cero-ve/cifs-{id}.cred"));
    }
    list.retain(|p| p.id != id);
    save_custom_pools(&list)
}

pub fn list_zfs_pools() -> Vec<ZfsPoolInfo> {
    let Ok(out) = Command::new("zpool")
        .args(["list", "-H", "-o", "name,size,alloc,free,health"])
        .output()
    else {
        return Vec::new();
    };
    if !out.status.success() {
        return Vec::new();
    }
    String::from_utf8_lossy(&out.stdout)
        .lines()
        .filter_map(|line| {
            let cols: Vec<&str> = line.split('\t').collect();
            if cols.len() >= 5 {
                Some(ZfsPoolInfo {
                    name: cols[0].into(),
                    size: cols[1].into(),
                    alloc: cols[2].into(),
                    free: cols[3].into(),
                    health: cols[4].into(),
                })
            } else {
                None
            }
        })
        .collect()
}

pub fn zfs_scrub(pool: &str) -> Result<String, String> {
    let clean = sanitize_tag(pool)?;
    let out = Command::new("zpool")
        .args(["scrub", &clean])
        .output()
        .map_err(|e| format!("zpool scrub failed: {e}"))?;
    if !out.status.success() {
        return Err(String::from_utf8_lossy(&out.stderr).trim().to_string());
    }
    Ok(format!("ZFS scrub started on '{clean}'"))
}

pub fn list_zfs_snapshots() -> Vec<String> {
    let Ok(out) = Command::new("zfs")
        .args(["list", "-H", "-t", "snapshot", "-o", "name,used,creation"])
        .output()
    else {
        return Vec::new();
    };
    if !out.status.success() {
        return Vec::new();
    }
    String::from_utf8_lossy(&out.stdout)
        .lines()
        .map(|l| l.trim().to_string())
        .filter(|l| !l.is_empty())
        .collect()
}

pub fn create_zfs_snapshot(dataset: &str, snap: &str) -> Result<String, String> {
    let ds = dataset.trim();
    if ds.is_empty() || !ds.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '/' | '-' | '_' | '.')) {
        return Err("Invalid ZFS dataset".into());
    }
    let clean_snap = sanitize_tag(snap)?;
    let target = format!("{ds}@{clean_snap}");
    let out = Command::new("zfs")
        .args(["snapshot", &target])
        .output()
        .map_err(|e| format!("zfs snapshot failed: {e}"))?;
    if !out.status.success() {
        return Err(String::from_utf8_lossy(&out.stderr).trim().to_string());
    }
    Ok(format!("Created ZFS snapshot '{target}'"))
}

pub fn zfs_snapshot_action(target: &str, action: &str) -> Result<String, String> {
    let (ds, snap) = target.trim().split_once('@').ok_or_else(|| "Invalid ZFS snapshot target (dataset@snap)".to_string())?;
    let ds_clean = ds.trim();
    if ds_clean.is_empty() || !ds_clean.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '/' | '-' | '_' | '.')) {
        return Err("Invalid ZFS dataset".into());
    }
    let snap_clean = sanitize_tag(snap)?;
    let full = format!("{ds_clean}@{snap_clean}");
    let args: Vec<&str> = match action {
        "rollback" => vec!["rollback", "-r", &full],
        "delete" => vec!["destroy", &full],
        _ => return Err("ZFS snapshot action must be rollback or delete".into()),
    };
    let out = Command::new("zfs").args(&args).output().map_err(|e| e.to_string())?;
    if !out.status.success() {
        return Err(String::from_utf8_lossy(&out.stderr).trim().to_string());
    }
    Ok(format!("ZFS snapshot '{full}' {action} ok"))
}

#[derive(Debug, Clone, Serialize)]
pub struct LvmThinView {
    pub vg: String,
    pub lv: String,
    pub size: String,
    pub data_pct: String,
}

pub fn create_zfs_pool_opts(
    name: &str,
    raid_level: &str,
    devices: &[String],
    ashift: Option<u8>,
    compression: Option<&str>,
    checksum: Option<&str>,
) -> Result<String, String> {
    let clean = sanitize_tag(name)?;
    if devices.is_empty() {
        return Err("Select at least one block device".into());
    }
    let ashift_s = ashift.unwrap_or(12).clamp(9, 16).to_string();
    let comp = match compression.unwrap_or("lz4") {
        c @ ("on" | "off" | "lz4" | "zstd" | "gzip") => c,
        _ => "lz4",
    };
    let csum = match checksum.unwrap_or("on") {
        c @ ("on" | "off" | "fletcher4" | "sha256" | "skein" | "blake3") => c,
        _ => "on",
    };
    let mut args = vec![
        "create".to_string(),
        "-f".to_string(),
        "-o".to_string(),
        format!("ashift={ashift_s}"),
        "-O".to_string(),
        format!("compression={comp}"),
        "-O".to_string(),
        format!("checksum={csum}"),
        clean.clone(),
    ];
    match raid_level {
        "mirror" | "raidz" | "raidz2" | "raidz3" => args.push(raid_level.to_string()),
        "" | "stripe" | "single" => {}
        other => return Err(format!("Unsupported ZFS raid_level '{other}' (use stripe, mirror, raidz, raidz2, or raidz3)")),
    }
    for d in devices {
        args.push(crate::raid::ensure_disk_safe_to_wipe(d)?);
    }
    let out = Command::new("zpool")
        .args(&args)
        .output()
        .map_err(|e| format!("zpool create failed: {e}"))?;
    if !out.status.success() {
        return Err(String::from_utf8_lossy(&out.stderr).trim().to_string());
    }
    Ok(format!("Created ZFS pool '{clean}' ({raid_level}, ashift={ashift_s}, compression={comp}, checksum={csum})"))
}

pub fn create_zfs_pool(name: &str, raid_level: &str, devices: &[String]) -> Result<String, String> {
    create_zfs_pool_opts(name, raid_level, devices, None, None, None)
}

pub fn list_lvm_thin() -> Vec<LvmThinView> {
    let Ok(out) = Command::new("lvs")
        .args(["--noheadings", "--separator", "|", "-o", "vg_name,lv_name,lv_size,data_percent,lv_attr"])
        .output()
    else {
        return Vec::new();
    };
    if !out.status.success() {
        return Vec::new();
    }
    String::from_utf8_lossy(&out.stdout)
        .lines()
        .filter_map(|l| {
            let c: Vec<&str> = l.trim().split('|').collect();
            if c.len() >= 5 && c[4].starts_with('t') {
                Some(LvmThinView {
                    vg: c[0].trim().into(),
                    lv: c[1].trim().into(),
                    size: c[2].trim().into(),
                    data_pct: c[3].trim().into(),
                })
            } else {
                None
            }
        })
        .collect()
}

pub fn create_lvm_thin(name: &str, device: &str) -> Result<String, String> {
    let clean = sanitize_tag(name)?;
    let device = crate::raid::ensure_disk_safe_to_wipe(device)?;
    let pv = Command::new("pvcreate").args(["-f", "-y", &device]).output().map_err(|e| format!("pvcreate failed: {e}"))?;
    if !pv.status.success() {
        return Err(String::from_utf8_lossy(&pv.stderr).trim().to_string());
    }
    let vg = Command::new("vgcreate").args([&clean, &device]).output().map_err(|e| format!("vgcreate failed: {e}"))?;
    if !vg.status.success() {
        return Err(String::from_utf8_lossy(&vg.stderr).trim().to_string());
    }
    let lv = Command::new("lvcreate")
        .args(["-l", "95%FREE", "-T", &format!("{clean}/thinpool")])
        .output()
        .map_err(|e| format!("lvcreate failed: {e}"))?;
    if !lv.status.success() {
        return Err(String::from_utf8_lossy(&lv.stderr).trim().to_string());
    }
    Ok(format!("Created LVM-Thin pool '{clean}/thinpool' on {device}"))
}

#[derive(Debug, Clone, Serialize)]
pub struct IscsiSessionView {
    pub portal: String,
    pub iqn: String,
    pub transport: String,
}

pub fn list_iscsi_sessions() -> Vec<IscsiSessionView> {
    let Ok(out) = Command::new("iscsiadm").args(["-m", "session"]).output() else {
        return Vec::new();
    };
    if !out.status.success() {
        return Vec::new();
    }
    String::from_utf8_lossy(&out.stdout)
        .lines()
        .filter_map(|l| {
            let p: Vec<&str> = l.split_whitespace().collect();
            if p.len() >= 4 {
                Some(IscsiSessionView {
                    transport: p[0].trim_end_matches(':').into(),
                    portal: p[2].into(),
                    iqn: p[3].into(),
                })
            } else {
                None
            }
        })
        .collect()
}

fn validate_iscsi_iqn(raw: &str) -> Result<String, String> {
    let t = raw.trim();
    let valid_prefix = t.starts_with("iqn.") || t.starts_with("eui.") || t.starts_with("naa.");
    if !valid_prefix
        || t.starts_with('-')
        || t.len() > 223
        || !t.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | ':' | '-' | '_'))
    {
        return Err("Invalid iSCSI IQN (expected iqn./eui./naa. prefix without spaces)".into());
    }
    Ok(t.to_string())
}

fn validate_iscsi_chap(user: Option<&str>, pass: Option<&str>) -> Result<Option<(String, String)>, String> {
    let raw_u = user.unwrap_or("");
    let raw_p = pass.unwrap_or("");
    if raw_u.chars().any(char::is_control) || raw_p.chars().any(char::is_control) {
        return Err("Invalid iSCSI CHAP credentials".into());
    }
    let u = raw_u.trim();
    if u.is_empty() && raw_p.is_empty() {
        return Ok(None);
    }
    if u.is_empty() || raw_p.is_empty() {
        return Err("Provide both CHAP username and password".into());
    }
    if u.len() > 128 || raw_p.len() > 128 || u.starts_with('-') || raw_p.starts_with('-') {
        return Err("Invalid iSCSI CHAP credentials".into());
    }
    Ok(Some((u.to_string(), raw_p.to_string())))
}

pub fn login_iscsi(portal: &str, iqn: Option<&str>) -> Result<String, String> {
    login_iscsi_chap(portal, iqn, None, None)
}

pub fn login_iscsi_chap(portal: &str, iqn: Option<&str>, chap_user: Option<&str>, chap_pass: Option<&str>) -> Result<String, String> {
    let chap = validate_iscsi_chap(chap_user, chap_pass)?;
    let p = portal.trim();
    if p.is_empty() || p.starts_with('-') || !p.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | ':' | '-')) {
        return Err("Invalid iSCSI portal (e.g. 192.168.1.50:3260)".into());
    }
    let disc = Command::new("iscsiadm")
        .args(["-m", "discovery", "-t", "st", "-p", p])
        .output()
        .map_err(|e| format!("open-iscsi (iscsiadm) not installed or failed: {e}"))?;
    if !disc.status.success() {
        return Err(String::from_utf8_lossy(&disc.stderr).trim().to_string());
    }
    let discovered = String::from_utf8_lossy(&disc.stdout).to_string();
    let target = match iqn.map(str::trim).filter(|s| !s.is_empty()) {
        Some(raw) => validate_iscsi_iqn(raw)?,
        None => discovered
            .lines()
            .next()
            .and_then(|l| l.split_whitespace().nth(1))
            .map(validate_iscsi_iqn)
            .transpose()?
            .ok_or_else(|| "No iSCSI targets discovered on portal".to_string())?,
    };
    if let Some((u, pw)) = chap {
        for (k, v) in [
            ("node.session.auth.authmethod", "CHAP"),
            ("node.session.auth.username", u.as_str()),
            ("node.session.auth.password", pw.as_str()),
        ] {
            let out = Command::new("iscsiadm")
                .args(["-m", "node", "-T", &target, "-p", p, "-o", "update", "-n", k, "-v", v])
                .output()
                .map_err(|e| format!("iscsiadm CHAP config failed: {e}"))?;
            if !out.status.success() {
                return Err(format!("iscsiadm failed setting {k}"));
            }
        }
    }
    let login = Command::new("iscsiadm")
        .args(["-m", "node", "-T", &target, "-p", p, "--login"])
        .output()
        .map_err(|e| format!("iscsiadm login failed: {e}"))?;
    if !login.status.success() {
        return Err(String::from_utf8_lossy(&login.stderr).trim().to_string());
    }
    Ok(format!("Logged into iSCSI target {target} at {p}"))
}

pub fn logout_iscsi(portal: &str, iqn: &str) -> Result<(), String> {
    let p = portal.trim();
    if p.is_empty() || p.starts_with('-') || !p.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | ':' | '-')) {
        return Err("Invalid iSCSI portal".into());
    }
    let target = validate_iscsi_iqn(iqn)?;
    let out = Command::new("iscsiadm")
        .args(["-m", "node", "-T", &target, "-p", p, "--logout"])
        .output()
        .map_err(|e| format!("iscsiadm logout failed: {e}"))?;
    if !out.status.success() {
        return Err(String::from_utf8_lossy(&out.stderr).trim().to_string());
    }
    Ok(())
}

pub fn get_pool(storage_id: &str) -> Option<StoragePool> {
    list_pools().into_iter().find(|p| p.id == storage_id)
}

/// Provision a native block volume (ZFS zvol, LVM-Thin LV, or Ceph RBD image) when pool is block-backed.
/// Returns Ok(Some(volume_uri)) for block pools, or Ok(None) for directory/NFS/CIFS pools (use qcow2).
fn sanitize_pool_seg(raw: &str) -> Result<String, String> {
    let t = raw.trim();
    if t.is_empty()
        || t.starts_with('-')
        || t.contains("..")
        || !t.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
    {
        return Err(format!("Invalid storage segment '{t}'"));
    }
    Ok(t.to_string())
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BlockVolumeRef {
    Zfs(String),
    Rbd(String),
    Lvm { vg: String, lv: String },
}

pub fn parse_block_volume_uri(volume_uri: &str) -> Result<BlockVolumeRef, String> {
    let uri = volume_uri.trim();
    if let Some(ds) = uri.strip_prefix("/dev/zvol/") {
        let segs: Vec<String> = ds.split('/').map(sanitize_pool_seg).collect::<Result<Vec<_>, _>>()?;
        if segs.len() < 2 {
            return Err("Invalid ZFS zvol URI".into());
        }
        return Ok(BlockVolumeRef::Zfs(segs.join("/")));
    }
    if let Some(spec) = uri.strip_prefix("rbd:") {
        let (pool, img) = spec.split_once('/').ok_or_else(|| "Invalid RBD volume URI".to_string())?;
        return Ok(BlockVolumeRef::Rbd(format!("{}/{}", sanitize_pool_seg(pool)?, sanitize_pool_seg(img)?)));
    }
    if let Some(rest) = uri.strip_prefix("/dev/") {
        let (vg, lv) = rest.split_once('/').ok_or_else(|| "Invalid LVM volume URI".to_string())?;
        return Ok(BlockVolumeRef::Lvm { vg: sanitize_pool_seg(vg)?, lv: sanitize_pool_seg(lv)? });
    }
    Err("Unsupported block volume URI".into())
}

pub fn provision_block_volume(storage_id: &str, vol_name: &str, size_gb: u64) -> Result<Option<String>, String> {
    let Some(pool) = load_custom_pools().into_iter().find(|p| p.id == storage_id) else {
        return Ok(None);
    };
    let clean_vol = sanitize_pool_seg(vol_name)?;
    let gb = size_gb.clamp(1, 65536);
    match pool.kind.as_str() {
        "zfs" => {
            let mut segs: Vec<String> = pool
                .target
                .trim_matches('/')
                .split('/')
                .map(sanitize_pool_seg)
                .collect::<Result<Vec<_>, _>>()?;
            segs.push(clean_vol);
            let ds = segs.join("/");
            let out = Command::new("zfs")
                .args(["create", "-s", "-V", &format!("{gb}G"), &ds])
                .output()
                .map_err(|e| format!("zfs create zvol failed: {e}"))?;
            if !out.status.success() {
                return Err(String::from_utf8_lossy(&out.stderr).trim().to_string());
            }
            Ok(Some(format!("/dev/zvol/{ds}")))
        }
        "lvmthin" => {
            let (raw_vg, raw_thin) = pool.target.split_once('/').unwrap_or((pool.target.as_str(), "thinpool"));
            let vg = sanitize_pool_seg(raw_vg)?;
            let thin = sanitize_pool_seg(raw_thin)?;
            let out = Command::new("lvcreate")
                .args(["-V", &format!("{gb}G"), "-T", &format!("{vg}/{thin}"), "-n", &clean_vol])
                .output()
                .map_err(|e| format!("lvcreate thin failed: {e}"))?;
            if !out.status.success() {
                return Err(String::from_utf8_lossy(&out.stderr).trim().to_string());
            }
            Ok(Some(format!("/dev/{vg}/{clean_vol}")))
        }
        "rbd" => {
            let mb = gb.saturating_mul(1024);
            let rbd_pool = sanitize_pool_seg(&pool.target)?;
            let spec = format!("{rbd_pool}/{clean_vol}");
            let out = Command::new("rbd")
                .args(["create", "--size", &mb.to_string(), &spec])
                .output()
                .map_err(|e| format!("rbd create failed: {e}"))?;
            if !out.status.success() {
                return Err(String::from_utf8_lossy(&out.stderr).trim().to_string());
            }
            Ok(Some(format!("rbd:{spec}")))
        }
        _ => Ok(None),
    }
}

pub fn destroy_block_volume(volume_uri: &str) {
    match parse_block_volume_uri(volume_uri) {
        Ok(BlockVolumeRef::Zfs(ds)) => {
            let _ = Command::new("zfs").args(["destroy", "-r", &ds]).output();
        }
        Ok(BlockVolumeRef::Rbd(spec)) => {
            let _ = Command::new("rbd").args(["rm", "--no-progress", &spec]).output();
        }
        Ok(BlockVolumeRef::Lvm { vg, lv }) => {
            let _ = Command::new("lvremove").args(["-f", &format!("/dev/{vg}/{lv}")]).output();
        }
        Err(_) => {}
    }
}

pub fn resize_block_volume(volume_uri: &str, new_gb: u64) -> Result<(), String> {
    let gb = new_gb.clamp(1, 65536);
    let out = match parse_block_volume_uri(volume_uri)? {
        BlockVolumeRef::Zfs(ds) => Command::new("zfs")
            .args(["set", &format!("volsize={gb}G"), &ds])
            .output(),
        BlockVolumeRef::Rbd(spec) => Command::new("rbd")
            .args(["resize", "--size", &gb.saturating_mul(1024).to_string(), &spec])
            .output(),
        BlockVolumeRef::Lvm { vg, lv } => Command::new("lvresize")
            .args(["-L", &format!("{gb}G"), &format!("/dev/{vg}/{lv}")])
            .output(),
    }
    .map_err(|e| format!("block volume resize failed: {e}"))?;
    if !out.status.success() {
        return Err(String::from_utf8_lossy(&out.stderr).trim().to_string());
    }
    Ok(())
}

pub fn block_volume_snapshot(volume_uri: &str, snap: &str, action: &str) -> Result<(), String> {
    let clean_snap = sanitize_pool_seg(snap)?;
    match parse_block_volume_uri(volume_uri)? {
        BlockVolumeRef::Zfs(ds) => {
            let target = format!("{ds}@{clean_snap}");
            let args: Vec<&str> = match action {
                "create" => vec!["snapshot", &target],
                "rollback" => vec!["rollback", "-r", &target],
                "delete" => vec!["destroy", &target],
                _ => return Err("Invalid block snapshot action".into()),
            };
            let out = Command::new("zfs").args(&args).output().map_err(|e| e.to_string())?;
            if !out.status.success() {
                return Err(String::from_utf8_lossy(&out.stderr).trim().to_string());
            }
            Ok(())
        }
        BlockVolumeRef::Rbd(spec) => {
            let target = format!("{spec}@{clean_snap}");
            let args: Vec<&str> = match action {
                "create" => vec!["snap", "create", &target],
                "rollback" => vec!["snap", "rollback", &target],
                "delete" => vec!["snap", "rm", &target],
                _ => return Err("Invalid rbd snapshot action".into()),
            };
            let out = Command::new("rbd").args(&args).output().map_err(|e| e.to_string())?;
            if !out.status.success() {
                return Err(String::from_utf8_lossy(&out.stderr).trim().to_string());
            }
            Ok(())
        }
        BlockVolumeRef::Lvm { vg, lv } => {
            let snap_lv = format!("{lv}_snap_{clean_snap}");
            let dev_path = format!("/dev/{vg}/{lv}");
            let out = match action {
                "create" => Command::new("lvcreate").args(["-s", "-n", &snap_lv, &dev_path]).output(),
                "rollback" => Command::new("lvconvert").args(["--merge", &format!("{vg}/{snap_lv}")]).output(),
                "delete" => Command::new("lvremove").args(["-f", &format!("{vg}/{snap_lv}")]).output(),
                _ => return Err("Invalid lvm snapshot action".into()),
            }
            .map_err(|e| e.to_string())?;
            if !out.status.success() {
                return Err(String::from_utf8_lossy(&out.stderr).trim().to_string());
            }
            Ok(())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validates_block_volume_uris_strictly() {
        assert_eq!(
            parse_block_volume_uri("/dev/zvol/rpool/vm-100-disk-0").unwrap(),
            BlockVolumeRef::Zfs("rpool/vm-100-disk-0".into())
        );
        assert_eq!(
            parse_block_volume_uri("rbd:ceph-vm/vm-100-disk-0").unwrap(),
            BlockVolumeRef::Rbd("ceph-vm/vm-100-disk-0".into())
        );
        assert_eq!(
            parse_block_volume_uri("/dev/pve/vm-100-disk-0").unwrap(),
            BlockVolumeRef::Lvm { vg: "pve".into(), lv: "vm-100-disk-0".into() }
        );
        assert!(parse_block_volume_uri("/dev/zvol/--bad/vol").is_err());
        assert!(parse_block_volume_uri("/dev/pve/../etc").is_err());
    }

    #[test]
    fn classifies_shared_storage_paths_safely() {
        let pools = vec![
            StoragePool {
                id: "e2e-nfs".into(),
                kind: "nfs".into(),
                target: "192.168.56.13:/srv/shared".into(),
                mountpoint: "/mnt/cero-storage/e2e-nfs".into(),
                content: "images".into(),
                enabled: true,
                used_bytes: 0,
                total_bytes: 0,
            },
            StoragePool {
                id: "nfs-local".into(),
                kind: "dir".into(),
                target: "/mnt/cero-storage/e2e-nfs-local".into(),
                mountpoint: "/mnt/cero-storage/e2e-nfs-local".into(),
                content: "images".into(),
                enabled: true,
                used_bytes: 0,
                total_bytes: 0,
            },
        ];
        assert!(is_shared_storage_kind("nfs"));
        assert!(is_shared_storage_kind("cifs"));
        assert!(is_shared_storage_kind("rbd"));
        assert!(is_shared_storage_kind("cephfs"));
        assert!(!is_shared_storage_kind("dir"));
        assert!(!is_shared_storage_kind("zfs"));
        assert!(is_shared_volume_path_in_pools("/mnt/cero-storage/e2e-nfs/images/vm-120.qcow2", &pools));
        assert!(is_shared_volume_path_in_pools("rbd:ceph-vm/vm-100-disk-0", &pools));
        assert!(!is_shared_volume_path_in_pools("/mnt/cero-storage/e2e-nfs-local/images/vm-121.qcow2", &pools));
        assert!(!is_shared_volume_path_in_pools("/var/lib/cero-ve/images/vm-100.qcow2", &pools));
    }

    #[test]
    fn detects_cero_guest_vol_names_and_token_boundaries() {
        assert!(is_cero_guest_vol_name("vm-100-disk-0"));
        assert!(is_cero_guest_vol_name("ct-101-disk-2"));
        assert!(!is_cero_guest_vol_name("vm-100-disk-0@snap1"));
        assert!(!is_cero_guest_vol_name("thinpool"));
        assert!(!is_cero_guest_vol_name("vm-abc-disk-0"));
        let corpus = r#"{"disk_path":"/dev/zvol/rpool/vm-100-disk-0"}"#;
        assert!(corpus_contains_token(corpus, "vm-100-disk-0"));
        assert!(!corpus_contains_token(corpus, "vm-10-disk-0"));
        assert!(!corpus_contains_token(corpus, "vm-100-disk-01"));
    }

    #[test]
    fn validates_iscsi_chap_fields() {
        assert_eq!(validate_iscsi_chap(None, None).unwrap(), None);
        assert_eq!(validate_iscsi_chap(Some("u"), Some("p")).unwrap(), Some(("u".into(), "p".into())));
        assert!(validate_iscsi_chap(Some("u"), None).is_err());
        assert!(validate_iscsi_chap(Some("-flag"), Some("p")).is_err());
        assert!(validate_iscsi_chap(Some("u\n"), Some("p")).is_err());
    }

    #[test]
    fn parses_multipath_ll_output() {
        let raw = "mpatha (36001405abc) dm-2 LIO-ORG,LUN0\nsize=100G features='0' hwhandler='0' wp=rw\n`-+- policy='service-time 0' prio=1 status=active\n  |- 2:0:0:0 sdb 8:16 active ready running\n  `- 3:0:0:0 sdc 8:32 active ready running\n";
        let devs = parse_multipath_ll(raw);
        assert_eq!(devs.len(), 1);
        assert_eq!(devs[0].name, "mpatha");
        assert_eq!(devs[0].wwid, "36001405abc");
        assert_eq!(devs[0].dm_dev, "dm-2");
        assert_eq!(devs[0].size, "100G");
        assert_eq!(devs[0].paths.len(), 2);
    }

    #[test]
    fn validates_zfs_dataset_names_and_encrypted_list() {
        assert_eq!(validate_zfs_dataset_name("tank/crypt").unwrap(), "tank/crypt");
        assert!(validate_zfs_dataset_name("/tank").is_err());
        assert!(validate_zfs_dataset_name("tank/../x").is_err());
        assert!(validate_zfs_dataset_name("tank@snap").is_err());
        let rows = parse_zfs_encrypted_list("tank\toff\t-\t/tank\ntank/crypt\taes-256-gcm\tunavailable\t/tank/crypt\n");
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].keystatus, "unavailable");
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct MultipathDevice {
    pub name: String,
    pub wwid: String,
    pub dm_dev: String,
    pub size: String,
    pub paths: Vec<String>,
}

pub fn parse_multipath_ll(raw: &str) -> Vec<MultipathDevice> {
    let mut out: Vec<MultipathDevice> = Vec::new();
    for line in raw.lines() {
        let t = line.trim();
        if t.is_empty() {
            continue;
        }
        if !line.starts_with(' ') && !line.starts_with('`') && !line.starts_with('|') && t.contains(" dm-") {
            let parts: Vec<&str> = t.split_whitespace().collect();
            if parts.len() >= 3 {
                let name = parts[0].to_string();
                let wwid = parts[1].trim_matches(|c| c == '(' || c == ')').to_string();
                let dm_dev = parts.iter().copied().find(|p| p.starts_with("dm-")).unwrap_or("").to_string();
                out.push(MultipathDevice { name, wwid, dm_dev, size: String::new(), paths: Vec::new() });
            }
        } else if let Some(cur) = out.last_mut() {
            if let Some(rest) = t.strip_prefix("size=") {
                cur.size = rest.split_whitespace().next().unwrap_or("").to_string();
            } else if t.starts_with("|-") || t.starts_with("`-") {
                if !t.contains("policy=") {
                    cur.paths.push(t.trim_start_matches(|c| c == '|' || c == '`' || c == '-' || c == ' ').to_string());
                }
            }
        }
    }
    out
}

pub fn list_multipath_devices() -> Vec<MultipathDevice> {
    let Ok(out) = Command::new("timeout").args(["-k", "2", "5", "multipath", "-ll"]).output() else {
        return Vec::new();
    };
    if !out.status.success() {
        return Vec::new();
    }
    parse_multipath_ll(&String::from_utf8_lossy(&out.stdout))
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct OrphanVolume {
    pub pool_id: String,
    pub kind: String,
    pub uri: String,
    pub name: String,
    pub size_bytes: u64,
}

pub fn is_cero_guest_vol_name(name: &str) -> bool {
    let rest = if let Some(r) = name.strip_prefix("vm-") {
        r
    } else if let Some(r) = name.strip_prefix("ct-") {
        r
    } else {
        return false;
    };
    let Some((id, idx)) = rest.split_once("-disk-") else {
        return false;
    };
    !id.is_empty()
        && id.chars().all(|c| c.is_ascii_digit())
        && !idx.is_empty()
        && idx.chars().all(|c| c.is_ascii_digit())
}

pub fn corpus_contains_token(corpus: &str, token: &str) -> bool {
    let bytes = corpus.as_bytes();
    let is_word = |b: u8| b.is_ascii_alphanumeric() || b == b'-' || b == b'_' || b == b'@';
    let mut start = 0;
    while let Some(pos) = corpus[start..].find(token) {
        let abs = start + pos;
        let end = abs + token.len();
        let left_ok = abs == 0 || !is_word(bytes[abs - 1]);
        let right_ok = end == bytes.len() || !is_word(bytes[end]);
        if left_ok && right_ok {
            return true;
        }
        start = abs + 1;
    }
    false
}

fn read_guest_config_corpus() -> String {
    let mut buf = String::new();
    for dir in ["/var/lib/cero-ve/vms", "/var/lib/lxc"] {
        if let Ok(entries) = fs::read_dir(dir) {
            for ent in entries.flatten() {
                let p = ent.path();
                if p.extension().and_then(|e| e.to_str()) == Some("json") {
                    if let Ok(s) = fs::read_to_string(&p) {
                        buf.push_str(&s);
                        buf.push('\n');
                    }
                } else if p.is_dir() {
                    let cfg = p.join("config");
                    if let Ok(s) = fs::read_to_string(&cfg) {
                        buf.push_str(&s);
                        buf.push('\n');
                    }
                }
            }
        }
    }
    buf
}

pub fn find_orphan_volumes() -> Vec<OrphanVolume> {
    let corpus = read_guest_config_corpus();
    let mut out = Vec::new();
    for pool in load_custom_pools() {
        if !pool.enabled {
            continue;
        }
        match pool.kind.as_str() {
            "zfs" => {
                let target = pool.target.trim_matches('/');
                if target.is_empty() || target.starts_with('-') {
                    continue;
                }
                if let Ok(o) = Command::new("timeout")
                    .args(["-k", "2", "5", "zfs", "list", "-H", "-p", "-o", "name,volsize", "-t", "volume", "-r", target])
                    .output()
                {
                    if o.status.success() {
                        for line in String::from_utf8_lossy(&o.stdout).lines() {
                            let mut cols = line.split_whitespace();
                            let Some(ds) = cols.next() else { continue };
                            let size_bytes = cols.next().and_then(|s| s.parse::<u64>().ok()).unwrap_or(0);
                            let leaf = ds.rsplit('/').next().unwrap_or(ds);
                            if is_cero_guest_vol_name(leaf) && !corpus_contains_token(&corpus, leaf) {
                                out.push(OrphanVolume {
                                    pool_id: pool.id.clone(),
                                    kind: "zfs".into(),
                                    uri: format!("/dev/zvol/{ds}"),
                                    name: leaf.to_string(),
                                    size_bytes,
                                });
                            }
                        }
                    }
                }
            }
            "lvmthin" => {
                let raw_vg = pool.target.split_once('/').map(|(v, _)| v).unwrap_or(&pool.target);
                let Ok(vg) = sanitize_pool_seg(raw_vg) else { continue };
                if let Ok(o) = Command::new("timeout")
                    .args(["-k", "2", "5", "lvs", "--noheadings", "--nosuffix", "--units", "b", "-o", "vg_name,lv_name,lv_size", &vg])
                    .output()
                {
                    if o.status.success() {
                        for line in String::from_utf8_lossy(&o.stdout).lines() {
                            let mut cols = line.split_whitespace();
                            let Some(vgn) = cols.next() else { continue };
                            let Some(lvn) = cols.next() else { continue };
                            let size_bytes = cols.next().and_then(|s| s.parse::<u64>().ok()).unwrap_or(0);
                            if is_cero_guest_vol_name(lvn) && !corpus_contains_token(&corpus, lvn) {
                                out.push(OrphanVolume {
                                    pool_id: pool.id.clone(),
                                    kind: "lvmthin".into(),
                                    uri: format!("/dev/{vgn}/{lvn}"),
                                    name: lvn.to_string(),
                                    size_bytes,
                                });
                            }
                        }
                    }
                }
            }
            _ => {}
        }
    }
    out
}

pub fn purge_orphan_volumes(uris: &[String]) -> Result<Vec<String>, String> {
    if uris.is_empty() {
        return Err("Provide at least one orphan volume URI".into());
    }
    let current: std::collections::HashSet<String> = find_orphan_volumes().into_iter().map(|v| v.uri).collect();
    let mut deleted = Vec::new();
    for u in uris {
        let trimmed = u.trim();
        if !current.contains(trimmed) {
            return Err(format!("Refusing to delete '{trimmed}': not detected as an orphan guest volume"));
        }
        destroy_block_volume(trimmed);
        deleted.push(trimmed.to_string());
    }
    Ok(deleted)
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ZfsEncryptedDataset {
    pub name: String,
    pub encryption: String,
    pub keystatus: String,
    pub mountpoint: String,
}

pub fn validate_zfs_dataset_name(raw: &str) -> Result<String, String> {
    let t = raw.trim();
    if t.is_empty()
        || t.starts_with('/')
        || t.ends_with('/')
        || t.contains("//")
        || t.contains("..")
        || t.contains('@')
        || !t.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '/' | '_' | '-' | '.' | ':'))
    {
        return Err(format!("Invalid ZFS dataset name '{t}'"));
    }
    Ok(t.to_string())
}

pub fn parse_zfs_encrypted_list(raw: &str) -> Vec<ZfsEncryptedDataset> {
    raw.lines()
        .filter_map(|line| {
            let mut cols = line.split('\t');
            let name = cols.next()?.trim();
            let encryption = cols.next()?.trim();
            let keystatus = cols.next().unwrap_or("-").trim();
            let mountpoint = cols.next().unwrap_or("-").trim();
            if name.is_empty() || encryption == "off" || encryption == "-" {
                return None;
            }
            Some(ZfsEncryptedDataset {
                name: name.to_string(),
                encryption: encryption.to_string(),
                keystatus: keystatus.to_string(),
                mountpoint: mountpoint.to_string(),
            })
        })
        .collect()
}

pub fn list_zfs_encrypted() -> Vec<ZfsEncryptedDataset> {
    let Ok(out) = Command::new("zfs")
        .args(["list", "-H", "-p", "-o", "name,encryption,keystatus,mountpoint"])
        .output()
    else {
        return Vec::new();
    };
    if !out.status.success() {
        return Vec::new();
    }
    parse_zfs_encrypted_list(&String::from_utf8_lossy(&out.stdout))
}

pub fn create_zfs_encrypted_dataset(dataset: &str, passphrase: &str, compression: Option<&str>) -> Result<String, String> {
    let ds = validate_zfs_dataset_name(dataset)?;
    crate::raid::validate_encryption_passphrase(passphrase, 8)?;
    let comp = match compression.unwrap_or("lz4") {
        c @ ("on" | "off" | "lz4" | "zstd" | "gzip") => c,
        _ => "lz4",
    };
    use std::io::Write;
    let mut child = Command::new("zfs")
        .args([
            "create",
            "-o", "encryption=aes-256-gcm",
            "-o", "keyformat=passphrase",
            "-o", "keylocation=prompt",
            "-o", &format!("compression={comp}"),
            &ds,
        ])
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .map_err(|e| format!("zfs create failed: {e}"))?;
    if let Some(mut sin) = child.stdin.take() {
        sin.write_all(format!("{passphrase}\n{passphrase}\n").as_bytes()).map_err(|e| e.to_string())?;
    }
    let out = child.wait_with_output().map_err(|e| format!("zfs wait failed: {e}"))?;
    if !out.status.success() {
        return Err(String::from_utf8_lossy(&out.stderr).trim().to_string());
    }
    Ok(format!("Created AES-256-GCM encrypted ZFS dataset '{ds}' (compression={comp})"))
}

pub fn zfs_key_action(dataset: &str, action: &str, passphrase: Option<&str>) -> Result<String, String> {
    let ds = validate_zfs_dataset_name(dataset)?;
    match action {
        "load" => {
            let pass = passphrase.ok_or("Passphrase required to load ZFS key")?;
            crate::raid::validate_encryption_passphrase(pass, 1)?;
            use std::io::Write;
            let mut child = Command::new("zfs")
                .args(["load-key", &ds])
                .stdin(std::process::Stdio::piped())
                .stdout(std::process::Stdio::piped())
                .stderr(std::process::Stdio::piped())
                .spawn()
                .map_err(|e| format!("zfs load-key failed: {e}"))?;
            if let Some(mut sin) = child.stdin.take() {
                sin.write_all(format!("{pass}\n").as_bytes()).map_err(|e| e.to_string())?;
            }
            let out = child.wait_with_output().map_err(|e| format!("zfs load-key wait failed: {e}"))?;
            if !out.status.success() {
                return Err(String::from_utf8_lossy(&out.stderr).trim().to_string());
            }
            let _ = Command::new("zfs").args(["mount", &ds]).output();
            Ok(format!("Loaded encryption key and mounted '{ds}'"))
        }
        "unload" => {
            let _ = Command::new("zfs").args(["unmount", &ds]).output();
            let out = Command::new("zfs")
                .args(["unload-key", &ds])
                .output()
                .map_err(|e| format!("zfs unload-key failed: {e}"))?;
            if !out.status.success() {
                return Err(String::from_utf8_lossy(&out.stderr).trim().to_string());
            }
            Ok(format!("Unmounted and unloaded encryption key for '{ds}'"))
        }
        other => Err(format!("Unsupported ZFS key action '{other}' (use load or unload)")),
    }
}
