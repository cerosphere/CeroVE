use serde::{Deserialize, Serialize};
use std::collections::HashSet;
use std::fs;
use std::io::Write;
use std::path::{Component, Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{SystemTime, UNIX_EPOCH};

use crate::kvm::sanitize_tag;

const SHARES_FILE: &str = "/etc/cero-ve/smb-shares.json";
const SMB_USERS_FILE: &str = "/etc/cero-ve/smb-users.json";
const SMB_CONF: &str = "/etc/samba/smb.conf";
const TRASH_DIR_NAME: &str = ".cero-trash";
const UPLOADS_META_DIR: &str = "/var/lib/cero-ve/nas-uploads";
pub const UPLOAD_CHUNK_BYTES: u64 = 4 * 1024 * 1024;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NasUploadSession {
    pub id: String,
    pub dir: String,
    pub name: String,
    pub part_path: String,
    pub dest_path: String,
    pub size: u64,
    pub created_at: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SmbShare {
    pub name: String,
    pub path: String,
    #[serde(default = "default_true")]
    pub browseable: bool,
    #[serde(default)]
    pub read_only: bool,
    #[serde(default = "default_true")]
    pub guest_ok: bool,
    #[serde(default)]
    pub valid_users: String,
    // Opt-in only for legacy mixed-UID NAS volumes (e.g. root:1001).
    #[serde(default)]
    pub legacy_force_root: bool,
}

fn default_true() -> bool {
    true
}

#[derive(Debug, Deserialize)]
pub struct AddShareRequest {
    pub name: String,
    pub path: String,
    pub browseable: Option<bool>,
    pub read_only: Option<bool>,
    pub guest_ok: Option<bool>,
    pub valid_users: Option<String>,
    #[serde(default)]
    pub legacy_force_root: Option<bool>,
}

#[derive(Debug, Deserialize)]
pub struct UpdateShareRequest {
    pub path: Option<String>,
    pub browseable: Option<bool>,
    pub read_only: Option<bool>,
    pub guest_ok: Option<bool>,
    pub valid_users: Option<String>,
    #[serde(default)]
    pub legacy_force_root: Option<bool>,
}

#[derive(Debug, Deserialize)]
pub struct SetSmbUserRequest {
    pub username: String,
    pub password: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct SmbStatus {
    pub installed: bool,
    pub active: bool,
    pub shares: Vec<SmbShare>,
    pub users: Vec<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct FileVolume {
    pub name: String,
    pub path: String,
    pub kind: String,
    pub fstype: String,
    pub total_bytes: u64,
    pub used_bytes: u64,
    pub avail_bytes: u64,
    pub mounted: bool,
    pub shared: bool,
    pub share_name: Option<String>,
    pub share_lost: bool,
    pub guest_ok: bool,
    pub read_only: bool,
    pub valid_users: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct FileEntry {
    pub name: String,
    pub path: String,
    pub is_dir: bool,
    pub size: u64,
    pub modified: u64,
    pub ext: String,
    pub is_hidden: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TrashEntry {
    pub id: String,
    pub name: String,
    pub original_path: String,
    pub is_dir: bool,
    pub size: u64,
    pub deleted_at: u64,
}

pub fn list_shares() -> Vec<SmbShare> {
    fs::read_to_string(SHARES_FILE)
        .ok()
        .and_then(|s| serde_json::from_str(&s).ok())
        .unwrap_or_default()
}

fn save_shares(list: &[SmbShare]) -> Result<(), String> {
    let _ = fs::create_dir_all("/etc/cero-ve");
    let json = serde_json::to_string_pretty(list).map_err(|e| e.to_string())?;
    let tmp = format!("{SHARES_FILE}.tmp");
    fs::write(&tmp, json).map_err(|e| e.to_string())?;
    fs::rename(&tmp, SHARES_FILE).map_err(|e| e.to_string())
}

pub fn list_smb_users() -> Vec<String> {
    fs::read_to_string(SMB_USERS_FILE)
        .ok()
        .and_then(|s| serde_json::from_str(&s).ok())
        .unwrap_or_default()
}

fn save_smb_users(list: &[String]) -> Result<(), String> {
    let _ = fs::create_dir_all("/etc/cero-ve");
    let json = serde_json::to_string_pretty(list).map_err(|e| e.to_string())?;
    let tmp = format!("{SMB_USERS_FILE}.tmp");
    fs::write(&tmp, json).map_err(|e| e.to_string())?;
    fs::rename(&tmp, SMB_USERS_FILE).map_err(|e| e.to_string())
}

pub fn smb_status() -> SmbStatus {
    let installed = Path::new("/usr/sbin/smbd").exists();
    let active = if installed {
        Command::new("systemctl")
            .args(["is-active", "smbd"])
            .output()
            .map(|o| String::from_utf8_lossy(&o.stdout).trim() == "active")
            .unwrap_or(false)
    } else {
        false
    };
    SmbStatus {
        installed,
        active,
        shares: list_shares(),
        users: list_smb_users(),
    }
}

pub async fn install_samba() -> Result<(), String> {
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
        .args(["install", "-y", "samba"])
        .output()
        .await
        .map_err(|e| format!("apt-get install samba failed: {e}"))?;
    if !out.status.success() {
        return Err(String::from_utf8_lossy(&out.stderr).trim().to_string());
    }
    apply_smb_config()
}

pub fn sanitize_valid_users(raw: &str) -> Result<String, String> {
    if raw.contains('\n') || raw.contains('\r') || raw.contains('\0') || raw.contains('[') || raw.contains(']') || raw.contains(';') {
        return Err("Invalid valid_users string".into());
    }
    let mut cleaned = Vec::new();
    for tok in raw.split(|c: char| c == ',' || c.is_whitespace()) {
        let t = tok.trim();
        if t.is_empty() {
            continue;
        }
        if let Some(grp) = t.strip_prefix('@') {
            cleaned.push(format!("@{}", sanitize_tag(grp)?));
        } else {
            cleaned.push(sanitize_tag(t)?);
        }
    }
    Ok(cleaned.join(" "))
}

pub fn render_smb_conf(shares: &[SmbShare]) -> String {
    // Disable symlink escapes so force user cannot leave the validated share directory.
    let mut conf = String::from(
        "[global]\n   workgroup = WORKGROUP\n   server string = Cero VE NAS\n   security = user\n   map to guest = Bad User\n   guest account = nobody\n   dns proxy = no\n   follow symlinks = no\n   wide links = no\n",
    );
    for s in shares {
        let vu = s.valid_users.trim();
        // Fail closed: never expose a non-guest share running as force user = root without valid users.
        if !s.guest_ok && vu.is_empty() {
            continue;
        }
        conf.push_str(&format!(
            "\n[{}]\n   path = {}\n   browseable = {}\n   read only = {}\n   guest ok = {}\n   create mask = 0664\n   directory mask = 0775\n",
            s.name,
            s.path,
            if s.browseable { "yes" } else { "no" },
            if s.read_only { "yes" } else { "no" },
            if s.guest_ok { "yes" } else { "no" },
        ));
        if s.guest_ok {
            conf.push_str("   force user = nobody\n");
        } else {
            if s.legacy_force_root {
                conf.push_str("   force user = root\n");
            }
            conf.push_str(&format!("   valid users = {vu}\n"));
        }
    }
    conf
}

fn run_systemctl(args: &[&str]) -> Result<(), String> {
    let out = Command::new("systemctl")
        .args(args)
        .output()
        .map_err(|e| format!("systemctl {} failed: {e}", args.join(" ")))?;
    if !out.status.success() {
        let err = String::from_utf8_lossy(&out.stderr).trim().to_string();
        let stdout = String::from_utf8_lossy(&out.stdout).trim().to_string();
        return Err(if !err.is_empty() { err } else if !stdout.is_empty() { stdout } else { format!("systemctl {} exited {}", args.join(" "), out.status) });
    }
    Ok(())
}

pub fn apply_smb_config() -> Result<(), String> {
    let shares = list_shares();
    for s in &shares {
        let p = Path::new(&s.path);
        let existed = p.exists();
        if !existed {
            fs::create_dir_all(p).map_err(|e| format!("Failed creating share path '{}': {e}", s.path))?;
            // Only adjust ownership/mode on freshly created guest share dirs; never mutate existing data.
            if s.guest_ok && !s.read_only {
                let _ = Command::new("chown").args(["nobody:nogroup", &s.path]).status();
                let _ = Command::new("chmod").args(["0775", &s.path]).status();
            }
        }
    }
    let _ = fs::create_dir_all("/etc/samba");
    let tmp = format!("{SMB_CONF}.cero-tmp");
    fs::write(&tmp, render_smb_conf(&shares))
        .map_err(|e| format!("Failed writing {tmp}: {e}"))?;
    if Path::new("/usr/bin/testparm").exists() {
        let check = Command::new("/usr/bin/testparm")
            .args(["-s", &tmp])
            .output()
            .map_err(|e| format!("testparm failed: {e}"))?;
        if !check.status.success() {
            let _ = fs::remove_file(&tmp);
            let msg = String::from_utf8_lossy(&check.stderr).trim().to_string();
            return Err(format!("Invalid smb.conf: {msg}"));
        }
    }
    fs::rename(&tmp, SMB_CONF).map_err(|e| format!("Failed installing {SMB_CONF}: {e}"))?;
    if Path::new("/usr/sbin/smbd").exists() {
        run_systemctl(&["enable", "--now", "smbd"])?;
        run_systemctl(&["restart", "smbd"])?;
    }
    Ok(())
}

pub fn is_forbidden_smb_path(raw: &str) -> bool {
    let norm = raw.trim().trim_end_matches('/');
    let forbidden = [
        "", "/etc", "/var/lib/cero-ve", "/var", "/usr", "/bin", "/sbin",
        "/boot", "/root", "/proc", "/sys", "/dev", "/lib", "/lib64",
    ];
    let check = |p: &str| {
        let t = p.trim_end_matches('/');
        forbidden.contains(&t)
            || t == "/etc"
            || t.starts_with("/etc/")
            || t == "/var/lib/cero-ve"
            || t.starts_with("/var/lib/cero-ve/")
            || t == "/root"
            || t.starts_with("/root/")
            || t == "/boot"
            || t.starts_with("/boot/")
            || t == "/proc"
            || t.starts_with("/proc/")
            || t == "/sys"
            || t.starts_with("/sys/")
            || t == "/dev"
            || t.starts_with("/dev/")
    };
    if check(norm) {
        return true;
    }
    if let Ok(canon) = fs::canonicalize(norm) {
        if check(&canon.to_string_lossy()) {
            return true;
        }
    }
    false
}

fn validate_share_path(raw: &str) -> Result<String, String> {
    let path = raw.trim().trim_end_matches('/').to_string();
    if !path.starts_with('/')
        || path.contains('\n')
        || path.contains('\r')
        || path.contains('\0')
        || path.contains("..")
        || is_forbidden_smb_path(&path)
    {
        return Err("Share path must be a dedicated non-system absolute path".into());
    }
    Ok(path)
}

pub fn add_share(req: AddShareRequest) -> Result<SmbShare, String> {
    let name = sanitize_tag(&req.name)?;
    let path = validate_share_path(&req.path)?;
    let guest_ok = req.guest_ok.unwrap_or(true);
    let vu = if guest_ok {
        String::new()
    } else {
        sanitize_valid_users(&req.valid_users.unwrap_or_default())?
    };
    let mut list = list_shares();
    if list.iter().any(|s| s.name == name) {
        return Err(format!("SMB share '{name}' already exists"));
    }
    let share = SmbShare {
        name,
        path,
        browseable: req.browseable.unwrap_or(true),
        read_only: req.read_only.unwrap_or(false),
        guest_ok,
        valid_users: vu,
        legacy_force_root: !guest_ok && req.legacy_force_root.unwrap_or(false),
    };
    list.push(share.clone());
    save_shares(&list)?;
    if let Err(e) = apply_smb_config() {
        list.pop();
        let _ = save_shares(&list);
        return Err(e);
    }
    Ok(share)
}

pub fn update_share(name: &str, req: UpdateShareRequest) -> Result<SmbShare, String> {
    let clean = sanitize_tag(name)?;
    let mut list = list_shares();
    let idx = list
        .iter()
        .position(|s| s.name == clean)
        .ok_or_else(|| format!("SMB share '{clean}' not found"))?;
    let prev = list[idx].clone();
    let mut next = prev.clone();
    if let Some(p) = req.path {
        next.path = validate_share_path(&p)?;
    }
    if let Some(b) = req.browseable {
        next.browseable = b;
    }
    if let Some(ro) = req.read_only {
        next.read_only = ro;
    }
    if let Some(g) = req.guest_ok {
        next.guest_ok = g;
    }
    if next.guest_ok {
        next.valid_users = String::new();
        next.legacy_force_root = false;
    } else {
        if let Some(vu) = req.valid_users {
            next.valid_users = sanitize_valid_users(&vu)?;
        }
        if let Some(lfr) = req.legacy_force_root {
            next.legacy_force_root = lfr;
        }
    }
    list[idx] = next.clone();
    save_shares(&list)?;
    if let Err(e) = apply_smb_config() {
        list[idx] = prev;
        let _ = save_shares(&list);
        return Err(e);
    }
    Ok(next)
}

pub fn delete_share(name: &str) -> Result<(), String> {
    let clean = sanitize_tag(name)?;
    let mut list = list_shares();
    let before = list.len();
    list.retain(|s| s.name != clean);
    if list.len() == before {
        return Err(format!("SMB share '{clean}' not found"));
    }
    save_shares(&list)?;
    apply_smb_config()
}

pub fn set_smb_user(username: &str, password: &str) -> Result<(), String> {
    let user = sanitize_tag(username)?;
    if password.len() < 4 || password.contains('\n') || password.contains('\r') || password.contains('\0') {
        return Err("Password must be at least 4 characters without control characters".into());
    }
    let exists = Command::new("id").arg(&user).status().map(|s| s.success()).unwrap_or(false);
    if !exists {
        let out = Command::new("useradd")
            .args(["-M", "-s", "/usr/sbin/nologin", &user])
            .output()
            .map_err(|e| format!("useradd failed: {e}"))?;
        if !out.status.success() && out.status.code() != Some(9) {
            let err = String::from_utf8_lossy(&out.stderr).trim().to_string();
            return Err(format!("useradd failed: {err}"));
        }
    }
    let mut child = Command::new("smbpasswd")
        .args(["-a", "-s", &user])
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| format!("smbpasswd failed (install Samba first): {e}"))?;
    if let Some(mut stdin) = child.stdin.take() {
        let _ = writeln!(stdin, "{password}\n{password}");
    }
    let out = child.wait_with_output().map_err(|e| e.to_string())?;
    if !out.status.success() {
        return Err(String::from_utf8_lossy(&out.stderr).trim().to_string());
    }
    let _ = Command::new("smbpasswd").args(["-e", &user]).status();
    let mut users = list_smb_users();
    if !users.contains(&user) {
        users.push(user);
        save_smb_users(&users)?;
    }
    Ok(())
}

fn strip_user_from_valid_users(valid_users: &str, removed: &str) -> (String, bool) {
    let orig: Vec<&str> = valid_users
        .split(|c: char| c == ',' || c.is_whitespace())
        .filter(|s| !s.is_empty())
        .collect();
    let kept: Vec<&str> = orig.iter().copied().filter(|t| *t != removed).collect();
    let changed = kept.len() != orig.len();
    (kept.join(" "), changed)
}

pub fn delete_smb_user(username: &str) -> Result<(), String> {
    let user = sanitize_tag(username)?;
    let _ = Command::new("smbpasswd").args(["-x", &user]).status();
    let mut users = list_smb_users();
    let before = users.len();
    users.retain(|u| u != &user);
    if users.len() == before {
        return Err(format!("SMB user '{user}' not found"));
    }
    save_smb_users(&users)?;

    let mut shares = list_shares();
    let mut dirty = false;
    for s in &mut shares {
        let (updated, changed) = strip_user_from_valid_users(&s.valid_users, &user);
        if changed {
            s.valid_users = updated;
            dirty = true;
        }
    }
    if dirty {
        save_shares(&shares)?;
        apply_smb_config()?;
    }
    Ok(())
}

// --- Jailed NAS File Manager APIs ---

fn now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

pub fn sanitize_nas_filename(raw: &str) -> Result<String, String> {
    let name = raw.trim();
    if name.is_empty()
        || name == "."
        || name == ".."
        || name.contains('/')
        || name.contains('\\')
        || name.chars().any(|c| c.is_control())
    {
        return Err("Invalid file or folder name".into());
    }
    Ok(name.to_string())
}

pub fn allowed_file_roots() -> Vec<(String, PathBuf, String)> {
    let mut seen: HashSet<String> = HashSet::new();
    let mut out = Vec::new();
    let mut push = |name: String, raw_path: String, kind: String| {
        let trimmed = raw_path.trim().trim_end_matches('/');
        if trimmed.is_empty() || !trimmed.starts_with('/') || is_forbidden_smb_path(trimmed) {
            return;
        }
        if seen.insert(trimmed.to_string()) {
            out.push((name, PathBuf::from(trimmed), kind));
        }
    };
    for p in crate::storage_pools::list_pools() {
        if !p.enabled || p.kind == "lvmthin" || p.kind == "rbd" || p.mountpoint.starts_with("/dev/") {
            continue;
        }
        if p.mountpoint.starts_with("/mnt/") {
            push(p.id, p.mountpoint, p.kind);
        }
    }
    for s in list_shares() {
        push(s.name, s.path, "smb".into());
    }
    out
}

fn canonical_allowed_roots() -> Vec<PathBuf> {
    allowed_file_roots()
        .into_iter()
        .filter_map(|(_, p, _)| fs::canonicalize(&p).ok().or_else(|| if p.exists() { Some(p) } else { None }))
        .collect()
}

fn has_parent_dir(p: &Path) -> bool {
    p.components().any(|c| matches!(c, Component::ParentDir))
}

pub fn resolve_jailed_existing(raw: &str) -> Result<(PathBuf, PathBuf), String> {
    let trimmed = raw.trim();
    if !trimmed.starts_with('/') || trimmed.contains('\0') {
        return Err("Path must be absolute".into());
    }
    let p = Path::new(trimmed);
    if has_parent_dir(p) || is_forbidden_smb_path(trimmed) {
        return Err("Forbidden path".into());
    }
    let canon = fs::canonicalize(p).map_err(|e| format!("Path not found: {e}"))?;
    if is_forbidden_smb_path(&canon.to_string_lossy()) {
        return Err("Forbidden path".into());
    }
    let roots = canonical_allowed_roots();
    let root = roots
        .into_iter()
        .filter(|r| canon == *r || canon.starts_with(r))
        .max_by_key(|r| r.as_os_str().len())
        .ok_or_else(|| "Path is outside allowed NAS volumes and SMB shares".to_string())?;
    Ok((canon, root))
}

pub fn resolve_jailed_new(raw: &str) -> Result<(PathBuf, PathBuf), String> {
    let trimmed = raw.trim().trim_end_matches('/');
    if !trimmed.starts_with('/') || trimmed.contains('\0') {
        return Err("Path must be absolute".into());
    }
    let p = Path::new(trimmed);
    if has_parent_dir(p) || is_forbidden_smb_path(trimmed) {
        return Err("Forbidden path".into());
    }
    let parent = p.parent().ok_or_else(|| "Invalid target path".to_string())?;
    let name = p
        .file_name()
        .and_then(|s| s.to_str())
        .ok_or_else(|| "Invalid target name".to_string())?;
    let clean_name = sanitize_nas_filename(name)?;
    let (canon_parent, root) = resolve_jailed_existing(&parent.to_string_lossy())?;
    Ok((canon_parent.join(clean_name), root))
}

fn df_stats(path: &Path) -> (String, u64, u64, u64) {
    let out = Command::new("df")
        .args(["-T", "-B1", "--"])
        .arg(path)
        .output();
    let Ok(out) = out else {
        return (String::new(), 0, 0, 0);
    };
    if !out.status.success() {
        return (String::new(), 0, 0, 0);
    }
    let txt = String::from_utf8_lossy(&out.stdout);
    let Some(line) = txt.lines().nth(1) else {
        return (String::new(), 0, 0, 0);
    };
    let cols: Vec<&str> = line.split_whitespace().collect();
    if cols.len() < 5 {
        return (String::new(), 0, 0, 0);
    }
    let fstype = cols[1].to_string();
    let total = cols[2].parse::<u64>().unwrap_or(0);
    let used = cols[3].parse::<u64>().unwrap_or(0);
    let avail = cols[4].parse::<u64>().unwrap_or(0);
    (fstype, total, used, avail)
}

pub fn list_file_volumes() -> Vec<FileVolume> {
    let shares = list_shares();
    allowed_file_roots()
        .into_iter()
        .map(|(name, path, kind)| {
            let pstr = path.to_string_lossy().trim_end_matches('/').to_string();
            let mounted = path.is_dir();
            let (fstype, total_bytes, used_bytes, avail_bytes) = if mounted {
                df_stats(&path)
            } else {
                (String::new(), 0, 0, 0)
            };
            let sh = shares.iter().find(|s| s.path.trim_end_matches('/') == pstr);
            FileVolume {
                name: sh.map(|s| s.name.clone()).unwrap_or(name),
                path: pstr,
                kind,
                fstype,
                total_bytes,
                used_bytes,
                avail_bytes,
                mounted,
                shared: sh.is_some(),
                share_name: sh.map(|s| s.name.clone()),
                share_lost: sh.is_some() && !mounted,
                guest_ok: sh.map(|s| s.guest_ok).unwrap_or(false),
                read_only: sh.map(|s| s.read_only).unwrap_or(false),
                valid_users: sh.map(|s| s.valid_users.clone()).unwrap_or_default(),
            }
        })
        .collect()
}

fn entry_ext(name: &str, is_dir: bool) -> String {
    if is_dir {
        return String::new();
    }
    Path::new(name)
        .extension()
        .and_then(|s| s.to_str())
        .map(|s| s.to_ascii_lowercase())
        .unwrap_or_default()
}

fn modified_secs(meta: &fs::Metadata) -> u64 {
    meta.modified()
        .ok()
        .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

pub fn list_dir_entries(raw_path: &str) -> Result<Vec<FileEntry>, String> {
    let (dir, _) = resolve_jailed_existing(raw_path)?;
    if !dir.is_dir() {
        return Err("Not a directory".into());
    }
    let mut entries = Vec::new();
    let rd = fs::read_dir(&dir).map_err(|e| format!("Failed reading directory: {e}"))?;
    for item in rd.flatten() {
        let name = item.file_name().to_string_lossy().to_string();
        if name == TRASH_DIR_NAME || (name.starts_with(".cero-up-") && name.ends_with(".part")) {
            continue;
        }
        let Ok(meta) = fs::symlink_metadata(item.path()) else {
            continue;
        };
        if meta.file_type().is_symlink() {
            continue;
        }
        let is_dir = meta.is_dir();
        entries.push(FileEntry {
            path: item.path().to_string_lossy().to_string(),
            ext: entry_ext(&name, is_dir),
            is_hidden: name.starts_with('.'),
            is_dir,
            size: if is_dir { 0 } else { meta.len() },
            modified: modified_secs(&meta),
            name,
        });
    }
    entries.sort_by(|a, b| {
        b.is_dir
            .cmp(&a.is_dir)
            .then_with(|| a.name.to_ascii_lowercase().cmp(&b.name.to_ascii_lowercase()))
    });
    Ok(entries)
}

pub fn search_files(raw_root: &str, query: &str) -> Result<Vec<FileEntry>, String> {
    let (root, _) = resolve_jailed_existing(raw_root)?;
    let needle = query.trim().to_ascii_lowercase();
    if needle.is_empty() {
        return Err("Search query is empty".into());
    }
    let started = std::time::Instant::now();
    let mut hits = Vec::new();
    let mut scanned = 0usize;
    let mut queue = std::collections::VecDeque::from([(root, 0usize)]);
    while let Some((dir, depth)) = queue.pop_front() {
        if hits.len() >= 200 || scanned >= 5000 || depth > 4 || started.elapsed().as_secs() >= 3 {
            break;
        }
        let Ok(rd) = fs::read_dir(&dir) else {
            continue;
        };
        for item in rd.flatten() {
            if hits.len() >= 200 || scanned >= 5000 || started.elapsed().as_secs() >= 3 {
                break;
            }
            scanned += 1;
            let name = item.file_name().to_string_lossy().to_string();
            if name == TRASH_DIR_NAME || name == ".trash" || (name.starts_with(".cero-up-") && name.ends_with(".part")) {
                continue;
            }
            let Ok(meta) = fs::symlink_metadata(item.path()) else {
                continue;
            };
            if meta.file_type().is_symlink() {
                continue;
            }
            let is_dir = meta.is_dir();
            let path = item.path();
            if name.to_ascii_lowercase().contains(&needle) {
                hits.push(FileEntry {
                    path: path.to_string_lossy().to_string(),
                    ext: entry_ext(&name, is_dir),
                    is_hidden: name.starts_with('.'),
                    is_dir,
                    size: if is_dir { 0 } else { meta.len() },
                    modified: modified_secs(&meta),
                    name,
                });
            }
            if is_dir && depth < 4 {
                queue.push_back((path, depth + 1));
            }
        }
    }
    hits.sort_by(|a, b| {
        b.is_dir
            .cmp(&a.is_dir)
            .then_with(|| a.name.to_ascii_lowercase().cmp(&b.name.to_ascii_lowercase()))
    });
    Ok(hits)
}

pub fn create_nas_dir(raw_path: &str) -> Result<String, String> {
    let (target, _) = resolve_jailed_new(raw_path)?;
    if target.exists() {
        return Err("Folder or file already exists".into());
    }
    fs::create_dir(&target).map_err(|e| format!("Failed creating folder: {e}"))?;
    Ok(target.to_string_lossy().to_string())
}

pub fn move_nas_entry(raw_path: &str, raw_dest_dir: &str) -> Result<String, String> {
    let (src, src_root) = resolve_jailed_existing(raw_path)?;
    if src == src_root {
        return Err("Cannot move a volume root".into());
    }
    let (dest_dir, _) = resolve_jailed_existing(raw_dest_dir)?;
    if !dest_dir.is_dir() {
        return Err("Destination must be an existing folder".into());
    }
    if dest_dir == src || dest_dir.starts_with(&src) {
        return Err("Cannot move a folder into itself".into());
    }
    let name = src.file_name().ok_or_else(|| "Invalid source name".to_string())?;
    let dst = dest_dir.join(name);
    if dst.exists() {
        return Err("Destination already contains an item with that name".into());
    }
    fs::rename(&src, &dst).map_err(|e| format!("Move failed: {e}"))?;
    Ok(dst.to_string_lossy().to_string())
}

fn unique_copy_path(dest_dir: &Path, src: &Path) -> Result<PathBuf, String> {
    let name = src.file_name().and_then(|s| s.to_str()).ok_or_else(|| "Invalid source name".to_string())?;
    let candidate = dest_dir.join(name);
    if !candidate.exists() {
        return Ok(candidate);
    }
    let is_dir = src.is_dir();
    let (stem, ext) = if !is_dir {
        match name.rsplit_once('.') {
            Some((s, e)) if !s.is_empty() => (s.to_string(), format!(".{e}")),
            _ => (name.to_string(), String::new()),
        }
    } else {
        (name.to_string(), String::new())
    };
    for i in 1..=99 {
        let next = if i == 1 {
            format!("{stem} (copy){ext}")
        } else {
            format!("{stem} (copy {i}){ext}")
        };
        let p = dest_dir.join(next);
        if !p.exists() {
            return Ok(p);
        }
    }
    Err("Too many copies with the same name".into())
}

fn copy_entry_no_symlink(src: &Path, dst: &Path) -> Result<(), String> {
    let meta = fs::symlink_metadata(src).map_err(|e| format!("Stat failed: {e}"))?;
    if meta.file_type().is_symlink() {
        return Err("Refusing to copy symbolic link".into());
    }
    if meta.is_file() {
        fs::copy(src, dst).map_err(|e| format!("Copy failed: {e}"))?;
        return Ok(());
    }
    if meta.is_dir() {
        fs::create_dir(dst).map_err(|e| format!("mkdir failed: {e}"))?;
        for ent in fs::read_dir(src).map_err(|e| format!("readdir failed: {e}"))? {
            let ent = ent.map_err(|e| e.to_string())?;
            copy_entry_no_symlink(&ent.path(), &dst.join(ent.file_name()))?;
        }
        return Ok(());
    }
    Err("Unsupported file type".into())
}

pub fn copy_nas_entry(raw_path: &str, raw_dest_dir: Option<&str>) -> Result<String, String> {
    let (src, src_root) = resolve_jailed_existing(raw_path)?;
    if src == src_root {
        return Err("Cannot copy a volume root".into());
    }
    let dest_dir = match raw_dest_dir.map(str::trim).filter(|s| !s.is_empty()) {
        Some(d) => {
            let (p, _) = resolve_jailed_existing(d)?;
            p
        }
        None => src.parent().ok_or_else(|| "Invalid parent".to_string())?.to_path_buf(),
    };
    if !dest_dir.is_dir() {
        return Err("Destination must be an existing folder".into());
    }
    if src.is_dir() && (dest_dir == src || dest_dir.starts_with(&src)) {
        return Err("Cannot copy a folder into itself".into());
    }
    let dst = unique_copy_path(&dest_dir, &src)?;
    copy_entry_no_symlink(&src, &dst)?;
    Ok(dst.to_string_lossy().to_string())
}

pub fn rename_nas_entry(raw_path: &str, new_name: &str) -> Result<String, String> {
    let (src, root) = resolve_jailed_existing(raw_path)?;
    if src == root {
        return Err("Cannot rename a volume root".into());
    }
    let clean = sanitize_nas_filename(new_name)?;
    let parent = src.parent().ok_or_else(|| "Invalid parent".to_string())?;
    let dst = parent.join(clean);
    if dst.exists() {
        return Err("Destination name already exists".into());
    }
    fs::rename(&src, &dst).map_err(|e| format!("Rename failed: {e}"))?;
    Ok(dst.to_string_lossy().to_string())
}

fn trash_dir(root: &Path) -> PathBuf {
    root.join(TRASH_DIR_NAME)
}

fn load_trash_manifest(root: &Path) -> Vec<TrashEntry> {
    let mf = trash_dir(root).join("manifest.json");
    fs::read_to_string(mf)
        .ok()
        .and_then(|s| serde_json::from_str(&s).ok())
        .unwrap_or_default()
}

fn save_trash_manifest(root: &Path, items: &[TrashEntry]) -> Result<(), String> {
    let td = trash_dir(root);
    fs::create_dir_all(&td).map_err(|e| e.to_string())?;
    let mf = td.join("manifest.json");
    let json = serde_json::to_string_pretty(items).map_err(|e| e.to_string())?;
    fs::write(mf, json).map_err(|e| e.to_string())
}

pub fn delete_nas_entry(raw_path: &str, permanent: bool) -> Result<(), String> {
    let (target, root) = resolve_jailed_existing(raw_path)?;
    if target == root {
        return Err("Cannot delete a volume root".into());
    }
    let in_trash = target.starts_with(trash_dir(&root));
    if permanent || in_trash {
        if target.is_dir() {
            fs::remove_dir_all(&target).map_err(|e| format!("Delete failed: {e}"))?;
        } else {
            fs::remove_file(&target).map_err(|e| format!("Delete failed: {e}"))?;
        }
        if in_trash {
            if let Some(id) = target.file_name().and_then(|s| s.to_str()) {
                let mut items = load_trash_manifest(&root);
                let before = items.len();
                items.retain(|e| e.id != id);
                if items.len() != before {
                    let _ = save_trash_manifest(&root, &items);
                }
            }
        }
        return Ok(());
    }
    let td = trash_dir(&root);
    fs::create_dir_all(&td).map_err(|e| format!("Failed creating trash dir: {e}"))?;
    let meta = fs::symlink_metadata(&target).map_err(|e| e.to_string())?;
    let is_dir = meta.is_dir();
    let size = if is_dir { 0 } else { meta.len() };
    let name = target.file_name().and_then(|s| s.to_str()).unwrap_or("item").to_string();
    let ts = now_secs();
    let mut seq = 0u32;
    let id = loop {
        let cand = format!("{ts}-{seq}");
        if !td.join(&cand).exists() {
            break cand;
        }
        seq += 1;
    };
    let dst = td.join(&id);
    fs::rename(&target, &dst).map_err(|e| format!("Move to trash failed: {e}"))?;
    let mut items = load_trash_manifest(&root);
    items.push(TrashEntry {
        id,
        name,
        original_path: target.to_string_lossy().to_string(),
        is_dir,
        size,
        deleted_at: ts,
    });
    save_trash_manifest(&root, &items)
}

pub fn list_trash(raw_root: &str) -> Result<Vec<TrashEntry>, String> {
    let (root, _) = resolve_jailed_existing(raw_root)?;
    let td = trash_dir(&root);
    let items: Vec<TrashEntry> = load_trash_manifest(&root)
        .into_iter()
        .filter(|e| td.join(&e.id).exists())
        .collect();
    Ok(items)
}

pub fn restore_trash_item(raw_root: &str, id: &str) -> Result<String, String> {
    let (root, _) = resolve_jailed_existing(raw_root)?;
    let clean_id = sanitize_tag(id)?;
    let mut items = load_trash_manifest(&root);
    let idx = items
        .iter()
        .position(|e| e.id == clean_id)
        .ok_or_else(|| "Trash item not found".to_string())?;
    let entry = items.remove(idx);
    let src = trash_dir(&root).join(&entry.id);
    if !src.exists() {
        let _ = save_trash_manifest(&root, &items);
        return Err("Trash payload missing".into());
    }
    let mut dst = PathBuf::from(&entry.original_path);
    if !dst.starts_with(&root) || dst == root {
        dst = root.join(sanitize_nas_filename(&entry.name)?);
    }
    if let Some(parent) = dst.parent() {
        let _ = fs::create_dir_all(parent);
    }
    if dst.exists() {
        let stem = dst.file_stem().and_then(|s| s.to_str()).unwrap_or("restored");
        let ext = dst.extension().and_then(|s| s.to_str()).unwrap_or("");
        let alt = if ext.is_empty() {
            format!("{stem}-restored-{}", now_secs())
        } else {
            format!("{stem}-restored-{}.{ext}", now_secs())
        };
        dst = dst.parent().unwrap_or(&root).join(alt);
    }
    fs::rename(&src, &dst).map_err(|e| format!("Restore failed: {e}"))?;
    save_trash_manifest(&root, &items)?;
    Ok(dst.to_string_lossy().to_string())
}

pub fn empty_trash(raw_root: &str) -> Result<(), String> {
    let (root, _) = resolve_jailed_existing(raw_root)?;
    let td = trash_dir(&root);
    if td.exists() {
        fs::remove_dir_all(&td).map_err(|e| format!("Empty trash failed: {e}"))?;
    }
    Ok(())
}

pub fn safe_inline_content_type(name: &str) -> Option<&'static str> {
    let ext = Path::new(name)
        .extension()
        .and_then(|s| s.to_str())
        .map(|s| s.to_ascii_lowercase())?;
    match ext.as_str() {
        "png" => Some("image/png"),
        "jpg" | "jpeg" => Some("image/jpeg"),
        "webp" => Some("image/webp"),
        "gif" => Some("image/gif"),
        "pdf" => Some("application/pdf"),
        "txt" | "md" | "log" | "csv" | "conf" | "ini" | "toml" | "yaml" | "yml" => Some("text/plain; charset=utf-8"),
        "json" => Some("application/json; charset=utf-8"),
        "mp4" | "m4v" => Some("video/mp4"),
        "webm" => Some("video/webm"),
        "ogv" => Some("video/ogg"),
        "mov" => Some("video/quicktime"),
        "mp3" => Some("audio/mpeg"),
        "wav" => Some("audio/wav"),
        "ogg" => Some("audio/ogg"),
        "m4a" => Some("audio/mp4"),
        "flac" => Some("audio/flac"),
        _ => None,
    }
}

fn upload_meta_path(id: &str) -> Result<PathBuf, String> {
    let clean = sanitize_tag(id)?;
    Ok(Path::new(UPLOADS_META_DIR).join(format!("{clean}.json")))
}

fn cleanup_stale_nas_uploads(max_age_secs: u64) {
    let now = now_secs();
    let Ok(rd) = fs::read_dir(UPLOADS_META_DIR) else {
        return;
    };
    for ent in rd.flatten() {
        let p = ent.path();
        if p.extension().and_then(|s| s.to_str()) != Some("json") {
            continue;
        }
        let Ok(raw) = fs::read_to_string(&p) else {
            continue;
        };
        let Ok(sess) = serde_json::from_str::<NasUploadSession>(&raw) else {
            continue;
        };
        if now.saturating_sub(sess.created_at) > max_age_secs {
            let _ = fs::remove_file(&sess.part_path);
            let _ = fs::remove_file(&p);
        }
    }
}

pub fn init_nas_upload(raw_dir: &str, raw_name: &str, size: u64, hint_id: Option<&str>) -> Result<(NasUploadSession, u64), String> {
    cleanup_stale_nas_uploads(24 * 3600);
    let (dir, _) = resolve_jailed_existing(raw_dir)?;
    if !dir.is_dir() {
        return Err("Destination is not a directory".into());
    }
    let name = sanitize_nas_filename(raw_name)?;
    let _ = fs::create_dir_all(UPLOADS_META_DIR);
    if let Some(hid) = hint_id.filter(|s| !s.trim().is_empty()) {
        if let Ok(sess) = load_nas_upload(hid) {
            if sess.dir == dir.to_string_lossy() && sess.name == name && sess.size == size {
                let offset = fs::metadata(&sess.part_path).map(|m| m.len()).unwrap_or(0);
                return Ok((sess, offset));
            }
        }
    }
    let ts = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let id = format!("up_{ts}");
    let part_path = dir.join(format!(".cero-up-{id}.part"));
    let dest_path = dir.join(&name);
    fs::File::create(&part_path).map_err(|e| format!("Failed creating temp upload file: {e}"))?;
    let sess = NasUploadSession {
        id: id.clone(),
        dir: dir.to_string_lossy().to_string(),
        name,
        part_path: part_path.to_string_lossy().to_string(),
        dest_path: dest_path.to_string_lossy().to_string(),
        size,
        created_at: now_secs(),
    };
    let json = serde_json::to_string(&sess).map_err(|e| e.to_string())?;
    fs::write(upload_meta_path(&id)?, json).map_err(|e| e.to_string())?;
    Ok((sess, 0))
}

pub fn load_nas_upload(id: &str) -> Result<NasUploadSession, String> {
    let mp = upload_meta_path(id)?;
    let raw = fs::read_to_string(&mp).map_err(|_| "Upload session not found".to_string())?;
    let sess: NasUploadSession = serde_json::from_str(&raw).map_err(|e| e.to_string())?;
    // Re-validate jail in case storage config changed after init.
    let _ = resolve_jailed_existing(&sess.dir)?;
    Ok(sess)
}

pub fn nas_upload_offset(sess: &NasUploadSession) -> u64 {
    fs::metadata(&sess.part_path).map(|m| m.len()).unwrap_or(0)
}

pub fn finish_nas_upload(id: &str) -> Result<String, String> {
    let sess = load_nas_upload(id)?;
    let actual = nas_upload_offset(&sess);
    if actual != sess.size {
        return Err(format!("Incomplete upload: got {actual} of {} bytes", sess.size));
    }
    fs::rename(&sess.part_path, &sess.dest_path)
        .map_err(|e| format!("Failed finalizing upload: {e}"))?;
    let _ = fs::remove_file(upload_meta_path(id)?);
    Ok(sess.dest_path)
}

pub fn cancel_nas_upload(id: &str) -> Result<(), String> {
    let mp = upload_meta_path(id)?;
    if let Ok(raw) = fs::read_to_string(&mp) {
        if let Ok(sess) = serde_json::from_str::<NasUploadSession>(&raw) {
            let _ = fs::remove_file(&sess.part_path);
        }
    }
    let _ = fs::remove_file(&mp);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn skips_private_share_with_empty_valid_users() {
        let conf = render_smb_conf(&[SmbShare {
            name: "locked".into(),
            path: "/mnt/cero-disks/locked".into(),
            browseable: true,
            read_only: false,
            guest_ok: false,
            valid_users: "   ".into(),
            legacy_force_root: true,
        }]);
        assert!(!conf.contains("[locked]"));
        assert!(!conf.contains("force user = root"));
    }

    #[test]
    fn renders_valid_smb_conf_guest_and_private() {
        let conf = render_smb_conf(&[
            SmbShare {
                name: "media".into(),
                path: "/mnt/cero-disks/media".into(),
                browseable: true,
                read_only: false,
                guest_ok: true,
                valid_users: "should_be_ignored".into(),
                legacy_force_root: false,
            },
            SmbShare {
                name: "Storage".into(),
                path: "/mnt/cero-disks/Storage".into(),
                browseable: true,
                read_only: false,
                guest_ok: false,
                valid_users: "admin".into(),
                legacy_force_root: false,
            },
            SmbShare {
                name: "Legacy".into(),
                path: "/mnt/cero-disks/Legacy".into(),
                browseable: true,
                read_only: false,
                guest_ok: false,
                valid_users: "admin".into(),
                legacy_force_root: true,
            },
        ]);
        assert!(conf.contains("follow symlinks = no"));
        assert!(conf.contains("wide links = no"));
        assert!(conf.contains("force user = nobody"));
        assert!(!conf.contains("should_be_ignored"));
        assert!(conf.contains("valid users = admin"));
        let storage_sec = conf.split("[Storage]").nth(1).unwrap().split("[Legacy]").next().unwrap();
        assert!(!storage_sec.contains("force user = root"));
        let legacy_sec = conf.split("[Legacy]").nth(1).unwrap();
        assert!(legacy_sec.contains("force user = root"));
    }

    #[test]
    fn sanitizes_valid_users_and_strips_removed() {
        assert_eq!(sanitize_valid_users("admin, ops @staff").unwrap(), "admin ops @staff");
        assert!(sanitize_valid_users("admin\npath = /etc").is_err());
        assert!(sanitize_valid_users("[evil]").is_err());
        let (out, changed) = strip_user_from_valid_users("admin, bob alice", "bob");
        assert!(changed);
        assert_eq!(out, "admin alice");
        let (same, changed2) = strip_user_from_valid_users("admin alice", "nobody");
        assert!(!changed2);
        assert_eq!(same, "admin alice");
    }

    #[test]
    fn sanitizes_nas_filenames_and_inline_mime() {
        assert_eq!(sanitize_nas_filename("My Backup (1).tar.zst").unwrap(), "My Backup (1).tar.zst");
        assert!(sanitize_nas_filename("../secret").is_err());
        assert!(sanitize_nas_filename("a/b").is_err());
        assert!(sanitize_nas_filename("a\\b").is_err());
        assert!(sanitize_nas_filename(".").is_err());
        assert!(safe_inline_content_type("evil.html").is_none());
        assert!(safe_inline_content_type("xss.svg").is_none());
        assert_eq!(safe_inline_content_type("photo.JPG"), Some("image/jpeg"));
    }

    #[test]
    fn copies_files_and_dirs_with_dedup_and_blocks_symlinks() {
        let base = std::env::temp_dir().join(format!("cero-smb-cp-{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        fs::create_dir_all(base.join("sub")).unwrap();
        let f = base.join("clip.mp4");
        fs::write(&f, b"hello").unwrap();
        let d1 = unique_copy_path(&base, &f).unwrap();
        assert_eq!(d1.file_name().unwrap().to_str().unwrap(), "clip (copy).mp4");
        copy_entry_no_symlink(&f, &d1).unwrap();
        assert_eq!(fs::read(&d1).unwrap(), b"hello");
        let d2 = unique_copy_path(&base, &f).unwrap();
        assert_eq!(d2.file_name().unwrap().to_str().unwrap(), "clip (copy 2).mp4");
        let sub_dst = base.join("sub-copy");
        fs::write(base.join("sub/a.txt"), b"ok").unwrap();
        copy_entry_no_symlink(&base.join("sub"), &sub_dst).unwrap();
        assert_eq!(fs::read(sub_dst.join("a.txt")).unwrap(), b"ok");
        #[cfg(unix)]
        {
            let link = base.join("escape");
            std::os::unix::fs::symlink("/etc/hostname", &link).unwrap();
            assert!(copy_entry_no_symlink(&link, &base.join("escape-copy")).is_err());
        }
        let _ = fs::remove_dir_all(&base);
    }
}
