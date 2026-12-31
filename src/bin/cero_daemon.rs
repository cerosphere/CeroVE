use std::collections::HashMap;
use std::env;
use std::fs;
use std::net::SocketAddr;
use std::process::Stdio;
use std::sync::Arc;
use tokio::sync::{Mutex, RwLock};

use axum::{
    body::Body,
    extract::{
        ws::{Message, WebSocket, WebSocketUpgrade},
        DefaultBodyLimit, Multipart, Path, Query, State,
    },
    http::{header, HeaderMap, HeaderValue, Request, StatusCode},
    middleware::{self, Next},
    response::{
        sse::{Event, KeepAlive, Sse},
        IntoResponse, Response,
    },
    routing::{delete, get, post, put},
    Json, Router,
};
use futures_util::{stream, SinkExt, StreamExt};
use serde::Deserialize;
use serde_json::json;
use tokio::io::{AsyncReadExt, AsyncSeekExt, AsyncWriteExt};
use tokio::net::TcpStream;

use cero_core::auth::{
    add_acl, add_webauthn_cred, can_access_object, constant_time_eq, create_token, create_user,
    delete_acl, delete_group, delete_resource_pool, delete_token, delete_user,
    delete_webauthn_cred, extract_cookie_token, get_security_policy, get_siem_target, get_webauthn_cred,
    has_privilege, list_acls, list_audit_log, list_groups, list_resource_pools, list_roles,
    list_tokens, list_users, list_webauthn_creds, record_audit, save_security_policy, save_siem_target,
    sync_realm, tfa_factors_for, update_user, update_webauthn_sign_count, upsert_group,
    upsert_resource_pool, user_totp_secret, verify_totp_or_recovery,
    verify_webauthn_assertion, verify_webauthn_registration, AddAclRequest, AuthStore,
    CreateTokenRequest, WebAuthnCredential,
    CreateUserRequest, SecurityPolicy, SessionInfo, UpdateUserRequest, UpsertGroupRequest,
    UpsertResourcePoolRequest,
};
use cero_core::backup::{
    add_pbs_job, add_schedule, backups_dir_for, create_ct_backup_opts, create_vm_backup_opts,
    create_vm_incremental_backup, delete_backup_in, delete_pbs_job, delete_schedule,
    delete_remote_backup, delete_s3_backup, encrypt_backup_in, extract_backup_file, get_remote_backup_config, inspect_backup_config,
    list_backup_files, list_backups_in, list_pbs_jobs, list_pbs_snapshots, list_remote_backups, list_s3_backups, list_schedules,
    prune_backups_in, prune_s3_backups, pull_remote_backup, pull_s3_backup, restore_backup_opts_ext, run_pbs_job_now, run_schedule_now,
    save_remote_backup_config, set_backup_protection_in, sync_backup_to_remote,
    verify_backup_in, vm_dirty_bitmap_op, AddPbsJobRequest, AddScheduleRequest,
    RemoteBackupConfig, RestoreOptions,
};
use cero_core::cluster::{
    add_cluster_node, cluster_config_state, create_cluster, delete_ha_affinity, delete_ha_group,
    delete_ha_resource, delete_stonith_device, ensure_cluster_write_quorum, evacuate_node_ha_guests,
    fence_node, fetch_cluster_peers, get_ha_maintenance, get_watchdog_cfg, is_quorum_gated_mutation,
    list_ha_affinity, list_ha_groups, list_ha_resources, list_stonith_devices, load_cluster,
    migrate_ct_to_peer, migrate_vm_to_peer, proxy_peer_api, proxy_peer_download_bytes,
    proxy_peer_upload, remove_cluster_node, save_watchdog_cfg, seed_cluster_peers_from_config,
    set_ha_maintenance, stream_clone_ct_to_peer, stream_clone_vm_to_peer, sync_cluster_configs,
    upsert_ha_affinity, upsert_ha_group, upsert_ha_resource, upsert_stonith_device,
    ClusterPeerOverview, CreateClusterRequest, HaWatchdogConfig, JoinNodeRequest, StonithDevice,
    UpsertHaAffinityRequest, UpsertHaGroupRequest, UpsertHaRequest,
};
use cero_core::esxi::{
    delete_esxi_source, import_esxi_vm, list_esxi_sources, list_esxi_vms, upsert_esxi_source,
    ImportEsxiVmRequest, UpsertEsxiSourceRequest,
};
use cero_core::enterprise::{
    add_realm, bootstrap_ceph_mon, ceph_crush_and_logs, ceph_osd_action, ceph_rgw_status,
    ceph_scrub, ceph_status, create_ceph_osd, create_ceph_pool, create_cephfs, delete_ceph_pool,
    configure_qdevice, delete_realm, get_acme_config, init_corosync, install_ceph, list_ceph_osds,
    list_ceph_pools, list_realms, qdevice_status, quorum_status, read_or_render_corosync_conf,
    remove_qdevice, renew_acme_cert, save_acme_config, sync_ceph_to_cluster, update_ceph_pool,
    AcmeConfig, AddRealmRequest, UpdateCephPoolRequest,
};
use cero_core::firewall::{
    add_alias, add_ipset, add_rule, add_security_group_v2, apply_nftables, delete_alias,
    delete_ipset, delete_rule, delete_security_group, get_fw_options, get_guest_fw_options,
    get_rule_scope, list_aliases, list_ipsets, list_rules, list_security_groups, read_firewall_log,
    save_fw_options, save_guest_fw_options, update_rule, AddFirewallRuleRequest, FwGroupRule,
    FwOptions, GuestFwOptions, UpdateFirewallRuleRequest,
};
use cero_core::kvm::{
    add_vm_disk_opts, bind_pci_vfio, change_vm_cdrom, clone_vm_full_opts, clone_vm_online_opts, convert_to_template, create_snapshot,
    create_vm, delete_custom_cpu_model, delete_mapping, delete_snapshot, delete_vm, dump_cloudinit_config,
    generate_cloudinit_iso, get_vm_config, import_vm_disk, list_custom_cpu_models, list_mappings, list_mdev_devices, list_pci_devices, list_qemu_machine_types, list_sriov_devices,
    list_snapshots, list_usb_devices, list_vms, move_vm_disk_live_opts, qga_exec,
    qmp_hotplug_disk, qmp_hotplug_memory, qmp_hotplug_nic, qmp_hotplug_vcpu,
    qmp_live_delete_snapshot, qmp_live_rollback, qmp_live_snapshot_opts, qmp_monitor_command,
    qmp_shutdown, qmp_simple_action, read_running_pid, record_snapshot_meta, remove_vm_extra_disk,
    resize_vm_disk_idx, revert_vm_pending, rollback_snapshot, sanitize_tag, set_sriov_numvfs, start_vm, stop_vm,
    update_vm, upsert_custom_cpu_model, upsert_mapping, vm_serial_path, CloudInitConfig, CreateVmRequest, CustomCpuModel, ResourceMapping,
    UpdateVmRequest,
};
use cero_core::lxc::{
    clone_container_full_opts, container_action, convert_ct_to_template, create_container,
    create_ct_snapshot_named, delete_ct_snapshot, delete_lxc_template_in,
    download_lxc_template_in, download_lxc_template_url_in, list_containers, list_ct_snapshots,
    list_local_lxc_templates_in, list_lxc_templates_in, move_ct_volume_opts, pull_oci_template_in,
    read_ct_extended_meta, refresh_template_catalog, resize_ct_volume_opts, rollback_ct_snapshot,
    template_catalog_stale, templates_cache_dir_for, update_container, CreateContainerRequest,
    UpdateContainerRequest,
};
use cero_core::network::{
    add_bond, add_bridge, add_vlan, delete_interface, get_network_pending_diff,
    list_interfaces, revert_network_pending, update_interface, CreateBondRequest,
    CreateBridgeRequest, CreateVlanRequest, UpdateInterfaceRequest,
};
use cero_core::raid::{
    create_raid_array, format_physical_disk, get_disk_detail, init_gpt_disk, list_disks_detailed,
    list_raid_arrays, mount_physical_disk, scan_and_import_raid, set_disk_spindown,
    sleep_disk_now, wipe_physical_disk, CreateRaidRequest, DeviceRequest, FormatDiskRequest,
    MountDiskRequest, SpindownRequest,
};
use cero_core::sdn::{
    add_replication_job, add_vnet, allocate_sdn_ip, apply_sdn, delete_replication_job, delete_vnet,
    apply_frr_live, frr_status, list_replication_jobs, list_sdn_ipam, list_vnets, AddReplicationRequest, AddVnetRequest,
};
use cero_core::smb::{
    add_share, cancel_nas_upload, copy_nas_entry, create_nas_dir, delete_nas_entry, delete_share,
    delete_smb_user, empty_trash, finish_nas_upload, init_nas_upload, install_samba,
    list_dir_entries, list_file_volumes, list_trash, load_nas_upload, move_nas_entry,
    nas_upload_offset, rename_nas_entry,
    resolve_jailed_existing, restore_trash_item, safe_inline_content_type, sanitize_nas_filename,
    search_files, set_smb_user, smb_status, update_share, AddShareRequest, SetSmbUserRequest,
    UpdateShareRequest, UPLOAD_CHUNK_BYTES,
};
use cero_core::storage::{
    delete_iso_in, delete_orphan_volume_in, delete_snippet_in, download_iso_in, isos_dir_for,
    list_block_disks, list_isos_in, list_pool_volumes_in, list_snippets_in, read_snippet_in,
    sanitize_filename, save_snippet_in, DownloadIsoRequest,
};
use cero_core::storage_pools::{
    add_pool, create_lvm_thin, create_zfs_pool_opts, create_zfs_snapshot, delete_pool,
    list_iscsi_sessions, list_lvm_thin, list_pools, list_zfs_pools, list_zfs_snapshots,
    logout_iscsi, update_pool, zfs_scrub, zfs_snapshot_action, AddPoolRequest,
    UpdatePoolRequest,
};
use cero_core::system::{
    add_apt_repo, add_apt_repo_preset, apt_upgrade_status, collect_support_bundle, dispatch_notification_filtered,
    get_apt_changelog, get_datacenter_options, get_host_system_info, get_ksm_status, get_metric_server_config,
    get_notification_config, get_tls_cert_info, list_apt_history, list_apt_repos, list_apt_updates, list_notes,
    list_services, node_power_action, read_syslog, refresh_apt_updates,
    render_prometheus_metrics, save_datacenter_options, save_metric_server_config, save_note,
    save_notification_config, service_action, set_host_timezone, set_ksm, toggle_apt_repo,
    update_host_dns, update_host_hosts, upgrade_apt_packages, upload_custom_tls_cert,
    DatacenterOptions, MetricServerConfig, NotificationConfig,
};
use cero_core::tasks::TaskStore;
use cero_core::telemetry::{
    collect_telemetry, load_history_range, read_guest_rrd_range, NodeTelemetry, TELEMETRY_CACHE_PATH,
};

#[derive(Clone)]
struct AppState {
    auth: AuthStore,
    tasks: TaskStore,
    login_failures: Arc<Mutex<HashMap<String, Vec<u64>>>>,
    peers_cache: Arc<RwLock<Vec<ClusterPeerOverview>>>,
    spice_tickets: Arc<Mutex<HashMap<String, (u32, u16, u64)>>>,
}

#[derive(Deserialize)]
struct PeersQuery {
    fresh: Option<bool>,
}

async fn refresh_peers_cache_now(cache: Arc<RwLock<Vec<ClusterPeerOverview>>>) {
    let seeded = seed_cluster_peers_from_config();
    {
        let mut guard = cache.write().await;
        let existing: HashMap<String, ClusterPeerOverview> =
            guard.drain(..).map(|p| (p.name.clone(), p)).collect();
        *guard = seeded
            .into_iter()
            .map(|p| existing.get(&p.name).cloned().unwrap_or(p))
            .collect();
    }
    tokio::spawn(async move {
        let fresh = fetch_cluster_peers(None, None).await;
        *cache.write().await = fresh;
    });
}

#[derive(Deserialize)]
struct LoginRequest {
    username: String,
    password: String,
    totp_code: Option<String>,
    #[serde(default)]
    realm: Option<String>,
}

#[derive(Deserialize)]
struct CloneVmRequest {
    name: String,
    target_id: Option<u32>,
    linked: Option<bool>,
    target_storage: Option<String>,
    target_node: Option<String>,
}

#[derive(Deserialize)]
struct CloneCtRequest {
    name: String,
    target_id: Option<u32>,
    #[serde(default)]
    linked: bool,
    target_storage: Option<String>,
    target_node: Option<String>,
}

#[derive(Deserialize)]
struct AddDiskRequest {
    size_gb: u64,
    storage: Option<String>,
    bus: Option<String>,
}

#[derive(Deserialize)]
struct ResizeVmDiskRequest {
    size_gb: u64,
    disk_idx: Option<usize>,
}

#[derive(Deserialize)]
struct BackupProtectRequest {
    protected: Option<bool>,
    notes: Option<String>,
}

#[derive(Deserialize)]
struct ResizeCtRequest {
    size_gb: u64,
    mode: Option<String>,
    volume: Option<String>,
}

#[derive(Deserialize)]
struct MigrateVmRequest {
    target_node: String,
    online: Option<bool>,
    live: Option<bool>,
}

#[derive(Deserialize)]
struct DownloadTemplateRequest {
    #[serde(default)]
    dist: String,
    #[serde(default)]
    release: String,
    #[serde(default)]
    url: Option<String>,
    #[serde(default)]
    filename: Option<String>,
}

#[derive(Deserialize)]
struct CephOsdRequest {
    device: String,
}

#[derive(Deserialize)]
struct SaveNoteRequest {
    key: String,
    text: String,
}

#[derive(Deserialize)]
struct DiskDetailQuery {
    device: String,
}

#[derive(Deserialize)]
struct ImportDiskRequest {
    source_path: String,
}

#[derive(Deserialize)]
struct SnapshotRequest {
    name: String,
    description: Option<String>,
    include_ram: Option<bool>,
}

#[derive(Deserialize)]
struct StorageQuery {
    storage: Option<String>,
}

#[derive(Deserialize)]
struct HistoryQuery {
    range: Option<String>,
}

#[derive(Deserialize)]
struct ZfsScrubRequest {
    pool: String,
}

#[derive(Deserialize)]
struct ZfsSnapRequest {
    dataset: String,
    name: String,
}

#[derive(Deserialize)]
struct ZfsCreateRequest {
    name: String,
    raid_level: Option<String>,
    devices: Vec<String>,
    #[serde(default)]
    ashift: Option<u8>,
    #[serde(default)]
    compression: Option<String>,
    #[serde(default)]
    checksum: Option<String>,
    #[serde(default)]
    add_storage: Option<bool>,
}

#[derive(Deserialize)]
struct LvmCreateRequest {
    name: String,
    device: String,
    #[serde(default)]
    add_storage: Option<bool>,
}

#[derive(Deserialize)]
struct MonitorRequest {
    command: String,
}

#[derive(Deserialize)]
struct MoveDiskRequest {
    storage: String,
    disk_idx: Option<usize>,
    delete_source: Option<bool>,
}

#[derive(Deserialize)]
struct BackupOptsQuery {
    storage: Option<String>,
    compression: Option<String>,
    mode: Option<String>,
}

#[derive(Deserialize)]
struct HostSysUpdateRequest {
    dns: Option<String>,
    hosts: Option<String>,
    timezone: Option<String>,
}

#[derive(Deserialize)]
struct FwAliasRequest {
    name: String,
    cidr: String,
    comment: Option<String>,
}

#[derive(Deserialize)]
struct FwGroupRequest {
    name: String,
    #[serde(default = "default_fw_group_proto")]
    protocol: String,
    #[serde(default)]
    ports: String,
    comment: Option<String>,
    #[serde(default)]
    rules: Option<Vec<FwGroupRule>>,
}

fn default_fw_group_proto() -> String {
    "tcp".into()
}

#[derive(Deserialize)]
struct PullOciRequest {
    image_ref: String,
    filename: Option<String>,
}

#[derive(Deserialize)]
struct AptPresetRequest {
    preset: String,
}

#[derive(Deserialize)]
struct PeerProxyRequest {
    node: String,
    method: String,
    path: String,
    body: Option<serde_json::Value>,
}

#[derive(Deserialize)]
struct CephBootstrapRequest {
    public_network: Option<String>,
}

#[derive(Deserialize)]
struct CephPoolRequest {
    name: String,
    pg_num: Option<u32>,
    register_storage: Option<bool>,
}

#[derive(Deserialize)]
struct CephFsRequest {
    name: String,
}

#[derive(Deserialize)]
struct IscsiRequest {
    portal: String,
    iqn: Option<String>,
    chap_user: Option<String>,
    chap_password: Option<String>,
}

#[derive(Deserialize)]
struct BackupFileQuery {
    storage: Option<String>,
    path: String,
}

#[derive(Deserialize)]
struct OidcStartQuery {
    realm: String,
}

#[derive(Deserialize)]
struct OidcCallbackQuery {
    code: String,
    state: String,
}

#[derive(Deserialize)]
struct HotplugRequest {
    memory_mb: Option<u64>,
    cores: Option<u32>,
    disk_gb: Option<u64>,
    nic_bridge: Option<String>,
    nic_vlan: Option<u16>,
}

#[derive(Deserialize)]
struct FwIpSetRequest {
    name: String,
    cidrs: Vec<String>,
    comment: Option<String>,
}

#[derive(Deserialize)]
struct KsmUpdateRequest {
    enabled: bool,
    pages_to_scan: Option<u64>,
    sleep_millisecs: Option<u64>,
}

#[derive(Deserialize)]
struct TestNotifyRequest {
    title: Option<String>,
    message: Option<String>,
    #[serde(default)]
    target: Option<String>,
    #[serde(default)]
    matcher: Option<String>,
}

#[derive(Deserialize)]
struct SdnAllocRequest {
    vnet: String,
}

#[derive(Deserialize)]
struct BackupVerifyRequest {
    name: String,
    #[serde(default)]
    storage: Option<String>,
}

#[derive(Deserialize)]
struct BackupPruneRequest {
    #[serde(default)]
    storage: Option<String>,
    #[serde(default = "default_true_opt")]
    dry_run: bool,
    #[serde(default)]
    keep_last: usize,
    #[serde(default)]
    keep_daily: usize,
    #[serde(default)]
    keep_weekly: usize,
    #[serde(default)]
    keep_monthly: usize,
    #[serde(default)]
    keep_yearly: usize,
}

fn default_true_opt() -> bool {
    true
}

#[derive(Deserialize)]
struct ShellQuery {
    target: Option<String>,
    cols: Option<u16>,
    rows: Option<u16>,
}

#[derive(Deserialize)]
struct VncQuery {
    node: Option<String>,
}

#[derive(Deserialize)]
struct PeerPathQuery {
    node: String,
    path: String,
}

#[derive(Deserialize)]
struct HaMaintRequest {
    node: String,
    enabled: bool,
}

#[derive(Deserialize)]
struct ZfsSnapActionRequest {
    target: String,
    action: String,
}

#[tokio::main]
async fn main() {
    let bind_addr: SocketAddr = env::var("CERO_DAEMON_BIND")
        .unwrap_or_else(|_| "127.0.0.1:85".into())
        .parse()
        .expect("CERO_DAEMON_BIND must be host:port");

    let peers_cache = Arc::new(RwLock::new(seed_cluster_peers_from_config()));
    let peers_bg = Arc::clone(&peers_cache);
    tokio::spawn(async move {
        loop {
            let fresh = fetch_cluster_peers(None, None).await;
            *peers_bg.write().await = fresh;
            tokio::time::sleep(std::time::Duration::from_secs(5)).await;
        }
    });

    let state = AppState {
        auth: AuthStore::new(),
        tasks: TaskStore::new(),
        login_failures: Arc::new(Mutex::new(HashMap::new())),
        peers_cache,
        spice_tickets: Arc::new(Mutex::new(HashMap::new())),
    };
    if !list_vnets().is_empty() {
        let _ = apply_sdn();
    }

    let app = Router::new()
        .route("/", get(|| async { serve_web_asset("/") }))
        .route("/index.html", get(|| async { serve_web_asset("/index.html") }))
        .route("/nas", get(|| async { serve_web_asset("/nas") }))
        .route("/nas.html", get(|| async { serve_web_asset("/nas.html") }))
        .route("/assets/{*path}", get(|Path(p): Path<String>| async move { serve_web_asset(&format!("/assets/{p}")) }))
        .route("/novnc/{*path}", get(serve_novnc_asset))
        .route("/xterm/{*path}", get(serve_xterm_asset))
        .route("/metrics", get(api_prometheus_metrics))
        .route("/api/v1/health", get(api_health))
        .route("/api/v1/version", get(api_version))
        .route("/api/v1/openapi.json", get(api_openapi_json))
        .route("/api2/json/version", get(api_version))
        .route("/api2/json/nodes", get(api_list_nodes))
        .route("/api2/json/cluster/status", get(api_cluster_status))
        .route("/api2/json/cluster/resources", get(api_cluster_resources))
        .route("/api2/json/pools", get(api_list_rpools))
        .route("/api2/json/access/users", get(api_list_users))
        .route("/api2/json/access/roles", get(api_list_roles))
        .route("/api2/json/nodes/{node}/status", get(api_pve_node_status))
        .route("/api2/json/nodes/{node}/qemu", get(api_pve_node_qemu))
        .route("/api2/json/nodes/{node}/qemu/{id}/status/current", get(api_pve_node_vm_status))
        .route("/api2/json/nodes/{node}/lxc", get(api_pve_node_lxc))
        .route("/api2/json/nodes/{node}/lxc/{name}/status/current", get(api_pve_node_ct_status))
        .route("/api2/json/nodes/{node}/storage", get(api_pve_node_storage))
        .route("/api2/json/nodes/{node}/tasks", get(api_pve_node_tasks))
        .route("/api/v1/nodes", get(api_list_nodes))
        .route("/api/v1/auth/login", post(api_login))
        .route("/api/v1/auth/logout", post(api_logout))
        .route("/api/v1/auth/me", get(api_auth_me))
        .route("/api/v1/auth/realms-public", get(api_realms_public))
        .route("/api/v1/auth/oidc/start", get(api_oidc_start))
        .route("/api/v1/auth/oidc/callback", get(api_oidc_callback))
        .route("/api/v1/auth/webauthn/credentials", get(api_list_webauthn))
        .route("/api/v1/auth/webauthn/credentials/{id}", delete(api_delete_webauthn))
        .route("/api/v1/auth/webauthn/register/start", post(api_webauthn_reg_start))
        .route("/api/v1/auth/webauthn/register/finish", post(api_webauthn_reg_finish))
        .route("/api/v1/auth/tfa", post(api_tfa_finish))
        .route("/api/v1/auth/tfa/webauthn-start", post(api_tfa_webauthn_start))
        .route("/internal/spice-ticket/{token}", get(api_internal_consume_spice_ticket))
        .route("/api/v1/security/policy", get(api_get_sec_policy).put(api_save_sec_policy))
        .route("/api/v1/security/siem", get(api_get_siem).put(api_save_siem))
        .route("/api/v1/audit", get(api_list_audit))
        .route("/api/v1/node/telemetry", get(api_telemetry))
        .route("/api/v1/node/history", get(api_history))
        .route("/api/v1/node/pci", get(api_list_pci))
        .route("/api/v1/node/pci/{bdf}/vfio", post(api_set_pci_vfio))
        .route("/api/v1/node/usb", get(api_list_usb))
        .route("/api/v1/node/ksm", get(api_get_ksm).post(api_set_ksm))
        .route("/api/v1/mappings", get(api_list_mappings).post(api_upsert_mapping))
        .route("/api/v1/mappings/{id}", delete(api_delete_mapping))
        .route("/api/v1/node/services", get(api_list_services))
        .route("/api/v1/node/services/{unit}/{action}", post(api_service_action))
        .route("/api/v1/node/system-info", get(api_host_system_info).post(api_update_host_sysinfo))
        .route("/api/v1/node/power/{action}", post(api_node_power))
        .route("/api/v1/node/syslog", get(api_syslog))
        .route("/api/v1/node/updates", get(api_list_updates))
        .route("/api/v1/node/updates/refresh", post(api_refresh_updates))
        .route("/api/v1/node/updates/upgrade", post(api_upgrade_updates))
        .route("/api/v1/node/apt-repos", get(api_list_apt_repos).post(api_add_apt_repo))
        .route("/api/v1/node/apt-repos/toggle", post(api_toggle_apt_repo))
        .route("/api/v1/node/apt-repos/preset", post(api_add_apt_repo_preset))
        .route("/api/v1/node/apt-history", get(api_apt_history))
        .route("/api/v1/node/apt-changelog", get(api_apt_changelog))
        .route("/api/v1/cluster/cpu-models", get(api_list_cpu_models).post(api_upsert_cpu_model))
        .route("/api/v1/cluster/cpu-models/{id}", delete(api_delete_cpu_model))
        .route("/api/v1/datacenter/options", get(api_get_dc_options).put(api_save_dc_options))
        .route("/api/v1/node/certificates", get(api_get_certificates))
        .route("/api/v1/node/certificates/upload", post(api_upload_certificate))
        .route("/api/v1/notes", get(api_list_notes).put(api_save_note))
        .route("/api/v1/notifications", get(api_get_notifications).put(api_save_notifications))
        .route("/api/v1/notifications/test", post(api_test_notifications))
        .route("/api/v1/ceph/status", get(api_ceph_status))
        .route("/api/v1/ceph/diagnostics", get(api_ceph_diagnostics))
        .route("/api/v1/ceph/rgw", get(api_ceph_rgw))
        .route("/api/v1/ceph/mirror/{pool}", get(api_ceph_mirror_status).post(api_ceph_mirror_set))
        .route("/api/v1/ceph/scrub", post(api_ceph_scrub))
        .route("/api/v1/node/sriov", get(api_list_sriov).post(api_set_sriov))
        .route("/api/v1/node/support-bundle", get(api_support_bundle))
        .route("/api/v1/ceph/install", post(api_ceph_install))
        .route("/api/v1/ceph/bootstrap", post(api_ceph_bootstrap))
        .route("/api/v1/ceph/join", post(api_ceph_join))
        .route("/api/v1/ceph/osd", post(api_ceph_osd))
        .route("/api/v1/ceph/osds", get(api_list_ceph_osds))
        .route("/api/v1/ceph/osds/{id}/{action}", post(api_ceph_osd_action))
        .route("/api/v1/ceph/pools", get(api_list_ceph_pools).post(api_create_ceph_pool))
        .route("/api/v1/ceph/pools/{name}", put(api_update_ceph_pool).delete(api_delete_ceph_pool))
        .route("/api/v1/ceph/fs", post(api_create_cephfs))
        .route("/api/v1/metrics/config", get(api_get_metrics_config).put(api_save_metrics_config))
        .route("/api/v1/cluster/quorum", get(api_quorum_status))
        .route("/api/v1/cluster/corosync-init", post(api_corosync_init))
        .route("/api/v1/cluster/corosync-conf", get(api_corosync_conf))
        .route("/api/v1/cluster/stonith", get(api_list_stonith).post(api_upsert_stonith))
        .route("/api/v1/cluster/stonith/{node}", delete(api_delete_stonith))
        .route("/api/v1/cluster/stonith/{node}/fence", post(api_fence_stonith))
        .route("/api/v1/cluster/qdevice", get(api_get_qdevice).post(api_set_qdevice).delete(api_delete_qdevice))
        .route("/api/v1/cluster/kv", get(api_kv_list))
        .route("/api/v1/cluster/kv/merge", post(api_kv_merge))
        .route("/api/v1/cluster/kv/sync", post(api_kv_sync))
        .route("/api/v1/cluster/kv/{*key}", get(api_kv_get).put(api_kv_put).delete(api_kv_delete))
        .route("/api/v1/realms", get(api_list_realms).post(api_add_realm))
        .route("/api/v1/realms/{name}", delete(api_delete_realm))
        .route("/api/v1/realms/{name}/sync", post(api_sync_realm))
        .route("/api/v1/acme", get(api_get_acme).put(api_save_acme))
        .route("/api/v1/acme/renew", post(api_renew_acme))
        .route("/api/v1/network", get(api_list_network))
        .route("/api/v1/network/bridge", post(api_add_bridge))
        .route("/api/v1/network/bond", post(api_add_bond))
        .route("/api/v1/network/vlan", post(api_add_vlan))
        .route("/api/v1/network/apply", post(api_apply_network))
        .route("/api/v1/network/confirm", post(api_confirm_network))
        .route("/api/v1/network/revert", post(api_revert_network))
        .route("/api/v1/network/{name}", put(api_update_interface).delete(api_delete_interface))
        .route("/api/v1/tasks", get(api_list_tasks))
        .route("/api/v1/events", get(api_events_stream))
        .route("/api/v1/tasks/{id}", get(api_task_detail))
        .route("/api/v1/tasks/{id}/stream", get(api_task_stream))
        .route("/api/v1/tasks/{id}/cancel", post(api_task_cancel))
        .route("/api/v1/cluster", get(api_get_cluster))
        .route("/api/v1/cluster/join-info", post(api_cluster_join_info))
        .route("/api/v1/cluster/status", get(api_cluster_status))
        .route("/api/v1/cluster/resources", get(api_cluster_resources))
        .route("/api/v1/cluster/peers", get(api_cluster_peers))
        .route("/api/v1/cluster/peers/{name}/repin-ssh", post(api_cluster_repin_ssh))
        .route("/api/v1/cluster/ca", get(api_cluster_ca_status))
        .route("/api/v1/cluster/ca/init", post(api_cluster_ca_init))
        .route("/api/v1/cluster/ca/issue", post(api_cluster_ca_issue))
        .route("/api/v1/cluster/ca/revoke", post(api_cluster_ca_revoke))
        .route("/api/v1/cluster/ca/mode", post(api_cluster_ca_mode))
        .route("/api/v1/node/security/seal-key", get(api_node_seal_key_status).post(api_node_seal_key))
        .route("/api/v1/cluster/bulk", post(api_cluster_bulk))
        .route("/api/v1/cluster/tasks", get(api_cluster_tasks))
        .route("/api/v1/cluster/proxy", post(api_cluster_proxy))
        .route("/api/v1/cluster/proxy-upload", post(api_cluster_proxy_upload).layer(DefaultBodyLimit::disable()))
        .route("/api/v1/cluster/proxy-download", get(api_cluster_proxy_download))
        .route("/api/v1/cluster/create", post(api_create_cluster))
        .route("/api/v1/cluster/join", post(api_join_cluster))
        .route("/api/v1/cluster/sync", post(api_sync_cluster))
        .route("/api/v1/cluster/nodes/{name}", delete(api_remove_cluster_node))
        .route("/api/v1/ha", get(api_list_ha).post(api_upsert_ha))
        .route("/api/v1/ha/maintenance", get(api_get_ha_maintenance).post(api_set_ha_maintenance))
        .route("/api/v1/ha/groups", get(api_list_ha_groups).post(api_upsert_ha_group))
        .route("/api/v1/ha/groups/{name}", delete(api_delete_ha_group))
        .route("/api/v1/ha/affinity", get(api_list_ha_affinity).post(api_upsert_ha_affinity))
        .route("/api/v1/ha/affinity/{name}", delete(api_delete_ha_affinity))
        .route("/api/v1/ha/watchdog", get(api_get_ha_watchdog).put(api_save_ha_watchdog).post(api_save_ha_watchdog))
        .route("/api/v1/ha/{vmid}", delete(api_delete_ha))
        .route("/api/v1/firewall", get(api_list_fw).post(api_add_fw))
        .route("/api/v1/firewall/apply", post(api_apply_fw))
        .route("/api/v1/firewall/options", get(api_get_fw_options).put(api_save_fw_options))
        .route("/api/v1/firewall/guest-options", get(api_get_guest_fw_options).put(api_save_guest_fw_options))
        .route("/api/v1/firewall/ipsets", get(api_list_fw_ipsets).post(api_add_fw_ipset))
        .route("/api/v1/firewall/ipsets/{name}", delete(api_del_fw_ipset))
        .route("/api/v1/firewall/aliases", get(api_list_fw_aliases).post(api_add_fw_alias))
        .route("/api/v1/firewall/aliases/{name}", delete(api_del_fw_alias))
        .route("/api/v1/firewall/groups", get(api_list_fw_groups).post(api_add_fw_group))
        .route("/api/v1/firewall/groups/{name}", delete(api_del_fw_group))
        .route("/api/v1/firewall/log", get(api_fw_log))
        .route("/api/v1/firewall/{id}", put(api_update_fw).delete(api_delete_fw))
        .route("/api/v1/waf/overview", get(api_waf_overview))
        .route("/api/v1/waf/config", get(api_waf_config))
        .route("/api/v1/waf/settings", put(api_waf_settings))
        .route("/api/v1/waf/rules/toggles", put(api_waf_toggles))
        .route("/api/v1/waf/rules/custom", post(api_waf_upsert_rule))
        .route("/api/v1/waf/rules/custom/{id}", delete(api_waf_delete_rule))
        .route("/api/v1/waf/sites", post(api_waf_upsert_site))
        .route("/api/v1/waf/sites/{id}", delete(api_waf_delete_site))
        .route("/api/v1/waf/lists/{kind}", post(api_waf_add_list))
        .route("/api/v1/waf/lists/{kind}/{id}", delete(api_waf_delete_list))
        .route("/api/v1/waf/events", get(api_waf_events).delete(api_waf_clear_events))
        .route("/api/v1/waf/ban", post(api_waf_ban))
        .route("/api/v1/waf/threat-feed/sync", post(api_waf_threat_feed_sync))
        .route("/api/v1/waf/temp-bans/{ip}", delete(api_waf_delete_temp_ban))
        .route("/api/v1/sdn", get(api_list_sdn).post(api_add_sdn))
        .route("/api/v1/sdn/ipam", get(api_sdn_ipam))
        .route("/api/v1/sdn/ipam/allocate", post(api_sdn_ipam_allocate))
        .route("/api/v1/sdn/frr", get(api_sdn_frr))
        .route("/api/v1/sdn/frr/apply", post(api_sdn_frr_apply))
        .route("/api/v1/sdn/apply", post(api_apply_sdn))
        .route("/api/v1/sdn/{name}", delete(api_delete_sdn))
        .route("/api/v1/replication", get(api_list_rep).post(api_add_rep))
        .route("/api/v1/replication/{id}", delete(api_delete_rep))
        .route("/api/v1/schedules", get(api_list_schedules).post(api_add_schedule))
        .route("/api/v1/schedules/{id}", delete(api_delete_schedule))
        .route("/api/v1/schedules/{id}/run", post(api_run_schedule_now))
        .route("/api/v1/access/roles", get(api_list_roles))
        .route("/api/v1/users", get(api_list_users).post(api_create_user))
        .route("/api/v1/users/{username}", put(api_update_user).delete(api_delete_user))
        .route("/api/v1/groups", get(api_list_groups).post(api_upsert_group))
        .route("/api/v1/groups/{name}", delete(api_delete_group))
        .route("/api/v1/tokens", get(api_list_tokens).post(api_create_token))
        .route("/api/v1/tokens/{id}", delete(api_delete_token))
        .route("/api/v1/acls", get(api_list_acls).post(api_add_acl))
        .route("/api/v1/acls/{id}", delete(api_delete_acl))
        .route("/api/v1/resource-pools", get(api_list_rpools).post(api_upsert_rpool))
        .route("/api/v1/resource-pools/{id}", delete(api_delete_rpool))
        .route("/api/v1/shell/ws", get(ws_shell))
        .route("/api/v1/vms", get(api_list_vms).post(api_create_vm))
        .route("/api/v1/vms/machine-types", get(api_vm_machine_types))
        .route("/api/v1/vms/{id}", put(api_update_vm).delete(api_delete_vm))
        .route("/api/v1/vms/{id}/clone", post(api_clone_vm))
        .route("/api/v1/vms/{id}/template", post(api_template_vm))
        .route("/api/v1/vms/{id}/disks", post(api_add_vm_disk))
        .route("/api/v1/vms/{id}/disks/{idx}", delete(api_remove_vm_disk))
        .route("/api/v1/vms/{id}/config", get(api_get_vm_config))
        .route("/api/v1/vms/{id}/status", get(api_get_vm_status))
        .route("/api/v1/vms/{id}/cdrom", post(api_change_vm_cdrom))
        .route("/api/v1/vms/{id}/resize", post(api_resize_vm_disk))
        .route("/api/v1/vms/{id}/move-disk", post(api_move_vm_disk))
        .route("/api/v1/vms/{id}/monitor", post(api_vm_monitor))
        .route("/api/v1/vms/{id}/hotplug", post(api_vm_hotplug))
        .route("/api/v1/vms/{id}/import-disk", post(api_import_vm_disk))
        .route("/api/v1/vms/{id}/migrate", post(api_migrate_vm))
        .route("/api/v1/disks/detailed", get(api_disks_detailed))
        .route("/api/v1/disks/detail", get(api_disk_detail))
        .route("/api/v1/disks/mount", post(api_disk_mount))
        .route("/api/v1/disks/format", post(api_disk_format))
        .route("/api/v1/disks/wipe", post(api_disk_wipe))
        .route("/api/v1/disks/init-gpt", post(api_disk_init_gpt))
        .route("/api/v1/disks/luks/status/{mapper}", get(api_luks_status))
        .route("/api/v1/disks/luks/format", post(api_luks_format))
        .route("/api/v1/disks/luks/open", post(api_luks_open))
        .route("/api/v1/disks/luks/close", post(api_luks_close))
        .route("/api/v1/disks/spindown", post(api_disk_spindown))
        .route("/api/v1/disks/sleep", post(api_disk_sleep))
        .route("/api/v1/raid", get(api_list_raid))
        .route("/api/v1/raid/create", post(api_create_raid))
        .route("/api/v1/raid/scan", post(api_scan_raid))
        .route("/api/v1/smb", get(api_smb_status))
        .route("/api/v1/smb/install", post(api_smb_install))
        .route("/api/v1/smb/shares", post(api_smb_add_share))
        .route("/api/v1/smb/shares/{name}", put(api_smb_update_share).delete(api_smb_del_share))
        .route("/api/v1/smb/users", post(api_smb_set_user))
        .route("/api/v1/smb/users/{username}", delete(api_smb_del_user))
        .route("/api/v1/files/volumes", get(api_files_volumes))
        .route("/api/v1/files/list", get(api_files_list))
        .route("/api/v1/files/search", get(api_files_search))
        .route("/api/v1/files/mkdir", post(api_files_mkdir))
        .route("/api/v1/files/rename", post(api_files_rename))
        .route("/api/v1/files/move", post(api_files_move))
        .route("/api/v1/files/copy", post(api_files_copy))
        .route("/api/v1/files/delete", post(api_files_delete))
        .route("/api/v1/files/trash", get(api_files_trash_list))
        .route("/api/v1/files/trash/restore", post(api_files_trash_restore))
        .route("/api/v1/files/trash/empty", post(api_files_trash_empty))
        .route("/api/v1/files/upload", post(api_files_upload).layer(DefaultBodyLimit::disable()))
        .route("/api/v1/files/upload/init", post(api_files_upload_init))
        .route("/api/v1/files/upload/status", get(api_files_upload_status))
        .route("/api/v1/files/upload/chunk", put(api_files_upload_chunk).layer(DefaultBodyLimit::disable()))
        .route("/api/v1/files/upload/finish", post(api_files_upload_finish))
        .route("/api/v1/files/upload/{id}", delete(api_files_upload_cancel))
        .route("/api/v1/files/download", get(api_files_download))
        .route("/api/v1/vms/{id}/cloudinit", post(api_vm_cloudinit))
        .route("/api/v1/vms/{id}/cloudinit/dump", get(api_dump_vm_cloudinit))
        .route("/api/v1/vms/{id}/pending/revert", post(api_revert_vm_pending))
        .route("/api/v1/vms/{id}/agent/{action}", post(api_vm_agent_action))
        .route("/api/v1/vms/{id}/vnc", get(ws_vnc_proxy))
        .route("/api/v1/vms/{id}/spice-ticket", post(api_vm_spice_ticket))
        .route("/api/v1/vms/{id}/rrd", get(api_vm_rrd))
        .route("/api/v1/vms/{id}/backup", post(api_backup_vm))
        .route("/api/v1/vms/{id}/backup/bitmap", post(api_vm_backup_bitmap))
        .route("/api/v1/vms/{id}/backup/incremental", post(api_vm_backup_incremental))
        .route("/api/v1/vms/{id}/{action}", post(api_vm_action))
        .route("/api/v1/vms/{id}/snapshots", get(api_list_snaps).post(api_create_snap))
        .route("/api/v1/vms/{id}/snapshots/{name}", delete(api_delete_snap))
        .route("/api/v1/vms/{id}/snapshots/{name}/rollback", post(api_rollback_snap))
        .route("/api/v1/containers", get(api_list_cts).post(api_create_ct))
        .route("/api/v1/containers/{name}", put(api_update_ct))
        .route("/api/v1/containers/{name}/config", get(api_get_ct_config))
        .route("/api/v1/containers/{name}/status", get(api_get_ct_status))
        .route("/api/v1/containers/{name}/resize", post(api_resize_ct))
        .route("/api/v1/containers/{name}/move-volume", post(api_move_ct_volume))
        .route("/api/v1/containers/{name}/clone", post(api_clone_ct))
        .route("/api/v1/containers/{name}/template", post(api_template_ct))
        .route("/api/v1/containers/{name}/migrate", post(api_migrate_ct))
        .route("/api/v1/containers/{name}/criu-check", get(api_ct_criu_check))
        .route("/api/v1/containers/{name}/rrd", get(api_ct_rrd))
        .route("/api/v1/containers/{name}/backup", post(api_backup_ct))
        .route("/api/v1/containers/{name}/snapshots", get(api_list_ct_snaps).post(api_create_ct_snap))
        .route("/api/v1/containers/{name}/snapshots/{snap}", delete(api_delete_ct_snap))
        .route("/api/v1/containers/{name}/snapshots/{snap}/rollback", post(api_rollback_ct_snap))
        .route("/api/v1/containers/{name}/{action}", post(api_ct_action))
        .route("/api/v1/backups", get(api_list_backups))
        .route("/api/v1/backups/remote-config", get(api_get_remote_backup).put(api_save_remote_backup))
        .route("/api/v1/backups/verify", post(api_verify_backup))
        .route("/api/v1/backups/prune", post(api_prune_backups))
        .route("/api/v1/backups/dedup", get(api_list_dedup).post(api_put_dedup))
        .route("/api/v1/backups/dedup/gc", post(api_gc_dedup))
        .route("/api/v1/backups/dedup/pull", post(api_pull_dedup))
        .route("/api/v1/backups/dedup/pull-jobs", get(api_list_dedup_pull_jobs).post(api_add_dedup_pull_job))
        .route("/api/v1/backups/dedup/pull-jobs/{id}", delete(api_del_dedup_pull_job))
        .route("/api/v1/backups/dedup/pull-jobs/{id}/run", post(api_run_dedup_pull_job))
        .route("/api/v1/backups/dedup/chunks/{hash}", get(api_get_dedup_chunk))
        .route("/api/v1/backups/dedup/{snap_id}", delete(api_del_dedup))
        .route("/api/v1/backups/dedup/{snap_id}/lock", post(api_lock_dedup))
        .route("/api/v1/backups/dedup/{snap_id}/manifest", get(api_get_dedup_manifest))
        .route("/api/v1/backups/dedup/{snap_id}/restore", post(api_restore_dedup))
        .route("/api/v1/backups/pbs-snapshots", get(api_pbs_snapshots))
        .route("/api/v1/backups/s3-objects", get(api_s3_objects))
        .route("/api/v1/backups/s3-pull", post(api_s3_pull))
        .route("/api/v1/backups/s3-prune", post(api_s3_prune))
        .route("/api/v1/backups/s3-objects/{name}", delete(api_s3_delete))
        .route("/api/v1/backups/remote-objects", get(api_remote_objects))
        .route("/api/v1/backups/remote-pull", post(api_remote_pull))
        .route("/api/v1/backups/remote-objects/{name}", delete(api_remote_delete))
        .route("/api/v1/backups/pbs-jobs", get(api_list_pbs_jobs).post(api_add_pbs_job))
        .route("/api/v1/backups/pbs-jobs/{id}", delete(api_delete_pbs_job))
        .route("/api/v1/backups/pbs-jobs/{id}/run", post(api_run_pbs_job))
        .route("/api/v1/esxi/sources", get(api_list_esxi_sources).post(api_upsert_esxi_source))
        .route("/api/v1/esxi/sources/{name}", delete(api_delete_esxi_source))
        .route("/api/v1/esxi/sources/{name}/vms", get(api_list_esxi_vms))
        .route("/api/v1/esxi/sources/{name}/import", post(api_import_esxi_vm))
        .route("/api/v1/backups/upload", post(api_upload_backup).layer(DefaultBodyLimit::disable()))
        .route("/api/v1/backups/{name}", delete(api_delete_backup))
        .route("/api/v1/backups/{name}/restore", post(api_restore_backup))
        .route("/api/v1/backups/{name}/protect", post(api_protect_backup))
        .route("/api/v1/backups/{name}/encrypt", post(api_encrypt_backup))
        .route("/api/v1/backups/{name}/sync", post(api_sync_backup))
        .route("/api/v1/backups/{name}/files", get(api_list_backup_files))
        .route("/api/v1/backups/{name}/config", get(api_inspect_backup_config))
        .route("/api/v1/backups/{name}/download", get(api_download_backup))
        .route("/api/v1/backups/{name}/download-file", get(api_download_backup_file))
        .route("/api/v1/storage/pools", get(api_list_pools).post(api_add_pool))
        .route("/api/v1/storage/pools/{id}", put(api_update_pool).delete(api_delete_pool))
        .route("/api/v1/storage/orphans", get(api_list_orphan_volumes))
        .route("/api/v1/storage/orphans/purge", post(api_purge_orphan_volumes))
        .route("/api/v1/storage/zfs", get(api_list_zfs).post(api_create_zfs_pool))
        .route("/api/v1/storage/zfs/scrub", post(api_zfs_scrub))
        .route("/api/v1/storage/zfs/snapshots", get(api_list_zfs_snaps).post(api_create_zfs_snap))
        .route("/api/v1/storage/zfs/snapshots/action", post(api_zfs_snap_action))
        .route("/api/v1/storage/zfs/encrypted", get(api_list_zfs_encrypted).post(api_create_zfs_encrypted))
        .route("/api/v1/storage/zfs/key", post(api_zfs_key_action))
        .route("/api/v1/storage/lvmthin", get(api_list_lvmthin).post(api_create_lvmthin))
        .route("/api/v1/storage/iscsi", get(api_list_iscsi).post(api_login_iscsi))
        .route("/api/v1/storage/iscsi/logout", post(api_logout_iscsi))
        .route("/api/v1/storage/multipath", get(api_list_multipath))
        .route("/api/v1/storage/lxc-templates", get(api_list_lxc_templates))
        .route("/api/v1/storage/lxc-templates/update", post(api_update_lxc_templates))
        .route("/api/v1/storage/lxc-templates/download", post(api_download_lxc_template))
        .route("/api/v1/storage/lxc-templates/download-url", post(api_download_lxc_template_url))
        .route("/api/v1/storage/lxc-templates/oci", post(api_pull_oci_template))
        .route("/api/v1/storage/lxc-templates/upload", post(api_upload_lxc_template).layer(DefaultBodyLimit::disable()))
        .route("/api/v1/storage/lxc-templates/{name}", delete(api_delete_lxc_template))
        .route("/api/v1/storage/isos", get(api_list_isos))
        .route("/api/v1/storage/isos/download", post(api_download_iso))
        .route("/api/v1/storage/isos/upload", post(api_upload_iso).layer(DefaultBodyLimit::disable()))
        .route("/api/v1/storage/isos/{name}", delete(api_delete_iso))
        .route("/api/v1/storage/volumes", get(api_list_pool_volumes))
        .route("/api/v1/storage/volumes/{name}", delete(api_delete_orphan_volume))
        .route("/api/v1/storage/snippets", get(api_list_snippets).post(api_save_snippet))
        .route("/api/v1/storage/snippets/{name}", get(api_read_snippet).delete(api_delete_snippet))
        .layer(middleware::from_fn(csrf_guard_mw))
        .layer(middleware::from_fn(quorum_write_gate_mw))
        .with_state(state);

    tokio::spawn(cero_core::waf::run_waf_proxy_loop_managed());

    let listener = tokio::net::TcpListener::bind(bind_addr)
        .await
        .expect("cero-daemon failed to bind");

    println!("cero-daemon v{} listening on http://{bind_addr} (internal)", env!("CARGO_PKG_VERSION"));

    axum::serve(listener, app)
        .with_graceful_shutdown(async {
            let _ = tokio::signal::ctrl_c().await;
        })
        .await
        .expect("cero-daemon error");
}

async fn require_auth(
    state: &AppState,
    headers: &HeaderMap,
) -> Result<SessionInfo, (StatusCode, Json<serde_json::Value>)> {
    if let (Some(cn), Some(ser)) = (
        headers.get("x-cero-mtls-cn").and_then(|v| v.to_str().ok()).map(str::trim).filter(|s| !s.is_empty()),
        headers.get("x-cero-mtls-serial").and_then(|v| v.to_str().ok()).map(str::trim).filter(|s| !s.is_empty()),
    ) {
        if !cero_core::cluster::is_cert_serial_revoked(ser) {
            if let Some(cl) = load_cluster() {
                if cl.nodes.iter().any(|n| n.name == cn) {
                    return Ok(SessionInfo {
                        username: format!("@mtls:{cn}"),
                        role: "Administrator".into(),
                        expires_at: 0,
                        external: false,
                        token_id: None,
                        realm: String::new(),
                    });
                }
            }
        }
    }
    if let Some(ctok) = headers.get("x-cero-cluster-token").and_then(|v| v.to_str().ok()) {
        if let Some(cl) = load_cluster() {
            if !cl.require_mtls && !cl.join_token.is_empty() && constant_time_eq(ctok.trim(), &cl.join_token) {
                return Ok(SessionInfo {
                    username: "@cluster".into(),
                    role: "Administrator".into(),
                    expires_at: 0,
                    external: false,
                    token_id: None,
                    realm: String::new(),
                });
            }
        }
    }
    let cookie = headers.get(header::COOKIE).and_then(|v| v.to_str().ok());
    let auth = headers.get(header::AUTHORIZATION).and_then(|v| v.to_str().ok());
    if let Some(info) = state.auth.validate_request(cookie, auth).await {
        return Ok(info);
    }
    Err((StatusCode::UNAUTHORIZED, Json(json!({ "error": "Authentication required" }))))
}

async fn require_write(
    state: &AppState,
    headers: &HeaderMap,
) -> Result<SessionInfo, (StatusCode, Json<serde_json::Value>)> {
    let info = require_auth(state, headers).await?;
    if !info.can_write() {
        return Err((StatusCode::FORBIDDEN, Json(json!({ "error": "Read-only role (PVEAuditor) cannot perform write operations" }))));
    }
    Ok(info)
}

async fn require_admin(
    state: &AppState,
    headers: &HeaderMap,
) -> Result<SessionInfo, (StatusCode, Json<serde_json::Value>)> {
    let info = require_auth(state, headers).await?;
    if !info.is_admin() {
        return Err((StatusCode::FORBIDDEN, Json(json!({ "error": "Administrator role required" }))));
    }
    Ok(info)
}

async fn require_pve_admin(
    state: &AppState,
    headers: &HeaderMap,
) -> Result<SessionInfo, (StatusCode, Json<serde_json::Value>)> {
    let info = require_auth(state, headers).await?;
    if !info.is_pve_admin() {
        return Err((StatusCode::FORBIDDEN, Json(json!({ "error": "PVEAdmin or Administrator role required" }))));
    }
    Ok(info)
}

async fn require_priv(
    state: &AppState,
    headers: &HeaderMap,
    object_path: &str,
    priv_name: &str,
) -> Result<SessionInfo, (StatusCode, Json<serde_json::Value>)> {
    let info = require_auth(state, headers).await?;
    if !has_privilege(&info, object_path, priv_name) {
        return Err((
            StatusCode::FORBIDDEN,
            Json(json!({ "error": format!("Permission denied: missing {priv_name} on {object_path}") })),
        ));
    }
    Ok(info)
}

fn peer_host_by_name(node_name: &str) -> Result<String, String> {
    let cl = load_cluster().ok_or_else(|| "Cluster not configured".to_string())?;
    let peer = cl
        .nodes
        .iter()
        .find(|n| n.name == node_name)
        .ok_or_else(|| format!("Cluster node '{node_name}' not found"))?;
    let stripped = peer.endpoint.trim_start_matches("https://").trim_start_matches("http://");
    let auth = stripped.split('/').next().unwrap_or("");
    let host = if let Some(rest) = auth.strip_prefix('[') {
        rest.split(']').next().unwrap_or("").to_string()
    } else {
        auth.split(':').next().unwrap_or("").to_string()
    };
    if host.is_empty() {
        return Err(format!("Peer node '{node_name}' has invalid endpoint"));
    }
    Ok(host)
}

fn can_access_storage(info: &SessionInfo, storage: Option<&str>, write: bool) -> bool {
    info.is_pve_admin()
        || (!write && info.role == "PVEAuditor")
        || can_access_object(info, &format!("/storage/{}", storage.unwrap_or("local")), write)
}

fn is_same_origin_ws(headers: &HeaderMap) -> bool {
    let Some(orig) = headers
        .get(header::ORIGIN)
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|s| !s.is_empty())
    else {
        return true;
    };
    let Some(host) = headers
        .get(header::HOST)
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|s| !s.is_empty())
    else {
        return false;
    };
    let orig_host = orig
        .strip_prefix("https://")
        .or_else(|| orig.strip_prefix("http://"))
        .unwrap_or("")
        .split('/')
        .next()
        .unwrap_or("");
    !orig_host.is_empty() && orig_host.eq_ignore_ascii_case(host)
}

async fn api_health() -> impl IntoResponse {
    Json(json!({
        "status": "ok",
        "product": "Cero VE Native",
        "architecture": "multi-daemon-rust",
        "daemons": ["cero-proxy", "cero-daemon", "cero-statd", "cero-ha"],
        "version": env!("CARGO_PKG_VERSION")
    }))
}

fn is_https_request(headers: &HeaderMap) -> bool {
    headers.get("x-forwarded-proto").and_then(|v| v.to_str().ok()).map(|s| s.eq_ignore_ascii_case("https")).unwrap_or(false)
        || headers.get(header::ORIGIN).and_then(|v| v.to_str().ok()).map(|s| s.starts_with("https://")).unwrap_or(false)
        || headers.get(header::REFERER).and_then(|v| v.to_str().ok()).map(|s| s.starts_with("https://")).unwrap_or(false)
}

async fn api_login(State(state): State<AppState>, in_headers: HeaderMap, Json(req): Json<LoginRequest>) -> impl IntoResponse {
    let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0);
    let client_ip = in_headers
        .get("x-forwarded-for")
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.split(',').next())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("local")
        .to_string();
    let rl_key = format!("{client_ip}:{}", req.username);
    {
        let pol = get_security_policy();
        let max_fail = pol.max_login_failures as usize;
        let lockout = pol.lockout_secs.clamp(15, 3600);
        let mut guard = state.login_failures.lock().await;
        if guard.len() > 4096 {
            guard.retain(|_, v| {
                v.retain(|ts| now.saturating_sub(*ts) < lockout);
                !v.is_empty()
            });
            if guard.len() >= 4096 {
                return (StatusCode::TOO_MANY_REQUESTS, HeaderMap::new(), Json(json!({ "error": format!("Too many failed login attempts; retry in {lockout}s") })));
            }
        }
        if let Some(entry) = guard.get_mut(&rl_key) {
            entry.retain(|ts| now.saturating_sub(*ts) < lockout);
            if max_fail > 0 && entry.len() >= max_fail {
                return (StatusCode::TOO_MANY_REQUESTS, HeaderMap::new(), Json(json!({ "error": format!("Too many failed login attempts; retry in {lockout}s") })));
            }
        }
    }
    let inline_totp = req.totp_code.as_deref().map(str::trim).filter(|c| !c.is_empty());
    let auth_clone = state.auth.clone();
    let u_c = req.username.clone();
    let p_c = req.password.clone();
    let t_c = req.totp_code.clone();
    let r_c = req.realm.clone();
    let (role, ext_realm) = if inline_totp.is_some() {
        let auth_res = tokio::task::spawn_blocking(move || {
            auth_clone.verify_credentials_with_realm(&u_c, &p_c, t_c.as_deref(), r_c.as_deref())
        })
        .await
        .unwrap_or(Err("invalid"));
        match auth_res {
            Ok(res) => res,
            Err(_) => {
                state.login_failures.lock().await.entry(rl_key).or_default().push(now);
                record_audit(&req.username, "login-failed", "auth", false, "invalid credentials or 2FA");
                return (StatusCode::UNAUTHORIZED, HeaderMap::new(), Json(json!({ "error": "Invalid username or password (or 2FA required by policy)" })));
            }
        }
    } else {
        let first_res = tokio::task::spawn_blocking(move || {
            auth_clone.verify_first_factor(&u_c, &p_c, r_c.as_deref())
        })
        .await
        .unwrap_or(Err("invalid"));
        let Ok((role, ext_realm)) = first_res else {
            state.login_failures.lock().await.entry(rl_key).or_default().push(now);
            record_audit(&req.username, "login-failed", "auth", false, "invalid credentials");
            return (StatusCode::UNAUTHORIZED, HeaderMap::new(), Json(json!({ "error": "Invalid username or password (or 2FA required by policy)" })));
        };
        if ext_realm.is_none() {
            let (has_totp, recovery_count, has_webauthn) = tfa_factors_for(&req.username);
            if has_totp || has_webauthn {
                let is_ext = false;
                let tfa_ticket = state
                    .auth
                    .create_tfa_ticket(&req.username, &role, "", is_ext, has_totp, recovery_count, has_webauthn)
                    .await;
                let webauthn_ch = if has_webauthn {
                    let creds = list_webauthn_creds(Some(&req.username));
                    let host_hdr = in_headers.get(header::HOST).and_then(|v| v.to_str().ok()).unwrap_or("localhost");
                    let rp_id = host_hdr.split(':').next().unwrap_or("localhost");
                    let challenge = state.auth.create_webauthn_challenge(&req.username).await;
                    let allow: Vec<_> = creds.iter().map(|c| json!({ "type": "public-key", "id": c.id })).collect();
                    Some(json!({ "challenge": challenge, "rpId": rp_id, "allowCredentials": allow, "timeout": 60000 }))
                } else {
                    None
                };
                return (
                    StatusCode::OK,
                    HeaderMap::new(),
                    Json(json!({
                        "ok": false,
                        "tfa_required": true,
                        "tfa_ticket": tfa_ticket,
                        "username": req.username,
                        "challenge": {
                            "webauthn": webauthn_ch,
                            "totp": has_totp,
                            "recovery": if has_totp || recovery_count > 0 { json!(recovery_count) } else { json!(null) }
                        }
                    })),
                );
            }
            if get_security_policy().enforce_2fa {
                state.login_failures.lock().await.entry(rl_key).or_default().push(now);
                record_audit(&req.username, "login-failed", "auth", false, "2FA required by policy");
                return (StatusCode::UNAUTHORIZED, HeaderMap::new(), Json(json!({ "error": "Invalid username or password (or 2FA required by policy)" })));
            }
        }
        (role, ext_realm)
    };
    state.login_failures.lock().await.remove(&rl_key);
    let is_external = ext_realm.is_some();
    let realm_name = ext_realm.unwrap_or_default();
    let token = state.auth.create_session_with_realm(&req.username, &role, &realm_name, is_external).await;
    record_audit(&req.username, "login", "auth", true, &format!("role={role}"));
    let mut headers = HeaderMap::new();
    let sec = if is_https_request(&in_headers) { "; Secure" } else { "" };
    let cookie = format!("CeroSession={token}; Path=/; HttpOnly; SameSite=Lax{sec}");
    if let Ok(hv) = HeaderValue::from_str(&cookie) {
        headers.insert(header::SET_COOKIE, hv);
    }
    (StatusCode::OK, headers, Json(json!({ "ok": true, "username": req.username, "role": role })))
}

async fn api_auth_me(State(state): State<AppState>, headers: HeaderMap) -> impl IntoResponse {
    match require_auth(&state, &headers).await {
        Ok(info) => Json(json!({ "username": info.username, "role": info.role, "external": info.external })).into_response(),
        Err(e) => e.into_response(),
    }
}

async fn api_list_webauthn(State(state): State<AppState>, headers: HeaderMap) -> impl IntoResponse {
    let info = match require_auth(&state, &headers).await { Ok(i) => i, Err(e) => return e.into_response() };
    let filter = if info.is_admin() { None } else { Some(info.username.as_str()) };
    Json(json!({ "data": list_webauthn_creds(filter) })).into_response()
}

async fn api_delete_webauthn(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> impl IntoResponse {
    let info = match require_auth(&state, &headers).await { Ok(i) => i, Err(e) => return e.into_response() };
    let owner = if info.is_admin() { None } else { Some(info.username.as_str()) };
    match delete_webauthn_cred(&id, owner) {
        Ok(()) => {
            record_audit(&info.username, "webauthn-del", &id, true, "");
            Json(json!({ "ok": true })).into_response()
        }
        Err(e) => (StatusCode::BAD_REQUEST, Json(json!({ "error": e }))).into_response(),
    }
}

async fn api_webauthn_reg_start(State(state): State<AppState>, headers: HeaderMap) -> impl IntoResponse {
    let info = match require_auth(&state, &headers).await { Ok(i) => i, Err(e) => return e.into_response() };
    let host_hdr = headers.get(header::HOST).and_then(|v| v.to_str().ok()).unwrap_or("localhost");
    let rp_id = host_hdr.split(':').next().unwrap_or("localhost");
    let challenge = state.auth.create_webauthn_challenge(&info.username).await;
    let uid_b64 = base64url_nopad_str(info.username.as_bytes());
    Json(json!({
        "data": {
            "challenge": challenge,
            "rp": { "name": "Cero VE", "id": rp_id },
            "user": { "id": uid_b64, "name": info.username, "displayName": info.username },
            "pubKeyCredParams": [{ "type": "public-key", "alg": -7 }],
            "timeout": 60000,
            "attestation": "none"
        }
    })).into_response()
}

fn base64url_nopad_str(data: &[u8]) -> String {
    const TBL: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let mut out = String::new();
    for chunk in data.chunks(3) {
        let b0 = chunk[0] as u32;
        let b1 = *chunk.get(1).unwrap_or(&0) as u32;
        let b2 = *chunk.get(2).unwrap_or(&0) as u32;
        let n = (b0 << 16) | (b1 << 8) | b2;
        out.push(TBL[((n >> 18) & 63) as usize] as char);
        out.push(TBL[((n >> 12) & 63) as usize] as char);
        if chunk.len() > 1 { out.push(TBL[((n >> 6) & 63) as usize] as char); }
        if chunk.len() > 2 { out.push(TBL[(n & 63) as usize] as char); }
    }
    out
}

#[derive(Deserialize)]
struct WebAuthnRegFinishReq {
    label: Option<String>,
    challenge: String,
    #[serde(rename = "clientDataJSON")]
    client_data_json: String,
    #[serde(rename = "attestationObject")]
    attestation_object: String,
}

async fn api_webauthn_reg_finish(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(req): Json<WebAuthnRegFinishReq>,
) -> impl IntoResponse {
    let info = match require_auth(&state, &headers).await { Ok(i) => i, Err(e) => return e.into_response() };
    if !state.auth.consume_webauthn_challenge(&req.challenge, Some(&info.username)).await {
        return (StatusCode::BAD_REQUEST, Json(json!({ "error": "Invalid or expired WebAuthn challenge" }))).into_response();
    }
    let exp_host = headers
        .get("x-forwarded-host")
        .or_else(|| headers.get(header::HOST))
        .and_then(|v| v.to_str().ok());
    match verify_webauthn_registration(&req.challenge, &req.client_data_json, &req.attestation_object, exp_host) {
        Ok((id, x, y, sign_count)) => {
            let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0);
            let label = req.label.unwrap_or_else(|| "Security Key".into()).trim().chars().take(48).collect::<String>();
            let cred = WebAuthnCredential {
                id,
                label: if label.is_empty() { "Security Key".into() } else { label },
                username: info.username.clone(),
                public_key_x: x,
                public_key_y: y,
                sign_count,
                created_at: now,
            };
            match add_webauthn_cred(cred) {
                Ok(view) => {
                    record_audit(&info.username, "webauthn-add", &view.label, true, "");
                    (StatusCode::CREATED, Json(json!({ "data": view }))).into_response()
                }
                Err(e) => (StatusCode::BAD_REQUEST, Json(json!({ "error": e }))).into_response(),
            }
        }
        Err(e) => (StatusCode::BAD_REQUEST, Json(json!({ "error": e }))).into_response(),
    }
}

#[derive(Deserialize)]
struct TfaWebAuthnStartReq {
    tfa_ticket: String,
}

async fn api_tfa_webauthn_start(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(req): Json<TfaWebAuthnStartReq>,
) -> impl IntoResponse {
    let Some(pending) = state.auth.peek_tfa_ticket(&req.tfa_ticket).await else {
        return (StatusCode::UNAUTHORIZED, Json(json!({ "error": "Invalid or expired TFA session; log in again" }))).into_response();
    };
    if !pending.has_webauthn {
        return (StatusCode::BAD_REQUEST, Json(json!({ "error": "No security keys registered for this user" }))).into_response();
    }
    let creds = list_webauthn_creds(Some(&pending.username));
    if creds.is_empty() {
        return (StatusCode::BAD_REQUEST, Json(json!({ "error": "No security keys registered for this user" }))).into_response();
    }
    let host_hdr = headers.get(header::HOST).and_then(|v| v.to_str().ok()).unwrap_or("localhost");
    let rp_id = host_hdr.split(':').next().unwrap_or("localhost");
    let challenge = state.auth.create_webauthn_challenge(&pending.username).await;
    let allow: Vec<_> = creds.iter().map(|c| json!({ "type": "public-key", "id": c.id })).collect();
    Json(json!({ "data": { "challenge": challenge, "rpId": rp_id, "allowCredentials": allow, "timeout": 60000 } })).into_response()
}

#[derive(Deserialize)]
struct TfaFinishReq {
    tfa_ticket: String,
    method: String,
    code: Option<String>,
    challenge: Option<String>,
    id: Option<String>,
    #[serde(rename = "clientDataJSON")]
    client_data_json: Option<String>,
    #[serde(rename = "authenticatorData")]
    authenticator_data: Option<String>,
    signature: Option<String>,
}

async fn api_tfa_finish(
    State(state): State<AppState>,
    in_headers: HeaderMap,
    Json(req): Json<TfaFinishReq>,
) -> impl IntoResponse {
    let Some(pending) = state.auth.peek_tfa_ticket(&req.tfa_ticket).await else {
        return (StatusCode::UNAUTHORIZED, HeaderMap::new(), Json(json!({ "error": "Invalid or expired TFA session; log in again" })));
    };
    let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0);
    let client_ip = in_headers
        .get("x-forwarded-for")
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.split(',').next())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("local")
        .to_string();
    let rl_key = format!("{client_ip}:{}", pending.username);
    {
        let pol = get_security_policy();
        let max_fail = pol.max_login_failures as usize;
        let lockout = pol.lockout_secs.clamp(15, 3600);
        let mut guard = state.login_failures.lock().await;
        if let Some(entry) = guard.get_mut(&rl_key) {
            entry.retain(|ts| now.saturating_sub(*ts) < lockout);
            if max_fail > 0 && entry.len() >= max_fail {
                return (StatusCode::TOO_MANY_REQUESTS, HeaderMap::new(), Json(json!({ "error": format!("Too many failed verification attempts; retry in {lockout}s") })));
            }
        }
    }
    let verified = match req.method.as_str() {
        "totp" | "recovery" => {
            let code = req.code.as_deref().map(str::trim).unwrap_or("");
            if code.is_empty() || (!pending.has_totp && pending.recovery_count == 0) {
                Err("Invalid verification code".to_string())
            } else {
                let secret = user_totp_secret(&pending.username);
                if verify_totp_or_recovery(&pending.username, secret.as_deref().unwrap_or(""), code) {
                    Ok(())
                } else {
                    Err("Invalid verification code".to_string())
                }
            }
        }
        "webauthn" => {
            if !pending.has_webauthn {
                Err("WebAuthn is not enabled for this user".to_string())
            } else {
                let (Some(ch), Some(id), Some(cdj), Some(ad), Some(sig)) = (
                    req.challenge.as_deref(),
                    req.id.as_deref(),
                    req.client_data_json.as_deref(),
                    req.authenticator_data.as_deref(),
                    req.signature.as_deref(),
                ) else {
                    return (StatusCode::BAD_REQUEST, HeaderMap::new(), Json(json!({ "error": "Incomplete WebAuthn assertion" })));
                };
                match state.auth.consume_webauthn_challenge_user(ch).await {
                    Some(exp_user) if exp_user == pending.username => match get_webauthn_cred(id) {
                        Some(cred) if cred.username == pending.username => {
                            let exp_host = in_headers
                                .get("x-forwarded-host")
                                .or_else(|| in_headers.get(header::HOST))
                                .and_then(|v| v.to_str().ok());
                            match verify_webauthn_assertion(&cred, ch, cdj, ad, sig, exp_host) {
                                Ok(new_cnt) => {
                                    let _ = update_webauthn_sign_count(&cred.id, new_cnt);
                                    Ok(())
                                }
                                Err(e) => Err(e),
                            }
                        }
                        _ => Err("Unknown security key".to_string()),
                    },
                    _ => Err("Invalid or expired WebAuthn challenge".to_string()),
                }
            }
        }
        _ => Err("Unsupported second factor method".to_string()),
    };
    if let Err(e) = verified {
        state.login_failures.lock().await.entry(rl_key).or_default().push(now);
        record_audit(&pending.username, "tfa-failed", "auth", false, &format!("method={} err={e}", req.method));
        return (StatusCode::UNAUTHORIZED, HeaderMap::new(), Json(json!({ "error": e })));
    }
    let Some(consumed) = state.auth.consume_tfa_ticket(&req.tfa_ticket).await else {
        return (StatusCode::UNAUTHORIZED, HeaderMap::new(), Json(json!({ "error": "Invalid or expired TFA session; log in again" })));
    };
    state.login_failures.lock().await.remove(&rl_key);
    let token = state.auth.create_session_with_realm(&consumed.username, &consumed.role, &consumed.realm, consumed.is_external).await;
    record_audit(&consumed.username, "login", "auth", true, &format!("role={} tfa={}", consumed.role, req.method));
    let mut headers = HeaderMap::new();
    let sec = if is_https_request(&in_headers) { "; Secure" } else { "" };
    let cookie = format!("CeroSession={token}; Path=/; HttpOnly; SameSite=Lax{sec}");
    if let Ok(hv) = HeaderValue::from_str(&cookie) { headers.insert(header::SET_COOKIE, hv); }
    (StatusCode::OK, headers, Json(json!({ "ok": true, "username": consumed.username, "role": consumed.role })))
}

async fn api_vm_spice_ticket(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(id): Path<u32>,
) -> impl IntoResponse {
    if let Err(e) = require_priv(&state, &headers, &format!("/vms/{id}"), "VM.Console").await {
        return e.into_response();
    }
    let vm = match cero_core::kvm::get_vm_config(id) {
        Ok(v) => v,
        Err(e) => return (StatusCode::NOT_FOUND, Json(json!({ "error": e }))).into_response(),
    };
    let port = 6100u16 + ((id % 500) as u16);
    let ticket = cero_core::auth::random_hex(16);
    let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0);
    {
        let mut guard = state.spice_tickets.lock().await;
        guard.retain(|_, (_, _, exp)| *exp > now);
        guard.insert(ticket.clone(), (id, port, now + 60));
    }
    let host_hdr = headers
        .get(header::HOST)
        .and_then(|v| v.to_str().ok())
        .filter(|h| !h.is_empty() && !h.chars().any(|c| c.is_ascii_control() || c.is_whitespace()))
        .unwrap_or("127.0.0.1:8006");
    let scheme = if is_https_request(&headers) { "https" } else { "http" };
    let ca_line = if scheme == "https" {
        fs::read_to_string("/etc/cero-ve/tls/cert.pem")
            .map(|p| format!("ca={}\n", p.trim().replace('\r', "").replace('\n', "\\n")))
            .unwrap_or_default()
    } else {
        String::new()
    };
    let safe_name = vm.name.replace(['\r', '\n'], "");
    let pw_line = fs::read_to_string(cero_core::kvm::vm_spice_pw_path(id))
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .map(|s| format!("password={s}\n"))
        .unwrap_or_default();
    let vv = format!(
        "[virt-viewer]\ntype=spice\nhost={ticket}.spice\nport={port}\nproxy={scheme}://{host_hdr}\n{pw_line}{ca_line}title=Cero VE VM {id} ({safe_name})\ndelete-this-file=1\nfullscreen=0\n"
    );
    Json(json!({ "data": { "ticket": ticket, "port": port, "expires_in": 60, "vv": vv } })).into_response()
}

async fn api_internal_consume_spice_ticket(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(token): Path<String>,
) -> impl IntoResponse {
    // Reject any proxied external request; only direct loopback cero-proxy may consume tickets.
    if headers.contains_key("x-forwarded-for") {
        return StatusCode::FORBIDDEN.into_response();
    }
    let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0);
    let mut guard = state.spice_tickets.lock().await;
    guard.retain(|_, (_, _, exp)| *exp > now);
    match guard.remove(&token.to_ascii_lowercase()) {
        Some((_vm_id, port, exp)) if exp > now => Json(json!({ "port": port })).into_response(),
        _ => StatusCode::NOT_FOUND.into_response(),
    }
}

async fn api_logout(State(state): State<AppState>, in_headers: HeaderMap) -> impl IntoResponse {
    let cookie = in_headers.get(header::COOKIE).and_then(|v| v.to_str().ok());
    if let Some(tok) = extract_cookie_token(cookie) {
        state.auth.revoke(&tok).await;
    }
    let sec = if is_https_request(&in_headers) { "; Secure" } else { "" };
    let mut out_headers = HeaderMap::new();
    if let Ok(hv) = HeaderValue::from_str(&format!("CeroSession=; Path=/; Max-Age=0; HttpOnly; SameSite=Lax{sec}")) {
        out_headers.insert(header::SET_COOKIE, hv);
    }
    (StatusCode::OK, out_headers, Json(json!({ "ok": true })))
}

#[derive(Deserialize, Default)]
struct TasksQuery {
    limit: Option<usize>,
    status: Option<String>,
    query: Option<String>,
}

#[derive(Deserialize, Default)]
struct AuditQuery {
    limit: Option<usize>,
    action: Option<String>,
    user: Option<String>,
}

#[derive(Deserialize, Default)]
struct ClusterResourcesQuery {
    #[serde(rename = "type")]
    kind: Option<String>,
}

fn local_hostname() -> String {
    fs::read_to_string("/etc/hostname")
        .map(|s| s.trim().to_string())
        .ok()
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "cerove".into())
}

fn read_local_telemetry() -> NodeTelemetry {
    fs::read_to_string(TELEMETRY_CACHE_PATH)
        .ok()
        .and_then(|s| serde_json::from_str(&s).ok())
        .unwrap_or_else(collect_telemetry)
}

fn node_resource_json(host: &str, t: &NodeTelemetry) -> serde_json::Value {
    json!({
        "type": "node",
        "id": format!("node/{host}"),
        "node": host,
        "name": host,
        "status": "online",
        "cpu": t.cpu_usage_pct / 100.0,
        "cpu_usage_pct": t.cpu_usage_pct,
        "maxcpu": t.cpu_cores,
        "mem": t.mem_used_bytes,
        "maxmem": t.mem_total_bytes,
        "disk": t.disk_used_bytes,
        "maxdisk": t.disk_total_bytes,
        "uptime": t.uptime_secs,
        "kernel": t.kernel,
        "kvm_available": t.kvm_available,
        "load_avg": t.load_avg,
    })
}

fn peer_node_resource_json(p: &ClusterPeerOverview) -> serde_json::Value {
    let t = p.telemetry.as_ref();
    let cpu_pct = t.and_then(|v| v.get("cpu_usage_pct")).and_then(|v| v.as_f64()).unwrap_or(0.0);
    json!({
        "type": "node",
        "id": format!("node/{}", p.name),
        "node": p.name,
        "name": p.name,
        "endpoint": p.endpoint,
        "role": p.role,
        "status": if p.online { "online" } else { "offline" },
        "cpu": cpu_pct / 100.0,
        "cpu_usage_pct": cpu_pct,
        "maxcpu": t.and_then(|v| v.get("cpu_cores")).and_then(|v| v.as_u64()).unwrap_or(0),
        "mem": t.and_then(|v| v.get("mem_used_bytes")).and_then(|v| v.as_u64()).unwrap_or(0),
        "maxmem": t.and_then(|v| v.get("mem_total_bytes")).and_then(|v| v.as_u64()).unwrap_or(0),
        "disk": t.and_then(|v| v.get("disk_used_bytes")).and_then(|v| v.as_u64()).unwrap_or(0),
        "maxdisk": t.and_then(|v| v.get("disk_total_bytes")).and_then(|v| v.as_u64()).unwrap_or(0),
        "uptime": t.and_then(|v| v.get("uptime_secs")).and_then(|v| v.as_u64()).unwrap_or(0),
    })
}

fn filter_tasks(tasks: Vec<cero_core::tasks::TaskEntry>, q: &TasksQuery) -> Vec<cero_core::tasks::TaskEntry> {
    let status_f = q.status.as_deref().map(str::trim).filter(|s| !s.is_empty()).map(str::to_ascii_lowercase);
    let text_f = q.query.as_deref().map(str::trim).filter(|s| !s.is_empty()).map(str::to_ascii_lowercase);
    let mut out: Vec<_> = tasks
        .into_iter()
        .filter(|t| {
            if let Some(ref s) = status_f {
                if t.status.to_ascii_lowercase() != *s {
                    return false;
                }
            }
            if let Some(ref needle) = text_f {
                let hit = t.id.to_ascii_lowercase().contains(needle)
                    || t.action.to_ascii_lowercase().contains(needle)
                    || t.target.to_ascii_lowercase().contains(needle)
                    || t.node.to_ascii_lowercase().contains(needle)
                    || t.user.to_ascii_lowercase().contains(needle)
                    || t.output.to_ascii_lowercase().contains(needle);
                if !hit {
                    return false;
                }
            }
            true
        })
        .collect();
    if let Some(limit) = q.limit {
        out.truncate(limit.clamp(1, 1000));
    }
    out
}

fn filter_audit(events: Vec<cero_core::auth::AuditEvent>, q: &AuditQuery) -> Vec<cero_core::auth::AuditEvent> {
    let action_f = q.action.as_deref().map(str::trim).filter(|s| !s.is_empty()).map(str::to_ascii_lowercase);
    let user_f = q.user.as_deref().map(str::trim).filter(|s| !s.is_empty()).map(str::to_ascii_lowercase);
    let mut out: Vec<_> = events
        .into_iter()
        .filter(|e| {
            if let Some(ref a) = action_f {
                if !e.action.to_ascii_lowercase().contains(a) {
                    return false;
                }
            }
            if let Some(ref u) = user_f {
                if e.user.to_ascii_lowercase() != *u {
                    return false;
                }
            }
            true
        })
        .collect();
    let limit = q.limit.unwrap_or(200).clamp(1, 1000);
    out.truncate(limit);
    out
}

async fn api_version(State(state): State<AppState>, headers: HeaderMap) -> impl IntoResponse {
    if let Err(e) = require_auth(&state, &headers).await { return e.into_response(); }
    Json(json!({
        "data": {
            "version": env!("CARGO_PKG_VERSION"),
            "release": "1",
            "repoid": "cerove",
        }
    })).into_response()
}

include!(concat!(env!("OUT_DIR"), "/openapi_routes.rs"));

fn extract_path_params(path: &str) -> Vec<serde_json::Value> {
    let mut params = Vec::new();
    let mut rest = path;
    while let Some(s) = rest.find('{') {
        let after = &rest[s + 1..];
        let Some(e) = after.find('}') else { break };
        let name = &after[..e];
        if !name.is_empty() {
            params.push(json!({ "name": name, "in": "path", "required": true, "schema": { "type": "string" } }));
        }
        rest = &after[e + 1..];
    }
    params
}

fn build_openapi_spec() -> serde_json::Value {
    let mut paths = serde_json::Map::new();
    for (route, verbs) in OPENAPI_ROUTES {
        let mut item = serde_json::Map::new();
        let params = extract_path_params(route);
        let tag = if route.starts_with("/api2/") { "proxmox-compat" } else { "v1" };
        for v in verbs.split(',').filter(|s| !s.is_empty()) {
            let mut op = json!({
                "tags": [tag],
                "responses": { "200": { "description": "OK" } }
            });
            if !params.is_empty() {
                op["parameters"] = serde_json::Value::Array(params.clone());
            }
            item.insert(v.to_string(), op);
        }
        paths.insert((*route).to_string(), serde_json::Value::Object(item));
    }
    json!({
        "openapi": "3.1.0",
        "info": { "title": "Cero VE Native API", "version": env!("CARGO_PKG_VERSION") },
        "paths": paths
    })
}

async fn api_openapi_json() -> impl IntoResponse {
    Json(build_openapi_spec())
}

fn is_local_node_param(node: &str) -> bool {
    let n = node.trim();
    n.eq_ignore_ascii_case("localhost") || n.eq_ignore_ascii_case(&local_hostname())
}

async fn api_pve_node_status(State(state): State<AppState>, headers: HeaderMap, Path(node): Path<String>) -> impl IntoResponse {
    if let Err(e) = require_auth(&state, &headers).await { return e.into_response(); }
    if !is_local_node_param(&node) {
        return (StatusCode::NOT_FOUND, Json(json!({ "error": format!("Node '{node}' not found") }))).into_response();
    }
    let telemetry = tokio::task::spawn_blocking(read_local_telemetry).await.unwrap_or_else(|_| collect_telemetry());
    Json(json!({ "data": telemetry })).into_response()
}

async fn api_pve_node_qemu(State(state): State<AppState>, headers: HeaderMap, Path(node): Path<String>) -> impl IntoResponse {
    if let Err(e) = require_auth(&state, &headers).await { return e.into_response(); }
    if !is_local_node_param(&node) {
        return (StatusCode::NOT_FOUND, Json(json!({ "error": format!("Node '{node}' not found") }))).into_response();
    }
    api_list_vms(State(state), headers).await.into_response()
}

async fn api_pve_node_vm_status(State(state): State<AppState>, headers: HeaderMap, Path((node, id)): Path<(String, u32)>) -> impl IntoResponse {
    if let Err(e) = require_auth(&state, &headers).await { return e.into_response(); }
    if !is_local_node_param(&node) {
        return (StatusCode::NOT_FOUND, Json(json!({ "error": format!("Node '{node}' not found") }))).into_response();
    }
    api_get_vm_status(State(state), headers, Path(id)).await.into_response()
}

async fn api_pve_node_lxc(State(state): State<AppState>, headers: HeaderMap, Path(node): Path<String>) -> impl IntoResponse {
    if let Err(e) = require_auth(&state, &headers).await { return e.into_response(); }
    if !is_local_node_param(&node) {
        return (StatusCode::NOT_FOUND, Json(json!({ "error": format!("Node '{node}' not found") }))).into_response();
    }
    api_list_cts(State(state), headers).await.into_response()
}

async fn api_pve_node_ct_status(State(state): State<AppState>, headers: HeaderMap, Path((node, name)): Path<(String, String)>) -> impl IntoResponse {
    if let Err(e) = require_auth(&state, &headers).await { return e.into_response(); }
    if !is_local_node_param(&node) {
        return (StatusCode::NOT_FOUND, Json(json!({ "error": format!("Node '{node}' not found") }))).into_response();
    }
    api_get_ct_status(State(state), headers, Path(name)).await.into_response()
}

async fn api_pve_node_storage(State(state): State<AppState>, headers: HeaderMap, Path(node): Path<String>) -> impl IntoResponse {
    if let Err(e) = require_auth(&state, &headers).await { return e.into_response(); }
    if !is_local_node_param(&node) {
        return (StatusCode::NOT_FOUND, Json(json!({ "error": format!("Node '{node}' not found") }))).into_response();
    }
    api_list_pools(State(state), headers).await.into_response()
}

async fn api_pve_node_tasks(State(state): State<AppState>, headers: HeaderMap, Path(node): Path<String>, q: Query<TasksQuery>) -> impl IntoResponse {
    if let Err(e) = require_auth(&state, &headers).await { return e.into_response(); }
    if !is_local_node_param(&node) {
        return (StatusCode::NOT_FOUND, Json(json!({ "error": format!("Node '{node}' not found") }))).into_response();
    }
    api_list_tasks(State(state), headers, q).await.into_response()
}

async fn api_list_nodes(State(state): State<AppState>, headers: HeaderMap) -> impl IntoResponse {
    if let Err(e) = require_auth(&state, &headers).await { return e.into_response(); }
    let host = local_hostname();
    let telemetry = tokio::task::spawn_blocking(read_local_telemetry).await.unwrap_or_else(|_| collect_telemetry());
    let mut nodes = vec![node_resource_json(&host, &telemetry)];
    for peer in state.peers_cache.read().await.iter() {
        if peer.name != host {
            nodes.push(peer_node_resource_json(peer));
        }
    }
    Json(json!({ "data": nodes })).into_response()
}

async fn api_cluster_status(State(state): State<AppState>, headers: HeaderMap) -> impl IntoResponse {
    if let Err(e) = require_auth(&state, &headers).await { return e.into_response(); }
    let host = local_hostname();
    let cluster = load_cluster();
    let mode = if cluster.is_some() { "cluster" } else { "standalone" };
    let quorum = tokio::task::spawn_blocking(quorum_status).await.ok();
    Json(json!({
        "data": {
            "node": host,
            "mode": mode,
            "cluster": cluster,
            "quorum": quorum,
        }
    })).into_response()
}

async fn api_cluster_resources(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(q): Query<ClusterResourcesQuery>,
) -> impl IntoResponse {
    let info = match require_auth(&state, &headers).await { Ok(i) => i, Err(e) => return e.into_response() };
    let filter_type = match q.kind.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
        None => None,
        Some(s) => {
            let low = s.to_ascii_lowercase();
            if matches!(low.as_str(), "node" | "vm" | "ct" | "storage" | "pool" | "sdn") {
                Some(low)
            } else {
                return (StatusCode::BAD_REQUEST, Json(json!({ "error": "Invalid type filter (use node|vm|ct|storage|pool|sdn)" }))).into_response();
            }
        }
    };
    let want = |k: &str| filter_type.as_deref().map(|f| f == k).unwrap_or(true);
    let priv_reader = info.is_pve_admin() || info.role == "PVEAuditor";
    let host = local_hostname();
    let peers = state.peers_cache.read().await.clone();
    let mut items = Vec::new();

    if priv_reader && want("node") {
        let telemetry = tokio::task::spawn_blocking(read_local_telemetry).await.unwrap_or_else(|_| collect_telemetry());
        items.push(node_resource_json(&host, &telemetry));
        for peer in &peers {
            if peer.name != host {
                items.push(peer_node_resource_json(peer));
            }
        }
    }
    if want("vm") {
        if let Ok(Ok(vms)) = tokio::task::spawn_blocking(list_vms).await {
            for v in vms {
                if !priv_reader && !can_access_object(&info, &format!("/vms/{}", v.config.id), false) {
                    continue;
                }
                items.push(json!({
                    "type": "vm",
                    "id": format!("vm/{}", v.config.id),
                    "vmid": v.config.id,
                    "name": v.config.name,
                    "node": host,
                    "status": v.status,
                    "template": v.config.is_template,
                    "maxcpu": v.config.sockets.saturating_mul(v.config.cores).max(1),
                    "mem": v.mem_used_bytes,
                    "maxmem": v.config.memory_mb.saturating_mul(1024 * 1024),
                    "disk": v.disk_used_bytes,
                    "maxdisk": v.config.disk_gb.saturating_mul(1024 * 1024 * 1024),
                    "uptime": v.uptime_secs,
                    "tags": v.config.tags,
                }));
            }
        }
        for peer in peers.iter().filter(|p| p.name != host) {
            for v in &peer.vms {
                let vid = v.get("id").and_then(|x| x.as_u64()).unwrap_or(0);
                if vid == 0 || (!priv_reader && !can_access_object(&info, &format!("/vms/{vid}"), false)) {
                    continue;
                }
                items.push(json!({
                    "type": "vm",
                    "id": format!("vm/{vid}"),
                    "vmid": vid,
                    "name": v.get("name").and_then(|x| x.as_str()).unwrap_or(""),
                    "node": peer.name,
                    "status": v.get("status").and_then(|x| x.as_str()).unwrap_or("unknown"),
                    "template": v.get("is_template").and_then(|x| x.as_bool()).unwrap_or(false),
                    "maxcpu": v.get("cores").and_then(|x| x.as_u64()).unwrap_or(0),
                    "mem": v.get("mem_used_bytes").and_then(|x| x.as_u64()).unwrap_or(0),
                    "maxmem": v.get("memory_mb").and_then(|x| x.as_u64()).unwrap_or(0).saturating_mul(1024 * 1024),
                    "uptime": v.get("uptime_secs").and_then(|x| x.as_u64()).unwrap_or(0),
                }));
            }
        }
    }
    if want("ct") {
        if let Ok(Ok(cts)) = tokio::task::spawn_blocking(list_containers).await {
            for c in cts {
                if !priv_reader && !can_access_object(&info, &format!("/cts/{}", c.name), false) {
                    continue;
                }
                items.push(json!({
                    "type": "ct",
                    "id": format!("ct/{}", c.name),
                    "ctid": c.ctid,
                    "name": c.name,
                    "node": host,
                    "status": c.state,
                    "template": c.is_template,
                    "maxcpu": c.cores,
                    "mem": c.memory_used_bytes,
                    "maxmem": c.memory_max_mb.saturating_mul(1024 * 1024),
                    "disk": c.disk_used_bytes,
                    "maxdisk": c.disk_total_bytes,
                    "uptime": c.uptime_secs,
                    "tags": c.tags,
                }));
            }
        }
        for peer in peers.iter().filter(|p| p.name != host) {
            for c in &peer.containers {
                let name = c.get("name").and_then(|x| x.as_str()).unwrap_or("");
                if name.is_empty() || (!priv_reader && !can_access_object(&info, &format!("/cts/{name}"), false)) {
                    continue;
                }
                items.push(json!({
                    "type": "ct",
                    "id": format!("ct/{name}"),
                    "ctid": c.get("ctid").and_then(|x| x.as_u64()).unwrap_or(0),
                    "name": name,
                    "node": peer.name,
                    "status": c.get("state").and_then(|x| x.as_str()).unwrap_or("unknown"),
                    "template": c.get("is_template").and_then(|x| x.as_bool()).unwrap_or(false),
                    "maxcpu": c.get("cores").and_then(|x| x.as_u64()).unwrap_or(0),
                    "mem": c.get("memory_used_bytes").and_then(|x| x.as_u64()).unwrap_or(0),
                    "maxmem": c.get("memory_max_mb").and_then(|x| x.as_u64()).unwrap_or(0).saturating_mul(1024 * 1024),
                    "uptime": c.get("uptime_secs").and_then(|x| x.as_u64()).unwrap_or(0),
                }));
            }
        }
    }
    if priv_reader && want("storage") {
        for p in tokio::task::spawn_blocking(list_pools).await.unwrap_or_default() {
            items.push(json!({
                "type": "storage",
                "id": format!("storage/{host}/{}", p.id),
                "storage": p.id,
                "node": host,
                "status": if p.enabled { "available" } else { "disabled" },
                "plugintype": p.kind,
                "content": p.content,
                "disk": p.used_bytes,
                "maxdisk": p.total_bytes,
            }));
        }
    }
    if priv_reader && want("pool") {
        for rp in list_resource_pools() {
            items.push(json!({
                "type": "pool",
                "id": format!("pool/{}", rp.id),
                "pool": rp.id,
                "comment": rp.comment,
                "vms": rp.vms,
                "cts": rp.cts,
            }));
        }
    }
    if priv_reader && want("sdn") {
        for v in list_vnets() {
            items.push(json!({
                "type": "sdn",
                "id": format!("sdn/{host}/{}", v.name),
                "sdn": v.name,
                "zone": v.zone,
                "zone_kind": v.zone_kind,
                "vni": v.vni,
                "cidr": v.cidr,
                "node": host,
                "status": "available",
            }));
        }
    }

    Json(json!({ "data": items })).into_response()
}

async fn api_get_vm_config(State(state): State<AppState>, headers: HeaderMap, Path(id): Path<u32>) -> impl IntoResponse {
    let info = match require_auth(&state, &headers).await { Ok(i) => i, Err(e) => return e.into_response() };
    if !(info.is_pve_admin() || info.role == "PVEAuditor" || can_access_object(&info, &format!("/vms/{id}"), false)) {
        return (StatusCode::FORBIDDEN, Json(json!({ "error": "Forbidden" }))).into_response();
    }
    match tokio::task::spawn_blocking(move || get_vm_config(id)).await {
        Ok(Ok(cfg)) => Json(json!({ "data": cfg })).into_response(),
        Ok(Err(e)) => (StatusCode::NOT_FOUND, Json(json!({ "error": e }))).into_response(),
        Err(e) => (StatusCode::INTERNAL_SERVER_ERROR, Json(json!({ "error": format!("get_vm_config task failed: {e}") }))).into_response(),
    }
}

async fn api_get_vm_status(State(state): State<AppState>, headers: HeaderMap, Path(id): Path<u32>) -> impl IntoResponse {
    let info = match require_auth(&state, &headers).await { Ok(i) => i, Err(e) => return e.into_response() };
    if !(info.is_pve_admin() || info.role == "PVEAuditor" || can_access_object(&info, &format!("/vms/{id}"), false)) {
        return (StatusCode::FORBIDDEN, Json(json!({ "error": "Forbidden" }))).into_response();
    }
    match tokio::task::spawn_blocking(list_vms).await {
        Ok(Ok(vms)) => match vms.into_iter().find(|v| v.config.id == id) {
            Some(vm) => Json(json!({ "data": vm })).into_response(),
            None => (StatusCode::NOT_FOUND, Json(json!({ "error": format!("VM {id} not found") }))).into_response(),
        },
        Ok(Err(e)) => (StatusCode::INTERNAL_SERVER_ERROR, Json(json!({ "error": e }))).into_response(),
        Err(e) => (StatusCode::INTERNAL_SERVER_ERROR, Json(json!({ "error": format!("list_vms task failed: {e}") }))).into_response(),
    }
}

async fn api_get_ct_config(State(state): State<AppState>, headers: HeaderMap, Path(name): Path<String>) -> impl IntoResponse {
    let info = match require_auth(&state, &headers).await { Ok(i) => i, Err(e) => return e.into_response() };
    if !(info.is_pve_admin() || info.role == "PVEAuditor" || can_access_object(&info, &format!("/cts/{name}"), false)) {
        return (StatusCode::FORBIDDEN, Json(json!({ "error": "Forbidden" }))).into_response();
    }
    let target = name.clone();
    match tokio::task::spawn_blocking(list_containers).await {
        Ok(Ok(cts)) => match cts.into_iter().find(|c| c.name == target) {
            Some(ct) => Json(json!({ "data": ct })).into_response(),
            None => (StatusCode::NOT_FOUND, Json(json!({ "error": format!("Container '{name}' not found") }))).into_response(),
        },
        Ok(Err(e)) => (StatusCode::INTERNAL_SERVER_ERROR, Json(json!({ "error": e }))).into_response(),
        Err(e) => (StatusCode::INTERNAL_SERVER_ERROR, Json(json!({ "error": format!("list_containers task failed: {e}") }))).into_response(),
    }
}

async fn api_get_ct_status(State(state): State<AppState>, headers: HeaderMap, Path(name): Path<String>) -> impl IntoResponse {
    let info = match require_auth(&state, &headers).await { Ok(i) => i, Err(e) => return e.into_response() };
    if !(info.is_pve_admin() || info.role == "PVEAuditor" || can_access_object(&info, &format!("/cts/{name}"), false)) {
        return (StatusCode::FORBIDDEN, Json(json!({ "error": "Forbidden" }))).into_response();
    }
    let target = name.clone();
    match tokio::task::spawn_blocking(list_containers).await {
        Ok(Ok(cts)) => match cts.into_iter().find(|c| c.name == target) {
            Some(c) => Json(json!({
                "data": {
                    "ctid": c.ctid,
                    "name": c.name,
                    "status": c.state,
                    "state": c.state,
                    "cores": c.cores,
                    "memory_used_bytes": c.memory_used_bytes,
                    "memory_max_mb": c.memory_max_mb,
                    "swap_used_bytes": c.swap_used_bytes,
                    "swap_max_mb": c.swap_max_mb,
                    "cpu_usage_usec": c.cpu_usage_usec,
                    "disk_used_bytes": c.disk_used_bytes,
                    "disk_total_bytes": c.disk_total_bytes,
                    "disk_io_bytes": c.disk_io_bytes,
                    "net_bytes": c.net_bytes,
                    "uptime_secs": c.uptime_secs,
                    "ipv4": c.ipv4,
                    "ipv6": c.ipv6,
                }
            })).into_response(),
            None => (StatusCode::NOT_FOUND, Json(json!({ "error": format!("Container '{name}' not found") }))).into_response(),
        },
        Ok(Err(e)) => (StatusCode::INTERNAL_SERVER_ERROR, Json(json!({ "error": e }))).into_response(),
        Err(e) => (StatusCode::INTERNAL_SERVER_ERROR, Json(json!({ "error": format!("list_containers task failed: {e}") }))).into_response(),
    }
}

async fn api_telemetry(State(state): State<AppState>, headers: HeaderMap) -> impl IntoResponse {
    let info = match require_auth(&state, &headers).await { Ok(i) => i, Err(e) => return e.into_response() };
    let telemetry = read_local_telemetry();
    Json(json!({ "version": env!("CARGO_PKG_VERSION"), "user": info.username, "role": info.role, "telemetry": telemetry, "disks": list_block_disks() })).into_response()
}

async fn api_list_tasks(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(q): Query<TasksQuery>,
) -> impl IntoResponse {
    if let Err(e) = require_auth(&state, &headers).await { return e.into_response(); }
    Json(json!({ "data": filter_tasks(state.tasks.list().await, &q) })).into_response()
}

fn sse_no_buffer_headers() -> HeaderMap {
    let mut h = HeaderMap::new();
    h.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-cache"));
    h.insert(header::HeaderName::from_static("x-accel-buffering"), HeaderValue::from_static("no"));
    h
}

async fn api_events_stream(State(state): State<AppState>, headers: HeaderMap) -> impl IntoResponse {
    if let Err(e) = require_auth(&state, &headers).await {
        return e.into_response();
    }
    let rx = state.tasks.subscribe();
    let ev_stream = stream::unfold((rx, false), |(mut rx, sent_ready)| async move {
        if !sent_ready {
            let ev = Event::default().event("ready").data("{\"ok\":true}");
            return Some((Ok::<Event, std::convert::Infallible>(ev), (rx, true)));
        }
        loop {
            match rx.recv().await {
                Ok(raw) => {
                    let parsed = serde_json::from_str::<serde_json::Value>(&raw).ok();
                    let ev_name = parsed
                        .as_ref()
                        .and_then(|v| v.get("event"))
                        .and_then(|v| v.as_str())
                        .unwrap_or("message")
                        .to_string();
                    let data = parsed
                        .as_ref()
                        .and_then(|v| v.get("data"))
                        .map(|v| v.to_string())
                        .unwrap_or(raw);
                    let ev = Event::default().event(ev_name).data(data);
                    return Some((Ok(ev), (rx, true)));
                }
                Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => continue,
                Err(tokio::sync::broadcast::error::RecvError::Closed) => return None,
            }
        }
    });
    let sse = Sse::new(ev_stream)
        .keep_alive(KeepAlive::new().interval(std::time::Duration::from_secs(15)).text("ping"));
    (sse_no_buffer_headers(), sse).into_response()
}

async fn api_task_stream(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> impl IntoResponse {
    if let Err(e) = require_auth(&state, &headers).await {
        return e.into_response();
    }
    // Subscribe before snapshot so log lines written during lookup are not missed.
    let rx = state.tasks.subscribe();
    let Some((entry, lines)) = state.tasks.get_detail(&id).await else {
        return (StatusCode::NOT_FOUND, Json(json!({ "error": "Task not found" }))).into_response();
    };
    let done_initially = entry.status != "running";
    let snap = json!({ "data": entry, "log": lines }).to_string();
    let target_id = id.clone();
    let ev_stream = stream::unfold((rx, Some(snap), done_initially), move |(mut rx, init, done)| {
        let tid = target_id.clone();
        async move {
            if let Some(s) = init {
                let ev = Event::default().event("snapshot").data(s);
                return Some((Ok::<Event, std::convert::Infallible>(ev), (rx, None, done)));
            }
            if done {
                return None;
            }
            loop {
                match rx.recv().await {
                    Ok(raw) => {
                        let Ok(v) = serde_json::from_str::<serde_json::Value>(&raw) else { continue; };
                        let ev_id = v.pointer("/data/id").and_then(|x| x.as_str()).unwrap_or("");
                        if ev_id != tid {
                            continue;
                        }
                        let name = v.get("event").and_then(|x| x.as_str()).unwrap_or("");
                        if name == "task-log" {
                            let line = v.pointer("/data/line").and_then(|x| x.as_str()).unwrap_or("");
                            let ev = Event::default().event("log").data(json!({ "line": line }).to_string());
                            return Some((Ok(ev), (rx, None, false)));
                        }
                        if name == "task" {
                            let st = v.pointer("/data/status").and_then(|x| x.as_str()).unwrap_or("running");
                            let ev = Event::default().event("status").data(v["data"].to_string());
                            return Some((Ok(ev), (rx, None, st != "running")));
                        }
                    }
                    Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => continue,
                    Err(tokio::sync::broadcast::error::RecvError::Closed) => return None,
                }
            }
        }
    });
    let sse = Sse::new(ev_stream)
        .keep_alive(KeepAlive::new().interval(std::time::Duration::from_secs(15)).text("ping"));
    (sse_no_buffer_headers(), sse).into_response()
}

async fn serve_static_dir_asset(base_dir: &str, path: &str, missing_msg: &str) -> axum::response::Response {
    let clean = path.trim_start_matches('/');
    if clean.is_empty() || clean.contains("..") || clean.contains('\0') {
        return (StatusCode::BAD_REQUEST, "Invalid asset path").into_response();
    }
    let full = std::path::Path::new(base_dir).join(clean);
    let Ok(bytes) = tokio::fs::read(&full).await else {
        return (StatusCode::NOT_FOUND, missing_msg.to_string()).into_response();
    };
    let mime = match full.extension().and_then(|s| s.to_str()).unwrap_or("") {
        "js" | "mjs" | "cjs" => "application/javascript; charset=utf-8",
        "css" => "text/css; charset=utf-8",
        "html" => "text/html; charset=utf-8",
        "svg" => "image/svg+xml",
        "png" => "image/png",
        "woff2" => "font/woff2",
        "ttf" => "font/ttf",
        "json" => "application/json",
        _ => "application/octet-stream",
    };
    ([(header::CONTENT_TYPE, mime), (header::CACHE_CONTROL, "public, max-age=3600")], bytes).into_response()
}

fn serve_web_asset(path: &str) -> impl IntoResponse {
    match cero_core::web_assets::lookup(path) {
        Some((ct, body, immutable)) => {
            let cc = if immutable { "public, max-age=31536000, immutable" } else { "no-store, no-cache, must-revalidate" };
            ([(header::CONTENT_TYPE, ct), (header::CACHE_CONTROL, cc)], body).into_response()
        }
        None => StatusCode::NOT_FOUND.into_response(),
    }
}

async fn serve_novnc_asset(Path(path): Path<String>) -> impl IntoResponse {
    serve_static_dir_asset("/usr/share/novnc", &path, "noVNC asset not found (apt install novnc)").await
}

async fn serve_xterm_asset(Path(path): Path<String>) -> impl IntoResponse {
    serve_static_dir_asset("/usr/share/javascript/xterm", &path, "xterm asset not found (apt install libjs-xterm)").await
}

async fn ws_vnc_proxy(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(id): Path<u32>,
    Query(q): Query<VncQuery>,
    ws: WebSocketUpgrade,
) -> impl IntoResponse {
    if !is_same_origin_ws(&headers) {
        return (StatusCode::FORBIDDEN, Json(json!({ "error": "Cross-origin WebSocket rejected" }))).into_response();
    }
    let info = match require_priv(&state, &headers, &format!("/vms/{id}"), "VM.Console").await {
        Ok(i) => i,
        Err(e) => return e.into_response(),
    };
    let _ = info;
    let wants_binary = headers
        .get("sec-websocket-protocol")
        .and_then(|v| v.to_str().ok())
        .map(|s| s.split(',').any(|p| p.trim().eq_ignore_ascii_case("binary")))
        .unwrap_or(false);
    let local_host = fs::read_to_string("/etc/hostname").map(|s| s.trim().to_string()).unwrap_or_default();
    if let Some(peer_node) = q.node.as_deref().map(str::trim).filter(|n| !n.is_empty() && *n != local_host) {
        let host = match peer_host_by_name(peer_node) {
            Ok(h) => h,
            Err(e) => return (StatusCode::BAD_REQUEST, Json(json!({ "error": e }))).into_response(),
        };
        let cookie = headers.get(header::COOKIE).and_then(|v| v.to_str().ok());
        let auth = headers.get(header::AUTHORIZATION).and_then(|v| v.to_str().ok());
        let mut port = 5900 + ((id % 900) as u16);
        if let Ok(v) = proxy_peer_api(peer_node, "GET", "/api/v1/vms", None, cookie, auth).await {
            if let Some(arr) = v.get("data").and_then(|d| d.as_array()) {
                if let Some(found) = arr.iter().find(|vm| {
                    vm.get("id").and_then(|x| x.as_u64())
                        .or_else(|| vm.get("config").and_then(|c| c.get("id")).and_then(|x| x.as_u64()))
                        == Some(id as u64)
                }) {
                    if let Some(vp) = found.get("vnc_port").and_then(|x| x.as_u64())
                        .or_else(|| found.get("config").and_then(|c| c.get("vnc_port")).and_then(|x| x.as_u64()))
                    {
                        port = vp as u16;
                    }
                }
            }
        }
        if wants_binary {
            return ws.protocols(["binary"]).on_upgrade(move |socket| handle_vnc_peer_socket(socket, host, id, port)).into_response();
        }
        return ws.on_upgrade(move |socket| handle_vnc_peer_socket(socket, host, id, port)).into_response();
    }
    let cfg = match get_vm_config(id) {
        Ok(c) => c,
        Err(e) => return (StatusCode::NOT_FOUND, Json(json!({ "error": e }))).into_response(),
    };
    let port = cfg.vnc_port;
    if wants_binary {
        ws.protocols(["binary"]).on_upgrade(move |socket| handle_vnc_socket(socket, id, port)).into_response()
    } else {
        ws.on_upgrade(move |socket| handle_vnc_socket(socket, id, port)).into_response()
    }
}

async fn handle_vnc_peer_socket(ws: WebSocket, host: String, vm_id: u32, vnc_port: u16) {
    let remote_cmd = format!(
        "if [ -S /run/cero-ve/vnc/vm-{vm_id}.sock ]; then exec socat STDIO UNIX-CONNECT:/run/cero-ve/vnc/vm-{vm_id}.sock; else exec nc 127.0.0.1 {vnc_port}; fi"
    );
    let Ok(mut child) = tokio::process::Command::new("ssh")
        .args([
            "-o", "BatchMode=yes",
            "-o", "ConnectTimeout=5",
            "-o", cero_core::cluster::cluster_ssh_strict(&host),
            "-o", cero_core::cluster::cluster_ssh_kh(&host),
            &format!("root@{host}"),
            &remote_cmd,
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
    else {
        return;
    };
    let Some(mut sin) = child.stdin.take() else { return };
    let Some(mut sout) = child.stdout.take() else { return };
    let (mut ws_tx, mut ws_rx) = ws.split();
    let mut to_ws = tokio::spawn(async move {
        let mut buf = [0u8; 16384];
        while let Ok(n) = sout.read(&mut buf).await {
            if n == 0 || ws_tx.send(Message::Binary(buf[..n].to_vec().into())).await.is_err() { break; }
        }
    });
    let mut to_ssh = tokio::spawn(async move {
        while let Some(Ok(msg)) = ws_rx.next().await {
            match msg {
                Message::Binary(data) => { if sin.write_all(&data).await.is_err() { break; } }
                Message::Close(_) => break,
                _ => {}
            }
        }
    });
    tokio::select! {
        _ = &mut to_ws => { to_ssh.abort(); },
        _ = &mut to_ssh => { to_ws.abort(); },
    }
    let _ = child.kill().await;
}

async fn handle_vnc_socket(ws: WebSocket, vm_id: u32, vnc_port: u16) {
    let (mut to_ws, mut to_tcp) = match tokio::net::UnixStream::connect(cero_core::kvm::vm_vnc_sock_path(vm_id)).await {
        Ok(us) => {
            let (mut r, mut w) = us.into_split();
            let (mut ws_tx, mut ws_rx) = ws.split();
            let a = tokio::spawn(async move {
                let mut buf = [0u8; 16384];
                while let Ok(n) = r.read(&mut buf).await {
                    if n == 0 || ws_tx.send(Message::Binary(buf[..n].to_vec().into())).await.is_err() { break; }
                }
            });
            let b = tokio::spawn(async move {
                while let Some(Ok(msg)) = ws_rx.next().await {
                    match msg {
                        Message::Binary(data) => { if w.write_all(&data).await.is_err() { break; } }
                        Message::Close(_) => break,
                        _ => {}
                    }
                }
            });
            (a, b)
        }
        Err(_) => {
            let Ok(tcp) = TcpStream::connect(("127.0.0.1", vnc_port)).await else { return };
            let (mut tcp_read, mut tcp_write) = tcp.into_split();
            let (mut ws_tx, mut ws_rx) = ws.split();
            let a = tokio::spawn(async move {
                let mut buf = [0u8; 16384];
                while let Ok(n) = tcp_read.read(&mut buf).await {
                    if n == 0 || ws_tx.send(Message::Binary(buf[..n].to_vec().into())).await.is_err() { break; }
                }
            });
            let b = tokio::spawn(async move {
                while let Some(Ok(msg)) = ws_rx.next().await {
                    match msg {
                        Message::Binary(data) => { if tcp_write.write_all(&data).await.is_err() { break; } }
                        Message::Close(_) => break,
                        _ => {}
                    }
                }
            });
            (a, b)
        }
    };
    tokio::select! {
        _ = &mut to_ws => { to_tcp.abort(); },
        _ = &mut to_tcp => { to_ws.abort(); },
    }
}

async fn ws_shell(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(q): Query<ShellQuery>,
    ws: WebSocketUpgrade,
) -> impl IntoResponse {
    if !is_same_origin_ws(&headers) {
        return (StatusCode::FORBIDDEN, Json(json!({ "error": "Cross-origin WebSocket rejected" }))).into_response();
    }
    let info = match require_auth(&state, &headers).await { Ok(i) => i, Err(e) => return e.into_response() };
    let target = q.target.unwrap_or_else(|| "host".into());
    if let Some(peer_rest) = target.strip_prefix("peer:") {
        let Some((pnode, sub)) = peer_rest.split_once(':') else {
            return (StatusCode::BAD_REQUEST, Json(json!({ "error": "Invalid peer shell target" }))).into_response();
        };
        if sanitize_tag(pnode).is_err() {
            return (StatusCode::BAD_REQUEST, Json(json!({ "error": "Invalid peer node name" }))).into_response();
        }
        if let Some(ct) = sub.strip_prefix("lxc:").or_else(|| sub.strip_prefix("ct:")) {
            if !has_privilege(&info, &format!("/cts/{ct}"), "VM.Console") {
                return (StatusCode::FORBIDDEN, Json(json!({ "error": format!("ACL denied for /cts/{ct}") }))).into_response();
            }
        } else if let Some(vid) = sub.strip_prefix("serial:").or_else(|| sub.strip_prefix("vm:")) {
            if !has_privilege(&info, &format!("/vms/{vid}"), "VM.Console") {
                return (StatusCode::FORBIDDEN, Json(json!({ "error": format!("ACL denied for /vms/{vid}") }))).into_response();
            }
        } else if !info.is_admin() {
            return (StatusCode::FORBIDDEN, Json(json!({ "error": "Administrator role required for peer host shell" }))).into_response();
        }
    } else if let Some(ct) = target.strip_prefix("lxc:") {
        if !has_privilege(&info, &format!("/cts/{ct}"), "VM.Console") {
            return (StatusCode::FORBIDDEN, Json(json!({ "error": format!("ACL denied for /cts/{ct}") }))).into_response();
        }
    } else if let Some(vid) = target.strip_prefix("serial:") {
        if !has_privilege(&info, &format!("/vms/{vid}"), "VM.Console") {
            return (StatusCode::FORBIDDEN, Json(json!({ "error": format!("ACL denied for /vms/{vid}") }))).into_response();
        }
    } else if !info.is_admin() {
        return (StatusCode::FORBIDDEN, Json(json!({ "error": "Administrator role required for host shell" }))).into_response();
    }
    let cols = q.cols.unwrap_or(100).clamp(40, 240);
    let rows = q.rows.unwrap_or(28).clamp(12, 100);
    ws.on_upgrade(move |socket| handle_shell_socket(socket, target, cols, rows)).into_response()
}

fn resize_pty_tree(root_pid: u32, cols: u16, rows: u16) {
    let mut queue = std::collections::VecDeque::from([root_pid]);
    let mut seen = std::collections::HashSet::new();
    let cols_s = cols.to_string();
    let rows_s = rows.to_string();
    while let Some(pid) = queue.pop_front() {
        if !seen.insert(pid) || seen.len() > 24 {
            continue;
        }
        if let Ok(link) = fs::read_link(format!("/proc/{pid}/fd/0")) {
            if link.to_string_lossy().contains("pts/") {
                let _ = std::process::Command::new("stty")
                    .args(["-F", &format!("/proc/{pid}/fd/0"), "cols", &cols_s, "rows", &rows_s])
                    .status();
            }
        }
        if let Ok(kids) = fs::read_to_string(format!("/proc/{pid}/task/{pid}/children")) {
            for k in kids.split_whitespace().filter_map(|s| s.parse::<u32>().ok()) {
                queue.push_back(k);
            }
        }
    }
}

async fn handle_shell_socket(ws: WebSocket, target: String, cols: u16, rows: u16) {
    if let Some(vid_str) = target.strip_prefix("serial:") {
        let Ok(vid) = vid_str.parse::<u32>() else { return };
        let sock_path = vm_serial_path(vid);
        let (mut ws_tx, mut ws_rx) = ws.split();
        #[cfg(not(unix))]
        {
            let _ = ws_tx.send(Message::Text(format!("Serial0 socket {} unavailable (Linux required).\r\n", sock_path.display()).into())).await;
            let _ = &mut ws_rx;
            return;
        }
        #[cfg(unix)]
        {
        let Ok(stream) = cero_core::kvm::connect_unix_async_timeout(&sock_path, std::time::Duration::from_secs(3)).await else {
            let _ = ws_tx.send(Message::Text(format!("Serial0 socket {} unavailable (start VM {vid} first).\r\n", sock_path.display()).into())).await;
            return;
        };
        let (mut sr, mut sw) = stream.into_split();
        let mut to_ws = tokio::spawn(async move {
            let mut buf = [0u8; 4096];
            while let Ok(n) = sr.read(&mut buf).await {
                if n == 0 || ws_tx.send(Message::Text(String::from_utf8_lossy(&buf[..n]).to_string().into())).await.is_err() {
                    break;
                }
            }
        });
        let mut from_ws = tokio::spawn(async move {
            while let Some(Ok(msg)) = ws_rx.next().await {
                match msg {
                    Message::Text(txt) => {
                        if txt.starts_with("\x1bcero-resize:") {
                            continue;
                        }
                        if sw.write_all(txt.as_bytes()).await.is_err() { break; }
                    }
                    Message::Binary(b) => { if sw.write_all(&b).await.is_err() { break; } }
                    Message::Close(_) => break,
                    _ => {}
                }
            }
        });
        tokio::select! {
            _ = &mut to_ws => { from_ws.abort(); },
            _ = &mut from_ws => { to_ws.abort(); },
        }
        return;
        }
    }

    let shell_cmd = if let Some(peer_rest) = target.strip_prefix("peer:") {
        let Some((pnode, sub)) = peer_rest.split_once(':') else { return };
        let Ok(host) = peer_host_by_name(pnode) else { return };
        let ssh_opts = cero_core::cluster::cluster_ssh_opts_str(&host);
        if let Some(ct) = sub.strip_prefix("lxc:").or_else(|| sub.strip_prefix("ct:")) {
            let Ok(clean) = sanitize_tag(ct) else { return };
            format!(
                "stty cols {cols} rows {rows} 2>/dev/null; exec ssh -tt {ssh_opts} -o ConnectTimeout=5 root@{host} 'cero ct enter {clean}'"
            )
        } else if let Some(vid_s) = sub.strip_prefix("serial:").or_else(|| sub.strip_prefix("vm:")) {
            let Ok(vid) = vid_s.parse::<u32>() else { return };
            format!(
                "stty cols {cols} rows {rows} 2>/dev/null; exec ssh -tt {ssh_opts} -o ConnectTimeout=5 root@{host} 'if command -v socat >/dev/null 2>&1; then exec socat -,raw,echo=0 UNIX-CONNECT:/run/cero-ve/vm-{vid}.serial; else exec nc -U /run/cero-ve/vm-{vid}.serial; fi'"
            )
        } else {
            format!(
                "stty cols {cols} rows {rows} 2>/dev/null; exec ssh -tt {ssh_opts} -o ConnectTimeout=5 root@{host}"
            )
        }
    } else if let Some(ct) = target.strip_prefix("lxc:") {
        let Ok(clean) = sanitize_tag(ct) else { return };
        let (_, _, _, cmode, _) = read_ct_extended_meta(&clean);
        if cmode == "shell" {
            format!(
                "stty cols {cols} rows {rows} 2>/dev/null; exec lxc-attach -n {clean} -- /bin/sh -c 'export TERM=xterm-256color; if [ -x /bin/bash ]; then exec /bin/bash -l; else exec /bin/sh -l; fi'"
            )
        } else {
            // Allocate an in-container PTY via script and reset termios sane so util-linux 2.41+ /bin/login never loops
            format!(
                "stty cols {cols} rows {rows} 2>/dev/null; exec lxc-attach -n {clean} -- /bin/sh -c 'export TERM=xterm-256color; if [ -x /usr/bin/script ] && [ -x /bin/login ]; then exec /usr/bin/script -qfc \"stty cols {cols} rows {rows} sane 2>/dev/null; exec /bin/login\" /dev/null; elif [ -x /bin/bash ]; then exec /bin/bash -l; else exec /bin/sh -l; fi'"
            )
        }
    } else {
        format!("stty cols {cols} rows {rows} 2>/dev/null; exec /bin/bash -l")
    };
    let mut cmd = tokio::process::Command::new("script");
    cmd.args(["-qfc", &shell_cmd, "/dev/null"]);
    cmd.stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .env("TERM", "xterm-256color")
        .env("COLUMNS", cols.to_string())
        .env("LINES", rows.to_string());
    let Ok(mut child) = cmd.spawn() else { return };
    let child_pid = child.id();
    let Some(mut stdin) = child.stdin.take() else { return };
    let Some(mut stdout) = child.stdout.take() else { return };
    let Some(mut stderr) = child.stderr.take() else { return };

    let (ws_tx, mut ws_rx) = ws.split();
    let ws_tx = std::sync::Arc::new(tokio::sync::Mutex::new(ws_tx));
    let ws_tx_err = ws_tx.clone();

    let mut out_task = tokio::spawn(async move {
        let mut buf = [0u8; 4096];
        while let Ok(n) = stdout.read(&mut buf).await {
            if n == 0 || ws_tx.lock().await.send(Message::Text(String::from_utf8_lossy(&buf[..n]).to_string().into())).await.is_err() { break; }
        }
    });
    let mut err_task = tokio::spawn(async move {
        let mut buf = [0u8; 4096];
        while let Ok(n) = stderr.read(&mut buf).await {
            if n == 0 || ws_tx_err.lock().await.send(Message::Text(String::from_utf8_lossy(&buf[..n]).to_string().into())).await.is_err() { break; }
        }
    });
    let mut in_task = tokio::spawn(async move {
        while let Some(Ok(msg)) = ws_rx.next().await {
            match msg {
                Message::Text(txt) => {
                    if let Some(dim) = txt.strip_prefix("\x1bcero-resize:") {
                        if let (Some((cs, rs)), Some(pid)) = (dim.trim().split_once('x'), child_pid) {
                            if let (Ok(c), Ok(r)) = (cs.parse::<u16>(), rs.parse::<u16>()) {
                                resize_pty_tree(pid, c.clamp(40, 300), r.clamp(10, 120));
                            }
                        }
                        continue;
                    }
                    if stdin.write_all(txt.as_bytes()).await.is_err() { break; }
                    let _ = stdin.flush().await;
                }
                Message::Close(_) => break,
                _ => {}
            }
        }
    });
    tokio::select! {
        _ = &mut out_task => { err_task.abort(); in_task.abort(); },
        _ = &mut err_task => { out_task.abort(); in_task.abort(); },
        _ = &mut in_task => { out_task.abort(); err_task.abort(); },
    }
    let _ = child.kill().await;
}

async fn api_list_vms(State(state): State<AppState>, headers: HeaderMap) -> impl IntoResponse {
    let info = match require_auth(&state, &headers).await { Ok(i) => i, Err(e) => return e.into_response() };
    let res = tokio::task::spawn_blocking(list_vms).await;
    match res {
        Ok(Ok(vms)) => {
            let filtered: Vec<_> = if info.is_pve_admin() || info.role == "PVEAuditor" {
                vms
            } else {
                vms.into_iter().filter(|v| can_access_object(&info, &format!("/vms/{}", v.config.id), false)).collect()
            };
            Json(json!({ "data": filtered })).into_response()
        }
        Ok(Err(e)) => (StatusCode::INTERNAL_SERVER_ERROR, Json(json!({ "error": e }))).into_response(),
        Err(e) => (StatusCode::INTERNAL_SERVER_ERROR, Json(json!({ "error": format!("list_vms task failed: {e}") }))).into_response(),
    }
}

async fn api_create_vm(State(state): State<AppState>, headers: HeaderMap, Json(req): Json<CreateVmRequest>) -> impl IntoResponse {
    let info = match require_pve_admin(&state, &headers).await { Ok(i) => i, Err(e) => return e.into_response() };
    let _ = info;
    let name = req.name.clone();
    match create_vm(req) {
        Ok(vm) => { state.tasks.record_instant("vm-create", &format!("vm-{} ({name})", vm.config.id), &Ok(())).await; (StatusCode::CREATED, Json(json!({ "data": vm }))).into_response() }
        Err(e) => { state.tasks.record_instant("vm-create", &name, &Err(e.clone())).await; (StatusCode::BAD_REQUEST, Json(json!({ "error": e }))).into_response() }
    }
}

async fn api_update_vm(State(state): State<AppState>, headers: HeaderMap, Path(id): Path<u32>, Json(req): Json<UpdateVmRequest>) -> impl IntoResponse {
    let need_priv = if req.is_cdrom_only() { "VM.Config.CDROM" } else { "VM.Config.*" };
    let info = match require_priv(&state, &headers, &format!("/vms/{id}"), need_priv).await {
        Ok(i) => i,
        Err(e) => return e.into_response(),
    };
    if !info.is_admin() {
        let iso_bad = req.iso.as_deref().map(|s| s.contains('/') || s.contains('\\') || s.contains("..")).unwrap_or(false);
        if req.virtiofs_shares.is_some()
            || req.pci_devices.is_some()
            || req.usb_devices.is_some()
            || req.hookscript.is_some()
            || iso_bad
        {
            return (StatusCode::FORBIDDEN, Json(json!({ "error": "Administrator role required for host device/path/hookscript assignment" }))).into_response();
        }
    }
    match update_vm(id, req) {
        Ok(cfg) => { state.tasks.record_instant("vm-config", &format!("vm-{id}"), &Ok(())).await; Json(json!({ "data": cfg })).into_response() }
        Err(e) => (StatusCode::BAD_REQUEST, Json(json!({ "error": e }))).into_response(),
    }
}

async fn api_vm_action(State(state): State<AppState>, headers: HeaderMap, Path((id, action)): Path<(u32, String)>) -> impl IntoResponse {
    if let Err(e) = require_priv(&state, &headers, &format!("/vms/{id}"), "VM.PowerMgmt").await {
        return e.into_response();
    }
    let res = match action.as_str() {
        "start" => start_vm(id),
        "shutdown" => qmp_shutdown(id).await,
        "stop" => stop_vm(id, true),
        "pause" | "resume" | "reset" | "hibernate" => qmp_simple_action(id, &action).await.map(|_| ()),
        _ => Err("Unsupported VM action".into()),
    };
    state.tasks.record_instant(&format!("vm-{action}"), &format!("vm-{id}"), &res).await;
    match res {
        Ok(()) => Json(json!({ "ok": true })).into_response(),
        Err(e) => (StatusCode::BAD_REQUEST, Json(json!({ "error": e }))).into_response(),
    }
}

async fn api_vm_monitor(State(state): State<AppState>, headers: HeaderMap, Path(id): Path<u32>, Json(req): Json<MonitorRequest>) -> impl IntoResponse {
    if let Err(e) = require_admin(&state, &headers).await { return e.into_response(); }
    match qmp_monitor_command(id, &req.command).await {
        Ok(out) => Json(json!({ "ok": true, "output": out })).into_response(),
        Err(e) => (StatusCode::BAD_REQUEST, Json(json!({ "error": e }))).into_response(),
    }
}

async fn api_move_vm_disk(State(state): State<AppState>, headers: HeaderMap, Path(id): Path<u32>, Json(req): Json<MoveDiskRequest>) -> impl IntoResponse {
    if let Err(e) = require_priv(&state, &headers, &format!("/vms/{id}"), "VM.Config.*").await {
        return e.into_response();
    }
    let res = move_vm_disk_live_opts(id, req.disk_idx.unwrap_or(0), &req.storage, req.delete_source.unwrap_or(true)).await;
    state.tasks.record_instant("vm-move-disk", &format!("vm-{id}->{}", req.storage), &res.as_ref().map(|_| ()).map_err(|e| e.clone())).await;
    match res {
        Ok(msg) => Json(json!({ "ok": true, "message": msg })).into_response(),
        Err(e) => (StatusCode::BAD_REQUEST, Json(json!({ "error": e }))).into_response(),
    }
}

async fn api_delete_vm(State(state): State<AppState>, headers: HeaderMap, Path(id): Path<u32>) -> impl IntoResponse {
    if let Err(e) = require_priv(&state, &headers, &format!("/vms/{id}"), "VM.Allocate").await {
        return e.into_response();
    }
    let res = delete_vm(id);
    state.tasks.record_instant("vm-delete", &format!("vm-{id}"), &res).await;
    match res {
        Ok(()) => Json(json!({ "ok": true })).into_response(),
        Err(e) => (StatusCode::BAD_REQUEST, Json(json!({ "error": e }))).into_response(),
    }
}

async fn api_list_snaps(State(state): State<AppState>, headers: HeaderMap, Path(id): Path<u32>) -> impl IntoResponse {
    if let Err(e) = require_priv(&state, &headers, &format!("/vms/{id}"), "VM.Audit").await { return e.into_response(); }
    match list_snapshots(id) {
        Ok(snaps) => Json(json!({ "data": snaps })).into_response(),
        Err(e) => (StatusCode::BAD_REQUEST, Json(json!({ "error": e }))).into_response(),
    }
}

async fn api_create_snap(State(state): State<AppState>, headers: HeaderMap, Path(id): Path<u32>, Json(req): Json<SnapshotRequest>) -> impl IntoResponse {
    if let Err(e) = require_priv(&state, &headers, &format!("/vms/{id}"), "VM.Snapshot").await {
        return e.into_response();
    }
    let want_ram = req.include_ram.unwrap_or(true);
    let desc = req.description.unwrap_or_default();
    let mut actual_ram = false;
    let res = match sanitize_tag(&req.name) {
        Ok(clean) => {
            let running = get_vm_config(id).ok().and_then(|_| list_vms().ok()).map(|v| v.iter().any(|x| x.config.id == id && x.status == "running")).unwrap_or(false);
            let r = if running {
                match qmp_live_snapshot_opts(id, &clean, want_ram).await {
                    Ok(_) => {
                        actual_ram = want_ram;
                        Ok(())
                    }
                    Err(e) => Err(format!("Live snapshot failed on running VM {id}: {e}")),
                }
            } else {
                create_snapshot(id, &clean)
            };
            if r.is_ok() {
                record_snapshot_meta(id, &clean, &desc, actual_ram);
            }
            r
        }
        Err(e) => Err(e),
    };
    state.tasks.record_instant("snapshot-create", &format!("vm-{id}@{}", req.name), &res).await;
    match res {
        Ok(()) => (StatusCode::CREATED, Json(json!({ "ok": true }))).into_response(),
        Err(e) => (StatusCode::BAD_REQUEST, Json(json!({ "error": e }))).into_response(),
    }
}

async fn api_rollback_snap(State(state): State<AppState>, headers: HeaderMap, Path((id, name)): Path<(u32, String)>) -> impl IntoResponse {
    if let Err(e) = require_priv(&state, &headers, &format!("/vms/{id}"), "VM.Snapshot").await {
        return e.into_response();
    }
    let res = match qmp_live_rollback(id, &name).await {
        Ok(_) => Ok(()),
        Err(_) => rollback_snapshot(id, &name),
    };
    state.tasks.record_instant("snapshot-rollback", &format!("vm-{id}@{name}"), &res).await;
    match res {
        Ok(()) => Json(json!({ "ok": true })).into_response(),
        Err(e) => (StatusCode::BAD_REQUEST, Json(json!({ "error": e }))).into_response(),
    }
}

async fn api_delete_snap(State(state): State<AppState>, headers: HeaderMap, Path((id, name)): Path<(u32, String)>) -> impl IntoResponse {
    if let Err(e) = require_priv(&state, &headers, &format!("/vms/{id}"), "VM.Snapshot").await {
        return e.into_response();
    }
    let running = list_vms()
        .ok()
        .map(|v| v.iter().any(|x| x.config.id == id && matches!(x.status.as_str(), "running" | "paused")))
        .unwrap_or(false);
    let res = if running {
        qmp_live_delete_snapshot(id, &name).await
    } else {
        delete_snapshot(id, &name)
    };
    state.tasks.record_instant("snapshot-delete", &format!("vm-{id}@{name}"), &res).await;
    match res {
        Ok(()) => Json(json!({ "ok": true })).into_response(),
        Err(e) => (StatusCode::BAD_REQUEST, Json(json!({ "error": e }))).into_response(),
    }
}

async fn api_list_backups(State(state): State<AppState>, headers: HeaderMap, Query(q): Query<StorageQuery>) -> impl IntoResponse {
    let info = match require_auth(&state, &headers).await { Ok(i) => i, Err(e) => return e.into_response() };
    if !can_access_storage(&info, q.storage.as_deref(), false) {
        return (StatusCode::FORBIDDEN, Json(json!({ "error": format!("ACL denied for /storage/{}", q.storage.as_deref().unwrap_or("local")) }))).into_response();
    }
    match list_backups_in(q.storage.as_deref()) {
        Ok(list) => Json(json!({ "data": list })).into_response(),
        Err(e) => (StatusCode::INTERNAL_SERVER_ERROR, Json(json!({ "error": e }))).into_response(),
    }
}

async fn api_backup_vm(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(id): Path<u32>,
    Query(q): Query<BackupOptsQuery>,
) -> impl IntoResponse {
    let info = match require_priv(&state, &headers, &format!("/vms/{id}"), "VM.Backup").await {
        Ok(i) => i,
        Err(e) => return e.into_response(),
    };
    if !can_access_storage(&info, q.storage.as_deref(), true) {
        return (StatusCode::FORBIDDEN, Json(json!({ "error": format!("ACL denied for /storage/{}", q.storage.as_deref().unwrap_or("local")) }))).into_response();
    }
    let tasks = state.tasks.clone();
    let tid = tasks.start("backup", &format!("vm-{id}")).await;
    let st = q.storage;
    let comp = q.compression.unwrap_or_else(|| "zstd".into());
    let mode = q.mode.unwrap_or_else(|| "snapshot".into());
    let tid_ret = tid.clone();
    let tid_h = tid.clone();
    let tasks_h = tasks.clone();
    let jh = tokio::spawn(async move {
        match create_vm_backup_opts(id, st.as_deref(), &comp, &mode).await {
            Ok(archive) => tasks.finish(&tid, true, format!("Created {archive} ({mode})")).await,
            Err(e) => tasks.finish(&tid, false, e).await,
        }
    });
    tasks_h.attach_abort_handle(&tid_h, jh.abort_handle()).await;
    (StatusCode::ACCEPTED, Json(json!({ "ok": true, "task_id": tid_ret }))).into_response()
}

async fn api_upload_backup(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(q): Query<StorageQuery>,
    mut multipart: Multipart,
) -> impl IntoResponse {
    let info = match require_write(&state, &headers).await { Ok(i) => i, Err(e) => return e.into_response() };
    if !can_access_storage(&info, q.storage.as_deref(), true) {
        return (StatusCode::FORBIDDEN, Json(json!({ "error": format!("ACL denied for /storage/{}", q.storage.as_deref().unwrap_or("local")) }))).into_response();
    }
    let dir = backups_dir_for(q.storage.as_deref());
    let _ = fs::create_dir_all(&dir);
    while let Ok(Some(mut field)) = multipart.next_field().await {
        let Some(fname) = field.file_name().map(String::from) else { continue };
        let Ok(clean) = sanitize_filename(&fname) else {
            return (StatusCode::BAD_REQUEST, Json(json!({ "error": "Invalid backup filename" }))).into_response();
        };
        let dest = dir.join(&clean);
        let Ok(mut f) = tokio::fs::File::create(&dest).await else {
            return (StatusCode::INTERNAL_SERVER_ERROR, Json(json!({ "error": "Failed creating backup file" }))).into_response();
        };
        while let Ok(Some(chunk)) = field.chunk().await {
            if f.write_all(&chunk).await.is_err() {
                let _ = fs::remove_file(&dest);
                return (StatusCode::INTERNAL_SERVER_ERROR, Json(json!({ "error": "Backup write failed" }))).into_response();
            }
        }
        state.tasks.record_instant("backup-upload", &clean, &Ok(())).await;
        return (StatusCode::CREATED, Json(json!({ "ok": true, "name": clean }))).into_response();
    }
    (StatusCode::BAD_REQUEST, Json(json!({ "error": "No backup file uploaded" }))).into_response()
}

async fn api_restore_backup(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(q): Query<StorageQuery>,
    Path(name): Path<String>,
    opts: Option<Json<RestoreOptions>>,
) -> impl IntoResponse {
    if let Err(e) = require_pve_admin(&state, &headers).await { return e.into_response(); }
    let tid = state.tasks.start("restore", &name).await;
    let ropts = opts.map(|Json(o)| o).unwrap_or_default();
    match restore_backup_opts_ext(q.storage.as_deref(), &name, ropts).await {
        Ok((msg, vmid)) => {
            state.tasks.finish(&tid, true, msg.clone()).await;
            Json(json!({ "ok": true, "message": msg, "vmid": vmid, "task_id": tid })).into_response()
        }
        Err(e) => {
            state.tasks.finish(&tid, false, e.clone()).await;
            (StatusCode::BAD_REQUEST, Json(json!({ "error": e }))).into_response()
        }
    }
}

async fn api_delete_backup(State(state): State<AppState>, headers: HeaderMap, Query(q): Query<StorageQuery>, Path(name): Path<String>) -> impl IntoResponse {
    if let Err(e) = require_pve_admin(&state, &headers).await { return e.into_response(); }
    match delete_backup_in(q.storage.as_deref(), &name) {
        Ok(()) => Json(json!({ "ok": true })).into_response(),
        Err(e) => (StatusCode::BAD_REQUEST, Json(json!({ "error": e }))).into_response(),
    }
}

async fn api_protect_backup(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(q): Query<StorageQuery>,
    Path(name): Path<String>,
    Json(req): Json<BackupProtectRequest>,
) -> impl IntoResponse {
    if let Err(e) = require_pve_admin(&state, &headers).await { return e.into_response(); }
    match set_backup_protection_in(q.storage.as_deref(), &name, req.protected, req.notes) {
        Ok(entry) => Json(json!({ "ok": true, "data": entry })).into_response(),
        Err(e) => (StatusCode::BAD_REQUEST, Json(json!({ "error": e }))).into_response(),
    }
}

async fn api_list_cts(State(state): State<AppState>, headers: HeaderMap) -> impl IntoResponse {
    let info = match require_auth(&state, &headers).await { Ok(i) => i, Err(e) => return e.into_response() };
    let res = tokio::task::spawn_blocking(list_containers).await;
    match res {
        Ok(Ok(cts)) => {
            let filtered: Vec<_> = if info.is_pve_admin() || info.role == "PVEAuditor" {
                cts
            } else {
                cts.into_iter().filter(|c| can_access_object(&info, &format!("/cts/{}", c.name), false)).collect()
            };
            Json(json!({ "data": filtered })).into_response()
        }
        Ok(Err(e)) => (StatusCode::INTERNAL_SERVER_ERROR, Json(json!({ "error": e }))).into_response(),
        Err(e) => (StatusCode::INTERNAL_SERVER_ERROR, Json(json!({ "error": format!("list_containers task failed: {e}") }))).into_response(),
    }
}

async fn api_create_ct(State(state): State<AppState>, headers: HeaderMap, Json(req): Json<CreateContainerRequest>) -> impl IntoResponse {
    if let Err(e) = require_pve_admin(&state, &headers).await { return e.into_response(); }
    let name = req.name.clone();
    let tid = state.tasks.start("ct-create", &name).await;
    let res = tokio::task::spawn_blocking(move || create_container(req))
        .await
        .unwrap_or_else(|e| Err(format!("ct-create task panicked: {e}")));
    match res {
        Ok(()) => {
            state.tasks.finish(&tid, true, format!("Created LXC container '{name}'")).await;
            (StatusCode::CREATED, Json(json!({ "ok": true }))).into_response()
        }
        Err(e) => {
            state.tasks.finish(&tid, false, e.clone()).await;
            (StatusCode::BAD_REQUEST, Json(json!({ "error": e }))).into_response()
        }
    }
}

async fn api_update_ct(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(name): Path<String>,
    Json(req): Json<UpdateContainerRequest>,
) -> impl IntoResponse {
    let info = match require_priv(&state, &headers, &format!("/cts/{name}"), "VM.Config.*").await { Ok(i) => i, Err(e) => return e.into_response() };
    if !info.is_admin() && (req.add_mount.is_some() || req.add_device.is_some() || req.hookscript.is_some()) {
        return (StatusCode::FORBIDDEN, Json(json!({ "error": "Administrator role required for host bind-mounts/devices/hookscripts" }))).into_response();
    }
    let res = update_container(&name, req);
    state.tasks.record_instant("ct-config", &name, &res).await;
    match res {
        Ok(()) => Json(json!({ "ok": true })).into_response(),
        Err(e) => (StatusCode::BAD_REQUEST, Json(json!({ "error": e }))).into_response(),
    }
}

async fn api_resize_ct(State(state): State<AppState>, headers: HeaderMap, Path(name): Path<String>, Json(req): Json<ResizeCtRequest>) -> impl IntoResponse {
    if let Err(e) = require_priv(&state, &headers, &format!("/cts/{name}"), "VM.Config.*").await { return e.into_response(); }
    let name_c = name.clone();
    let sz = req.size_gb;
    let mode = req.mode.unwrap_or_else(|| "add".into());
    let vol = req.volume;
    let res = tokio::task::spawn_blocking(move || resize_ct_volume_opts(&name_c, vol.as_deref(), sz, &mode))
        .await
        .unwrap_or_else(|e| Err(format!("resize task panicked: {e}")));
    state.tasks.record_instant("ct-resize", &name, &res.as_ref().map(|_| ()).map_err(|e| e.clone())).await;
    match res {
        Ok(msg) => Json(json!({ "ok": true, "message": msg })).into_response(),
        Err(e) => (StatusCode::BAD_REQUEST, Json(json!({ "error": e }))).into_response(),
    }
}

#[derive(Deserialize)]
struct MoveStorageReq {
    storage: String,
    volume: Option<String>,
    delete_source: Option<bool>,
}

async fn api_move_ct_volume(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(name): Path<String>,
    Json(req): Json<MoveStorageReq>,
) -> impl IntoResponse {
    if let Err(e) = require_priv(&state, &headers, &format!("/cts/{name}"), "VM.Config.*").await { return e.into_response(); }
    let name_c = name.clone();
    let st = req.storage.clone();
    let vol = req.volume.clone();
    let del = req.delete_source.unwrap_or(true);
    let res = tokio::task::spawn_blocking(move || move_ct_volume_opts(&name_c, vol.as_deref(), &st, del))
        .await
        .unwrap_or_else(|e| Err(format!("move-volume task panicked: {e}")));
    state.tasks.record_instant("ct-move-vol", &name, &res.as_ref().map(|_| ()).map_err(|e| e.clone())).await;
    match res {
        Ok(msg) => Json(json!({ "ok": true, "message": msg })).into_response(),
        Err(e) => (StatusCode::BAD_REQUEST, Json(json!({ "error": e }))).into_response(),
    }
}

async fn api_clone_ct(State(state): State<AppState>, headers: HeaderMap, Path(name): Path<String>, Json(req): Json<CloneCtRequest>) -> impl IntoResponse {
    if let Err(e) = require_priv(&state, &headers, &format!("/cts/{name}"), "VM.Allocate").await { return e.into_response(); }
    let local_host = std::fs::read_to_string("/etc/hostname").map(|s| s.trim().to_string()).unwrap_or_else(|_| "cerove".into());
    let remote_target = req.target_node.as_deref().map(str::trim).filter(|s| !s.is_empty() && *s != local_host).map(str::to_string);
    if let Some(ref tgt) = remote_target {
        if req.linked {
            return (StatusCode::BAD_REQUEST, Json(json!({ "error": "Linked clone requires the same node" }))).into_response();
        }
        let known = load_cluster().map(|c| c.nodes.iter().any(|n| n.name == *tgt)).unwrap_or(false);
        if !known {
            return (StatusCode::BAD_REQUEST, Json(json!({ "error": format!("Target node '{tgt}' not found in cluster") }))).into_response();
        }
    }
    let final_res = if let Some(ref tgt) = remote_target {
        match stream_clone_ct_to_peer(&name, &req.name, req.target_id, tgt).await {
            Ok(Some(msg)) => Ok(msg),
            Err(e) => Err(e),
            Ok(None) => {
                let src_c = name.clone();
                let dst_c = req.name.clone();
                let tid = req.target_id;
                let tst = req.target_storage.clone();
                let linked = req.linked;
                match tokio::task::spawn_blocking(move || clone_container_full_opts(&src_c, &dst_c, tid, tst.as_deref(), linked))
                    .await
                    .unwrap_or_else(|e| Err(format!("ct-clone task panicked: {e}")))
                {
                    Ok(local_msg) => match migrate_ct_to_peer(&req.name, tgt, false).await {
                        Ok(mig_msg) => Ok(format!("{local_msg}; {mig_msg}")),
                        Err(e) => {
                            let _ = container_action(&req.name, "destroy");
                            Err(format!("Cross-node clone transfer to '{tgt}' failed (rolled back local clone): {e}"))
                        }
                    },
                    Err(e) => Err(e),
                }
            }
        }
    } else {
        let src_c = name.clone();
        let dst_c = req.name.clone();
        let tid = req.target_id;
        let tst = req.target_storage.clone();
        let linked = req.linked;
        tokio::task::spawn_blocking(move || clone_container_full_opts(&src_c, &dst_c, tid, tst.as_deref(), linked))
            .await
            .unwrap_or_else(|e| Err(format!("ct-clone task panicked: {e}")))
    };
    state.tasks.record_instant("ct-clone", &format!("{name}->{}", req.name), &final_res.as_ref().map(|_| ()).map_err(|e| e.clone())).await;
    match final_res {
        Ok(msg) => (StatusCode::CREATED, Json(json!({ "ok": true, "message": msg }))).into_response(),
        Err(e) => (StatusCode::BAD_REQUEST, Json(json!({ "error": e }))).into_response(),
    }
}

async fn api_template_ct(State(state): State<AppState>, headers: HeaderMap, Path(name): Path<String>) -> impl IntoResponse {
    if let Err(e) = require_priv(&state, &headers, &format!("/cts/{name}"), "VM.Allocate").await { return e.into_response(); }
    let res = convert_ct_to_template(&name);
    state.tasks.record_instant("ct-template", &name, &res.as_ref().map(|_| ()).map_err(|e| e.clone())).await;
    match res {
        Ok(msg) => Json(json!({ "ok": true, "message": msg })).into_response(),
        Err(e) => (StatusCode::BAD_REQUEST, Json(json!({ "error": e }))).into_response(),
    }
}

async fn api_ct_action(State(state): State<AppState>, headers: HeaderMap, Path((name, action)): Path<(String, String)>) -> impl IntoResponse {
    let need_priv = if action == "destroy" { "VM.Allocate" } else { "VM.PowerMgmt" };
    if let Err(e) = require_priv(&state, &headers, &format!("/cts/{name}"), need_priv).await {
        return e.into_response();
    }
    let res = container_action(&name, &action);
    state.tasks.record_instant(&format!("ct-{action}"), &name, &res).await;
    match res {
        Ok(()) => Json(json!({ "ok": true })).into_response(),
        Err(e) => (StatusCode::BAD_REQUEST, Json(json!({ "error": e }))).into_response(),
    }
}

async fn api_list_isos(State(state): State<AppState>, headers: HeaderMap, Query(q): Query<StorageQuery>) -> impl IntoResponse {
    let info = match require_auth(&state, &headers).await { Ok(i) => i, Err(e) => return e.into_response() };
    let sp = format!("/storage/{}", q.storage.as_deref().unwrap_or("local"));
    if !info.is_pve_admin() && info.role != "PVEAuditor" && !can_access_object(&info, &sp, false) {
        return (StatusCode::FORBIDDEN, Json(json!({ "error": format!("ACL denied for {sp}") }))).into_response();
    }
    match list_isos_in(q.storage.as_deref()) {
        Ok(isos) => Json(json!({ "data": isos })).into_response(),
        Err(e) => (StatusCode::INTERNAL_SERVER_ERROR, Json(json!({ "error": e }))).into_response(),
    }
}

async fn api_download_iso(State(state): State<AppState>, headers: HeaderMap, Query(q): Query<StorageQuery>, Json(req): Json<DownloadIsoRequest>) -> impl IntoResponse {
    if let Err(e) = require_pve_admin(&state, &headers).await { return e.into_response(); }
    let fname = req.filename.clone();
    let tid = state.tasks.start("iso-download", &fname).await;
    match download_iso_in(q.storage.as_deref(), req).await {
        Ok(name) => { state.tasks.finish(&tid, true, format!("Downloaded {name}")).await; (StatusCode::CREATED, Json(json!({ "ok": true, "filename": name }))).into_response() }
        Err(e) => { state.tasks.finish(&tid, false, e.clone()).await; (StatusCode::BAD_REQUEST, Json(json!({ "error": e }))).into_response() }
    }
}

async fn api_upload_iso(State(state): State<AppState>, headers: HeaderMap, Query(q): Query<StorageQuery>, mut multipart: Multipart) -> impl IntoResponse {
    let info = match require_write(&state, &headers).await { Ok(i) => i, Err(e) => return e.into_response() };
    if !can_access_storage(&info, q.storage.as_deref(), true) {
        return (StatusCode::FORBIDDEN, Json(json!({ "error": format!("ACL denied for /storage/{}", q.storage.as_deref().unwrap_or("local")) }))).into_response();
    }
    let dir = isos_dir_for(q.storage.as_deref());
    let _ = fs::create_dir_all(&dir);
    while let Ok(Some(mut field)) = multipart.next_field().await {
        if let Some(raw_name) = field.file_name().map(|s| s.to_string()) {
            let clean = match sanitize_filename(&raw_name) {
                Ok(n) => n,
                Err(e) => return (StatusCode::BAD_REQUEST, Json(json!({ "error": e }))).into_response(),
            };
            let dest = dir.join(&clean);
            let mut file = match tokio::fs::File::create(&dest).await {
                Ok(f) => f,
                Err(e) => return (StatusCode::INTERNAL_SERVER_ERROR, Json(json!({ "error": e.to_string() }))).into_response(),
            };
            while let Ok(Some(chunk)) = field.chunk().await {
                if let Err(e) = file.write_all(&chunk).await {
                    return (StatusCode::INTERNAL_SERVER_ERROR, Json(json!({ "error": e.to_string() }))).into_response();
                }
            }
            state.tasks.record_instant("iso-upload", &clean, &Ok(())).await;
            return (StatusCode::CREATED, Json(json!({ "ok": true, "filename": clean }))).into_response();
        }
    }
    (StatusCode::BAD_REQUEST, Json(json!({ "error": "No file field provided" }))).into_response()
}

async fn api_delete_iso(State(state): State<AppState>, headers: HeaderMap, Query(q): Query<StorageQuery>, Path(name): Path<String>) -> impl IntoResponse {
    if let Err(e) = require_pve_admin(&state, &headers).await { return e.into_response(); }
    let res = delete_iso_in(q.storage.as_deref(), &name);
    state.tasks.record_instant("iso-delete", &name, &res).await;
    match res {
        Ok(()) => Json(json!({ "ok": true })).into_response(),
        Err(e) => (StatusCode::BAD_REQUEST, Json(json!({ "error": e }))).into_response(),
    }
}

#[derive(Deserialize)]
struct SaveSnippetReq {
    name: String,
    content: String,
}

async fn api_list_pool_volumes(State(state): State<AppState>, headers: HeaderMap, Query(q): Query<StorageQuery>) -> impl IntoResponse {
    let info = match require_auth(&state, &headers).await { Ok(i) => i, Err(e) => return e.into_response() };
    let sp = format!("/storage/{}", q.storage.as_deref().unwrap_or("local"));
    if !info.is_pve_admin() && info.role != "PVEAuditor" && !can_access_object(&info, &sp, false) {
        return (StatusCode::FORBIDDEN, Json(json!({ "error": format!("ACL denied for {sp}") }))).into_response();
    }
    Json(json!({ "data": list_pool_volumes_in(q.storage.as_deref()) })).into_response()
}

async fn api_delete_orphan_volume(State(state): State<AppState>, headers: HeaderMap, Query(q): Query<StorageQuery>, Path(name): Path<String>) -> impl IntoResponse {
    if let Err(e) = require_pve_admin(&state, &headers).await { return e.into_response(); }
    let res = delete_orphan_volume_in(q.storage.as_deref(), &name);
    state.tasks.record_instant("volume-delete", &name, &res).await;
    match res {
        Ok(()) => Json(json!({ "ok": true })).into_response(),
        Err(e) => (StatusCode::BAD_REQUEST, Json(json!({ "error": e }))).into_response(),
    }
}

async fn api_list_snippets(State(state): State<AppState>, headers: HeaderMap, Query(q): Query<StorageQuery>) -> impl IntoResponse {
    let info = match require_auth(&state, &headers).await { Ok(i) => i, Err(e) => return e.into_response() };
    let sp = format!("/storage/{}", q.storage.as_deref().unwrap_or("local"));
    if !info.is_pve_admin() && info.role != "PVEAuditor" && !can_access_object(&info, &sp, false) {
        return (StatusCode::FORBIDDEN, Json(json!({ "error": format!("ACL denied for {sp}") }))).into_response();
    }
    Json(json!({ "data": list_snippets_in(q.storage.as_deref()) })).into_response()
}

async fn api_read_snippet(State(state): State<AppState>, headers: HeaderMap, Query(q): Query<StorageQuery>, Path(name): Path<String>) -> impl IntoResponse {
    let info = match require_auth(&state, &headers).await { Ok(i) => i, Err(e) => return e.into_response() };
    let sp = format!("/storage/{}", q.storage.as_deref().unwrap_or("local"));
    if !info.is_pve_admin() && info.role != "PVEAuditor" && !can_access_object(&info, &sp, false) {
        return (StatusCode::FORBIDDEN, Json(json!({ "error": format!("ACL denied for {sp}") }))).into_response();
    }
    match read_snippet_in(q.storage.as_deref(), &name) {
        Ok(content) => Json(json!({ "name": name, "content": content })).into_response(),
        Err(e) => (StatusCode::NOT_FOUND, Json(json!({ "error": e }))).into_response(),
    }
}

async fn api_save_snippet(State(state): State<AppState>, headers: HeaderMap, Query(q): Query<StorageQuery>, Json(req): Json<SaveSnippetReq>) -> impl IntoResponse {
    if let Err(e) = require_admin(&state, &headers).await { return e.into_response(); }
    match save_snippet_in(q.storage.as_deref(), &req.name, &req.content) {
        Ok(()) => (StatusCode::CREATED, Json(json!({ "ok": true }))).into_response(),
        Err(e) => (StatusCode::BAD_REQUEST, Json(json!({ "error": e }))).into_response(),
    }
}

async fn api_delete_snippet(State(state): State<AppState>, headers: HeaderMap, Query(q): Query<StorageQuery>, Path(name): Path<String>) -> impl IntoResponse {
    if let Err(e) = require_admin(&state, &headers).await { return e.into_response(); }
    match delete_snippet_in(q.storage.as_deref(), &name) {
        Ok(()) => Json(json!({ "ok": true })).into_response(),
        Err(e) => (StatusCode::BAD_REQUEST, Json(json!({ "error": e }))).into_response(),
    }
}

#[derive(Deserialize)]
struct KvPutRequest { value: serde_json::Value }
#[derive(Deserialize)]
struct KvMergeRequest { entries: Vec<cero_core::cluster::ConfigEntry> }

#[derive(Deserialize)]
struct CaIssueRequest {
    node: String,
    #[serde(default)]
    rotate: bool,
}

#[derive(Deserialize)]
struct CaRevokeRequest {
    #[serde(default)]
    node: Option<String>,
    #[serde(default)]
    serial: Option<String>,
}

#[derive(Deserialize)]
struct CaModeRequest {
    require_mtls: bool,
}

#[derive(Deserialize)]
struct SealKeyRequest {
    #[serde(default)]
    remove_plain: bool,
}

async fn api_cluster_ca_status(State(state): State<AppState>, headers: HeaderMap) -> impl IntoResponse {
    if let Err(e) = require_auth(&state, &headers).await { return e.into_response(); }
    Json(json!({ "data": cero_core::cluster::cluster_ca_status() })).into_response()
}

async fn api_cluster_ca_init(State(state): State<AppState>, headers: HeaderMap) -> impl IntoResponse {
    let info = match require_admin(&state, &headers).await { Ok(i) => i, Err(e) => return e.into_response() };
    let res = cero_core::cluster::init_cluster_ca();
    record_audit(&info.username, "cluster-ca-init", "cluster", res.is_ok(), "");
    match res {
        Ok(data) => Json(json!({ "ok": true, "message": "Cluster CA ready; restart cero-proxy to activate mTLS verification", "data": data })).into_response(),
        Err(e) => (StatusCode::BAD_REQUEST, Json(json!({ "error": e }))).into_response(),
    }
}

async fn api_cluster_ca_issue(State(state): State<AppState>, headers: HeaderMap, Json(req): Json<CaIssueRequest>) -> impl IntoResponse {
    let info = match require_admin(&state, &headers).await { Ok(i) => i, Err(e) => return e.into_response() };
    let res = cero_core::cluster::issue_cluster_client_cert(&req.node, req.rotate);
    record_audit(&info.username, "cluster-ca-issue", &req.node, res.is_ok(), if req.rotate { "rotate=true" } else { "rotate=false" });
    match res {
        Ok(data) => Json(json!({ "ok": true, "data": data })).into_response(),
        Err(e) => (StatusCode::BAD_REQUEST, Json(json!({ "error": e }))).into_response(),
    }
}

async fn api_cluster_ca_revoke(State(state): State<AppState>, headers: HeaderMap, Json(req): Json<CaRevokeRequest>) -> impl IntoResponse {
    let info = match require_admin(&state, &headers).await { Ok(i) => i, Err(e) => return e.into_response() };
    let out = if let Some(serial) = req.serial.as_deref().filter(|s| !s.trim().is_empty()) {
        cero_core::cluster::revoke_cluster_serial(serial).map(|v| json!({ "revoked": v }))
    } else if let Some(node) = req.node.as_deref().filter(|s| !s.trim().is_empty()) {
        cero_core::cluster::revoke_cluster_node_cert(node).map(|s| json!({ "revoked_serial": s }))
    } else {
        Err("Provide node or serial".into())
    };
    record_audit(&info.username, "cluster-ca-revoke", req.node.as_deref().or(req.serial.as_deref()).unwrap_or("-"), out.is_ok(), "");
    match out {
        Ok(data) => Json(json!({ "ok": true, "data": data })).into_response(),
        Err(e) => (StatusCode::BAD_REQUEST, Json(json!({ "error": e }))).into_response(),
    }
}

async fn api_cluster_ca_mode(State(state): State<AppState>, headers: HeaderMap, Json(req): Json<CaModeRequest>) -> impl IntoResponse {
    let info = match require_admin(&state, &headers).await { Ok(i) => i, Err(e) => return e.into_response() };
    let res = cero_core::cluster::set_cluster_require_mtls(req.require_mtls);
    record_audit(&info.username, "cluster-ca-mode", "cluster", res.is_ok(), &format!("require_mtls={}", req.require_mtls));
    match res {
        Ok(val) => Json(json!({ "ok": true, "require_mtls": val })).into_response(),
        Err(e) => (StatusCode::BAD_REQUEST, Json(json!({ "error": e }))).into_response(),
    }
}

async fn api_node_seal_key_status(State(state): State<AppState>, headers: HeaderMap) -> impl IntoResponse {
    if let Err(e) = require_admin(&state, &headers).await { return e.into_response(); }
    Json(json!({ "data": cero_core::auth::master_key_seal_status() })).into_response()
}

async fn api_node_seal_key(State(state): State<AppState>, headers: HeaderMap, body: Option<Json<SealKeyRequest>>) -> impl IntoResponse {
    let info = match require_admin(&state, &headers).await { Ok(i) => i, Err(e) => return e.into_response() };
    let remove_plain = body.map(|b| b.remove_plain).unwrap_or(false);
    let res = cero_core::auth::seal_master_key_with_systemd_creds(remove_plain);
    record_audit(&info.username, "security-seal-key", "master.key", res.is_ok(), &format!("remove_plain={remove_plain}"));
    match res {
        Ok(data) => Json(json!({ "ok": true, "data": data })).into_response(),
        Err(e) => (StatusCode::BAD_REQUEST, Json(json!({ "error": e }))).into_response(),
    }
}

async fn api_cluster_repin_ssh(State(state): State<AppState>, headers: HeaderMap, Path(name): Path<String>) -> impl IntoResponse {
    let info = match require_priv(&state, &headers, "/cluster", "Sys.Modify").await { Ok(i) => i, Err(e) => return e.into_response() };
    let target = name.clone();
    let res = tokio::task::spawn_blocking(move || cero_core::cluster::repin_peer_ssh_host_key(&name))
        .await
        .unwrap_or_else(|e| Err(e.to_string()));
    record_audit(&info.username, "cluster-repin-ssh", &target, res.is_ok(), res.as_deref().unwrap_or("failed"));
    match res {
        Ok(msg) => Json(json!({ "ok": true, "message": msg })).into_response(),
        Err(e) => (StatusCode::BAD_REQUEST, Json(json!({ "error": e }))).into_response(),
    }
}

async fn api_kv_list(State(state): State<AppState>, headers: HeaderMap) -> impl IntoResponse {
    if let Err(e) = require_auth(&state, &headers).await { return e.into_response(); }
    Json(json!({ "data": cero_core::cluster::config_store_list(false) })).into_response()
}

async fn api_kv_get(State(state): State<AppState>, headers: HeaderMap, Path(key): Path<String>) -> impl IntoResponse {
    if let Err(e) = require_auth(&state, &headers).await { return e.into_response(); }
    match cero_core::cluster::config_store_get(&key) {
        Some(e) => Json(json!({ "data": e })).into_response(),
        None => (StatusCode::NOT_FOUND, Json(json!({ "error": format!("Key '{key}' not found") }))).into_response(),
    }
}

async fn api_kv_put(State(state): State<AppState>, headers: HeaderMap, Path(key): Path<String>, Json(req): Json<KvPutRequest>) -> impl IntoResponse {
    let info = match require_priv(&state, &headers, "/cluster", "Sys.Modify").await { Ok(i) => i, Err(e) => return e.into_response() };
    let res = cero_core::cluster::config_store_put(&key, req.value);
    record_audit(&info.username, "cluster-kv-put", &key, res.is_ok(), "");
    match res {
        Ok(e) => Json(json!({ "data": e })).into_response(),
        Err(e) => (StatusCode::BAD_REQUEST, Json(json!({ "error": e }))).into_response(),
    }
}

async fn api_kv_delete(State(state): State<AppState>, headers: HeaderMap, Path(key): Path<String>) -> impl IntoResponse {
    let info = match require_priv(&state, &headers, "/cluster", "Sys.Modify").await { Ok(i) => i, Err(e) => return e.into_response() };
    let res = cero_core::cluster::config_store_delete(&key);
    record_audit(&info.username, "cluster-kv-delete", &key, res.is_ok(), "");
    match res {
        Ok(e) => Json(json!({ "data": e })).into_response(),
        Err(e) => (StatusCode::BAD_REQUEST, Json(json!({ "error": e }))).into_response(),
    }
}

async fn api_kv_merge(State(state): State<AppState>, headers: HeaderMap, Json(req): Json<KvMergeRequest>) -> impl IntoResponse {
    if let Err(e) = require_priv(&state, &headers, "/cluster", "Sys.Modify").await { return e.into_response(); }
    match cero_core::cluster::config_store_merge(&req.entries) {
        Ok((applied, st)) => Json(json!({
            "applied": applied,
            "clock": st.clock,
            "entries": st.entries.into_values().collect::<Vec<_>>(),
        })).into_response(),
        Err(e) => (StatusCode::BAD_REQUEST, Json(json!({ "error": e }))).into_response(),
    }
}

async fn api_kv_sync(State(state): State<AppState>, headers: HeaderMap) -> impl IntoResponse {
    let info = match require_priv(&state, &headers, "/cluster", "Sys.Modify").await { Ok(i) => i, Err(e) => return e.into_response() };
    let res = cero_core::cluster::sync_config_store().await;
    record_audit(&info.username, "cluster-kv-sync", "config-store", res.is_ok(), "");
    match res {
        Ok(v) => Json(json!({ "data": v })).into_response(),
        Err(e) => (StatusCode::BAD_REQUEST, Json(json!({ "error": e }))).into_response(),
    }
}

async fn api_get_cluster(State(state): State<AppState>, headers: HeaderMap) -> impl IntoResponse {
    if let Err(e) = require_auth(&state, &headers).await { return e.into_response(); }
    let mut cl = load_cluster();
    // Never expose raw cluster join_token on GET.
    if let Some(ref mut c) = cl {
        if !c.join_token.is_empty() {
            c.join_token = "********".into();
        }
    }
    Json(json!({ "data": cl })).into_response()
}

async fn api_cluster_join_info(State(state): State<AppState>, headers: HeaderMap) -> impl IntoResponse {
    let info = match require_admin(&state, &headers).await { Ok(i) => i, Err(e) => return e.into_response() };
    if info.username == "@cluster" {
        return (StatusCode::FORBIDDEN, Json(json!({ "error": "Cluster token cannot retrieve join token" }))).into_response();
    }
    let Some(cl) = load_cluster() else {
        return (StatusCode::NOT_FOUND, Json(json!({ "error": "Cluster not initialized" }))).into_response();
    };
    record_audit(&info.username, "cluster-join-info", &cl.cluster_name, true, "Copied join token");
    Json(json!({ "data": { "cluster_name": cl.cluster_name, "join_token": cl.join_token } })).into_response()
}

async fn api_create_cluster(State(state): State<AppState>, headers: HeaderMap, Json(mut req): Json<CreateClusterRequest>) -> impl IntoResponse {
    if let Err(e) = require_admin(&state, &headers).await { return e.into_response(); }
    if req.endpoint.as_deref().unwrap_or("").trim().is_empty() {
        if let Some(host) = headers.get(header::HOST).and_then(|v| v.to_str().ok()).map(str::trim).filter(|s| !s.is_empty()) {
            let host_only = host.strip_prefix('[').and_then(|s| s.split(']').next()).unwrap_or_else(|| host.split(':').next().unwrap_or(""));
            if !host_only.is_empty() && host_only != "localhost" && !host_only.starts_with("127.") && host_only != "::1" {
                let scheme = headers.get("x-forwarded-proto").and_then(|v| v.to_str().ok()).filter(|s| *s == "https" || *s == "http").unwrap_or("http");
                req.endpoint = Some(format!("{scheme}://{host}"));
            }
        }
    }
    match create_cluster(req) {
        Ok(c) => {
            refresh_peers_cache_now(Arc::clone(&state.peers_cache)).await;
            state.tasks.record_instant("cluster-create", &c.cluster_name, &Ok(())).await;
            (StatusCode::CREATED, Json(json!({ "data": c }))).into_response()
        }
        Err(e) => (StatusCode::BAD_REQUEST, Json(json!({ "error": e }))).into_response(),
    }
}

async fn api_join_cluster(State(state): State<AppState>, headers: HeaderMap, Json(req): Json<JoinNodeRequest>) -> impl IntoResponse {
    if let Err(e) = require_admin(&state, &headers).await { return e.into_response(); }
    let n = req.name.clone();
    match add_cluster_node(req) {
        Ok(c) => {
            refresh_peers_cache_now(Arc::clone(&state.peers_cache)).await;
            state.tasks.record_instant("cluster-join", &n, &Ok(())).await;
            Json(json!({ "data": c })).into_response()
        }
        Err(e) => (StatusCode::BAD_REQUEST, Json(json!({ "error": e }))).into_response(),
    }
}

async fn api_remove_cluster_node(State(state): State<AppState>, headers: HeaderMap, Path(name): Path<String>) -> impl IntoResponse {
    if let Err(e) = require_admin(&state, &headers).await { return e.into_response(); }
    match remove_cluster_node(&name) {
        Ok(c) => {
            refresh_peers_cache_now(Arc::clone(&state.peers_cache)).await;
            state.tasks.record_instant("cluster-remove", &name, &Ok(())).await;
            Json(json!({ "data": c })).into_response()
        }
        Err(e) => (StatusCode::BAD_REQUEST, Json(json!({ "error": e }))).into_response(),
    }
}

async fn api_list_ha(State(state): State<AppState>, headers: HeaderMap) -> impl IntoResponse {
    if let Err(e) = require_auth(&state, &headers).await { return e.into_response(); }
    Json(json!({ "data": list_ha_resources() })).into_response()
}

async fn api_upsert_ha(State(state): State<AppState>, headers: HeaderMap, Json(req): Json<UpsertHaRequest>) -> impl IntoResponse {
    if let Err(e) = require_admin(&state, &headers).await { return e.into_response(); }
    let vmid = req.vmid;
    match upsert_ha_resource(req) {
        Ok(list) => { state.tasks.record_instant("ha-policy", &format!("vm-{vmid}"), &Ok(())).await; Json(json!({ "data": list })).into_response() }
        Err(e) => (StatusCode::BAD_REQUEST, Json(json!({ "error": e }))).into_response(),
    }
}

async fn api_delete_ha(State(state): State<AppState>, headers: HeaderMap, Path(vmid): Path<u32>) -> impl IntoResponse {
    if let Err(e) = require_admin(&state, &headers).await { return e.into_response(); }
    match delete_ha_resource(vmid) {
        Ok(list) => Json(json!({ "data": list })).into_response(),
        Err(e) => (StatusCode::BAD_REQUEST, Json(json!({ "error": e }))).into_response(),
    }
}

async fn api_get_ha_watchdog(State(state): State<AppState>, headers: HeaderMap) -> impl IntoResponse {
    if let Err(e) = require_auth(&state, &headers).await { return e.into_response(); }
    Json(json!({
        "data": get_watchdog_cfg(),
        "device_present": std::path::Path::new("/dev/watchdog").exists(),
    }))
    .into_response()
}

async fn api_save_ha_watchdog(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(req): Json<HaWatchdogConfig>,
) -> impl IntoResponse {
    if let Err(e) = require_admin(&state, &headers).await { return e.into_response(); }
    let res = save_watchdog_cfg(req);
    state.tasks.record_instant("ha-watchdog", "watchdog", &res.as_ref().map(|_| ()).map_err(|e| e.clone())).await;
    match res {
        Ok(saved) => Json(json!({ "data": saved })).into_response(),
        Err(e) => (StatusCode::BAD_REQUEST, Json(json!({ "error": e }))).into_response(),
    }
}

async fn api_list_fw(State(state): State<AppState>, headers: HeaderMap) -> impl IntoResponse {
    if let Err(e) = require_auth(&state, &headers).await { return e.into_response(); }
    Json(json!({ "data": list_rules() })).into_response()
}

fn fw_iface_matches_scope(scope: &str, iface: Option<&str>) -> bool {
    let Some(ifc) = iface.map(str::trim).filter(|s| !s.is_empty()) else {
        return true;
    };
    if let Some(id) = scope.strip_prefix("vm:") {
        return ifc.starts_with(&format!("tap{id}i"));
    }
    if let Some(ct) = scope.strip_prefix("ct:") {
        if ifc.starts_with(&format!("veth{ct}i")) {
            return true;
        }
        if let Ok(cts) = list_containers() {
            if let Some(c) = cts.into_iter().find(|c| c.name == ct) {
                return ifc.starts_with(&format!("veth{}i", c.ctid));
            }
        }
        return false;
    }
    true
}

async fn api_add_fw(State(state): State<AppState>, headers: HeaderMap, Json(req): Json<AddFirewallRuleRequest>) -> impl IntoResponse {
    let sc = req.scope.as_deref().unwrap_or("datacenter").to_string();
    let info = if let Some(id) = sc.strip_prefix("vm:") {
        match require_priv(&state, &headers, &format!("/vms/{id}"), "VM.Config.*").await { Ok(i) => i, Err(e) => return e.into_response() }
    } else if let Some(ct) = sc.strip_prefix("ct:") {
        match require_priv(&state, &headers, &format!("/cts/{ct}"), "VM.Config.*").await { Ok(i) => i, Err(e) => return e.into_response() }
    } else {
        match require_pve_admin(&state, &headers).await { Ok(i) => i, Err(e) => return e.into_response() }
    };
    if !info.is_pve_admin() && !fw_iface_matches_scope(&sc, req.iface.as_deref()) {
        return (StatusCode::FORBIDDEN, Json(json!({ "error": format!("Interface does not belong to {sc}") }))).into_response();
    }
    match add_rule(req) {
        Ok(rules) => { state.tasks.record_instant("firewall-add", &sc, &Ok(())).await; (StatusCode::CREATED, Json(json!({ "data": rules }))).into_response() }
        Err(e) => (StatusCode::BAD_REQUEST, Json(json!({ "error": e }))).into_response(),
    }
}

async fn api_update_fw(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(id): Path<u32>,
    Json(req): Json<UpdateFirewallRuleRequest>,
) -> impl IntoResponse {
    let existing_scope = get_rule_scope(id).unwrap_or_else(|| "datacenter".into());
    let req_scope = req.scope.as_deref().unwrap_or(&existing_scope);
    let info = if let Some(vid) = existing_scope.strip_prefix("vm:") {
        let i = match require_priv(&state, &headers, &format!("/vms/{vid}"), "VM.Config.*").await { Ok(i) => i, Err(e) => return e.into_response() };
        if req_scope != existing_scope && !i.is_pve_admin() {
            return (StatusCode::FORBIDDEN, Json(json!({ "error": format!("ACL denied for firewall rule #{id}") }))).into_response();
        }
        i
    } else if let Some(ct) = existing_scope.strip_prefix("ct:") {
        let i = match require_priv(&state, &headers, &format!("/cts/{ct}"), "VM.Config.*").await { Ok(i) => i, Err(e) => return e.into_response() };
        if req_scope != existing_scope && !i.is_pve_admin() {
            return (StatusCode::FORBIDDEN, Json(json!({ "error": format!("ACL denied for firewall rule #{id}") }))).into_response();
        }
        i
    } else {
        match require_pve_admin(&state, &headers).await { Ok(i) => i, Err(e) => return e.into_response() }
    };
    if !info.is_pve_admin() && !fw_iface_matches_scope(req_scope, req.iface.as_deref()) {
        return (StatusCode::FORBIDDEN, Json(json!({ "error": format!("Interface does not belong to {req_scope}") }))).into_response();
    }
    match update_rule(id, req) {
        Ok(rules) => Json(json!({ "data": rules })).into_response(),
        Err(e) => (StatusCode::BAD_REQUEST, Json(json!({ "error": e }))).into_response(),
    }
}

async fn api_delete_fw(State(state): State<AppState>, headers: HeaderMap, Path(id): Path<u32>) -> impl IntoResponse {
    let existing_scope = get_rule_scope(id).unwrap_or_else(|| "datacenter".into());
    if let Some(vid) = existing_scope.strip_prefix("vm:") {
        if let Err(e) = require_priv(&state, &headers, &format!("/vms/{vid}"), "VM.Config.*").await { return e.into_response(); }
    } else if let Some(ct) = existing_scope.strip_prefix("ct:") {
        if let Err(e) = require_priv(&state, &headers, &format!("/cts/{ct}"), "VM.Config.*").await { return e.into_response(); }
    } else if let Err(e) = require_pve_admin(&state, &headers).await {
        return e.into_response();
    }
    match delete_rule(id) {
        Ok(rules) => Json(json!({ "data": rules })).into_response(),
        Err(e) => (StatusCode::BAD_REQUEST, Json(json!({ "error": e }))).into_response(),
    }
}

async fn api_apply_fw(State(state): State<AppState>, headers: HeaderMap) -> impl IntoResponse {
    if let Err(e) = require_pve_admin(&state, &headers).await { return e.into_response(); }
    let res = apply_nftables();
    state.tasks.record_instant("firewall-apply", "nftables", &res).await;
    match res {
        Ok(()) => Json(json!({ "ok": true })).into_response(),
        Err(e) => (StatusCode::BAD_REQUEST, Json(json!({ "error": e }))).into_response(),
    }
}

#[derive(Deserialize)]
struct GuestFwScopeQuery {
    scope: String,
}

async fn api_get_guest_fw_options(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(q): Query<GuestFwScopeQuery>,
) -> impl IntoResponse {
    if let Err(e) = require_auth(&state, &headers).await { return e.into_response(); }
    Json(json!({ "data": get_guest_fw_options(&q.scope) })).into_response()
}

async fn api_save_guest_fw_options(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(q): Query<GuestFwScopeQuery>,
    Json(req): Json<GuestFwOptions>,
) -> impl IntoResponse {
    let info = if let Some(id) = q.scope.strip_prefix("vm:") {
        match require_priv(&state, &headers, &format!("/vms/{id}"), "VM.Config.*").await { Ok(i) => i, Err(e) => return e.into_response() }
    } else if let Some(ct) = q.scope.strip_prefix("ct:") {
        match require_priv(&state, &headers, &format!("/cts/{ct}"), "VM.Config.*").await { Ok(i) => i, Err(e) => return e.into_response() }
    } else {
        match require_pve_admin(&state, &headers).await { Ok(i) => i, Err(e) => return e.into_response() }
    };
    match save_guest_fw_options(&q.scope, req) {
        Ok(opts) => {
            if info.is_pve_admin() {
                let _ = apply_nftables();
            }
            state.tasks.record_instant("firewall-guest-opts", &q.scope, &Ok(())).await;
            Json(json!({ "data": opts })).into_response()
        }
        Err(e) => (StatusCode::BAD_REQUEST, Json(json!({ "error": e }))).into_response(),
    }
}

async fn api_history(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(q): Query<HistoryQuery>,
) -> impl IntoResponse {
    if let Err(e) = require_auth(&state, &headers).await { return e.into_response(); }
    let range = q.range.as_deref().unwrap_or("hour");
    Json(json!({ "data": load_history_range(range) })).into_response()
}

async fn api_list_network(State(state): State<AppState>, headers: HeaderMap) -> impl IntoResponse {
    if let Err(e) = require_auth(&state, &headers).await { return e.into_response(); }
    Json(json!({ "data": list_interfaces(), "pending_diff": get_network_pending_diff(), "rollback_pending": cero_core::network::network_rollback_status() })).into_response()
}

async fn api_revert_network(State(state): State<AppState>, headers: HeaderMap) -> impl IntoResponse {
    if let Err(e) = require_admin(&state, &headers).await { return e.into_response(); }
    match revert_network_pending() {
        Ok(()) => Json(json!({ "ok": true })).into_response(),
        Err(e) => (StatusCode::BAD_REQUEST, Json(json!({ "error": e }))).into_response(),
    }
}

async fn api_add_bridge(State(state): State<AppState>, headers: HeaderMap, Json(req): Json<CreateBridgeRequest>) -> impl IntoResponse {
    if let Err(e) = require_admin(&state, &headers).await { return e.into_response(); }
    let name = req.name.clone();
    let res = add_bridge(req);
    state.tasks.record_instant("network-bridge", &name, &res).await;
    match res {
        Ok(()) => (StatusCode::CREATED, Json(json!({ "ok": true }))).into_response(),
        Err(e) => (StatusCode::BAD_REQUEST, Json(json!({ "error": e }))).into_response(),
    }
}

#[derive(Deserialize)]
struct ApplyNetworkRequest {
    #[serde(default)]
    rollback_secs: u64,
}

async fn api_apply_network(State(state): State<AppState>, headers: HeaderMap, body: Option<Json<ApplyNetworkRequest>>) -> impl IntoResponse {
    if let Err(e) = require_admin(&state, &headers).await { return e.into_response(); }
    let secs = body.map(|b| b.rollback_secs).unwrap_or(0);
    let res = cero_core::network::apply_network_with_rollback(secs);
    state.tasks.record_instant("network-apply", "ifreload", &res).await;
    match res {
        Ok(()) => Json(json!({ "ok": true, "rollback": cero_core::network::network_rollback_status() })).into_response(),
        Err(e) => (StatusCode::BAD_REQUEST, Json(json!({ "error": e }))).into_response(),
    }
}

async fn api_confirm_network(State(state): State<AppState>, headers: HeaderMap) -> impl IntoResponse {
    if let Err(e) = require_admin(&state, &headers).await { return e.into_response(); }
    match cero_core::network::confirm_network_apply() {
        Ok(()) => Json(json!({ "ok": true, "confirmed": true })).into_response(),
        Err(e) => (StatusCode::BAD_REQUEST, Json(json!({ "error": e }))).into_response(),
    }
}

async fn api_vm_cloudinit(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(id): Path<u32>,
    Json(req): Json<CloudInitConfig>,
) -> impl IntoResponse {
    if let Err(e) = require_priv(&state, &headers, &format!("/vms/{id}"), "VM.Config.*").await {
        return e.into_response();
    }
    let res = generate_cloudinit_iso(id, req);
    let mut live_reloaded = false;
    if let Ok(ref path) = res {
        if let Ok(hmp) = qmp_monitor_command(id, &format!("change cloudinit0 \"{path}\"")).await {
            let low = hmp.to_ascii_lowercase();
            if !low.contains("error") && !low.contains("could not") && !low.contains("not found") && !low.contains("failed") {
                live_reloaded = true;
            }
        }
    }
    state
        .tasks
        .record_instant("vm-cloudinit", &format!("vm/{id}"), &res.as_ref().map(|_| ()).map_err(|e| e.clone()))
        .await;
    match res {
        Ok(path) => Json(json!({ "ok": true, "iso": path, "live_reloaded": live_reloaded })).into_response(),
        Err(e) => (StatusCode::BAD_REQUEST, Json(json!({ "error": e }))).into_response(),
    }
}

async fn api_list_schedules(State(state): State<AppState>, headers: HeaderMap) -> impl IntoResponse {
    if let Err(e) = require_auth(&state, &headers).await { return e.into_response(); }
    Json(json!({ "data": list_schedules() })).into_response()
}

async fn api_add_schedule(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(req): Json<AddScheduleRequest>,
) -> impl IntoResponse {
    if let Err(e) = require_pve_admin(&state, &headers).await { return e.into_response(); }
    match add_schedule(req) {
        Ok(item) => {
            state.tasks.record_instant("backup-schedule-add", &format!("sched/{}", item.id), &Ok(())).await;
            (StatusCode::CREATED, Json(json!({ "data": item }))).into_response()
        }
        Err(e) => (StatusCode::BAD_REQUEST, Json(json!({ "error": e }))).into_response(),
    }
}

async fn api_delete_schedule(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(id): Path<u64>,
) -> impl IntoResponse {
    if let Err(e) = require_pve_admin(&state, &headers).await { return e.into_response(); }
    match delete_schedule(id) {
        Ok(()) => Json(json!({ "ok": true })).into_response(),
        Err(e) => (StatusCode::BAD_REQUEST, Json(json!({ "error": e }))).into_response(),
    }
}

async fn api_run_schedule_now(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(id): Path<u64>,
) -> impl IntoResponse {
    let info = match require_pve_admin(&state, &headers).await { Ok(i) => i, Err(e) => return e.into_response() };
    let tid = state.tasks.start("backup-schedule-run", &format!("sched/{id}")).await;
    match run_schedule_now(id).await {
        Ok(msg) => {
            record_audit(&info.username, "backup-schedule-run", &format!("sched/{id}"), true, &msg);
            state.tasks.finish(&tid, true, msg.clone()).await;
            Json(json!({ "ok": true, "message": msg })).into_response()
        }
        Err(e) => {
            record_audit(&info.username, "backup-schedule-run", &format!("sched/{id}"), false, &e);
            state.tasks.finish(&tid, false, e.clone()).await;
            (StatusCode::BAD_REQUEST, Json(json!({ "error": e }))).into_response()
        }
    }
}

async fn api_list_roles(State(state): State<AppState>, headers: HeaderMap) -> impl IntoResponse {
    if let Err(e) = require_auth(&state, &headers).await { return e.into_response(); }
    Json(json!({ "data": list_roles() })).into_response()
}

async fn api_list_users(State(state): State<AppState>, headers: HeaderMap) -> impl IntoResponse {
    let info = match require_auth(&state, &headers).await { Ok(i) => i, Err(e) => return e.into_response() };
    let users: Vec<_> = if info.is_pve_admin() || info.role == "PVEAuditor" {
        list_users()
    } else {
        list_users().into_iter().filter(|u| u.username == info.username).collect()
    };
    Json(json!({ "data": users })).into_response()
}

async fn api_create_user(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(req): Json<CreateUserRequest>,
) -> impl IntoResponse {
    if let Err(e) = require_admin(&state, &headers).await { return e.into_response(); }
    match create_user(req) {
        Ok((user, totp_secret, recovery_codes)) => {
            state.tasks.record_instant("user-create", &user.username, &Ok(())).await;
            (StatusCode::CREATED, Json(json!({ "data": user, "totp_secret": totp_secret, "recovery_codes": recovery_codes }))).into_response()
        }
        Err(e) => (StatusCode::BAD_REQUEST, Json(json!({ "error": e }))).into_response(),
    }
}

async fn api_update_user(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(username): Path<String>,
    Json(req): Json<UpdateUserRequest>,
) -> impl IntoResponse {
    let info = match require_auth(&state, &headers).await { Ok(i) => i, Err(e) => return e.into_response() };
    let is_self_update = !info.external
        && info.token_id.is_none()
        && info.role != "PVEAuditor"
        && info.username == username
        && req.role.is_none()
        && req.enabled.is_none()
        && req.enable_totp != Some(false);
    if !info.is_admin() && !is_self_update {
        return (StatusCode::FORBIDDEN, Json(json!({ "error": "Administrator role required" }))).into_response();
    }
    let need_cur = req.current_password.is_some()
        || req.sync_linux_pam
        || (!info.is_admin() && (req.password.as_deref().is_some_and(|p| !p.is_empty()) || req.enable_totp.is_some()));
    if need_cur {
        let cur = req.current_password.as_deref().unwrap_or("");
        if cur.is_empty() || !cero_core::auth::verify_local_user_password(&username, cur) {
            return (StatusCode::FORBIDDEN, Json(json!({ "error": "Current password verification required for self-update" }))).into_response();
        }
    }
    let linux_pam_synced = req.sync_linux_pam && req.password.as_deref().is_some_and(|p| !p.is_empty());
    let revoke_target = req.enabled == Some(false) || req.password.as_deref().map(|p| !p.is_empty()).unwrap_or(false) || req.role.is_some();
    match update_user(&username, req) {
        Ok((user, totp_secret, recovery_codes)) => {
            if revoke_target {
                state.auth.revoke_user_sessions(&username).await;
            }
            state.tasks.record_instant("user-update", &user.username, &Ok(())).await;
            Json(json!({ "data": user, "totp_secret": totp_secret, "recovery_codes": recovery_codes, "linux_pam_synced": linux_pam_synced })).into_response()
        }
        Err(e) => (StatusCode::BAD_REQUEST, Json(json!({ "error": e }))).into_response(),
    }
}

async fn api_delete_user(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(username): Path<String>,
) -> impl IntoResponse {
    if let Err(e) = require_admin(&state, &headers).await { return e.into_response(); }
    match delete_user(&username) {
        Ok(()) => {
            state.auth.revoke_user_sessions(&username).await;
            Json(json!({ "ok": true })).into_response()
        }
        Err(e) => (StatusCode::BAD_REQUEST, Json(json!({ "error": e }))).into_response(),
    }
}

async fn api_list_acls(State(state): State<AppState>, headers: HeaderMap) -> impl IntoResponse {
    if let Err(e) = require_auth(&state, &headers).await { return e.into_response(); }
    Json(json!({ "data": list_acls() })).into_response()
}

async fn api_add_acl(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(req): Json<AddAclRequest>,
) -> impl IntoResponse {
    if let Err(e) = require_admin(&state, &headers).await { return e.into_response(); }
    match add_acl(req) {
        Ok(list) => (StatusCode::CREATED, Json(json!({ "data": list }))).into_response(),
        Err(e) => (StatusCode::BAD_REQUEST, Json(json!({ "error": e }))).into_response(),
    }
}

async fn api_delete_acl(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(id): Path<u64>,
) -> impl IntoResponse {
    if let Err(e) = require_admin(&state, &headers).await { return e.into_response(); }
    match delete_acl(id) {
        Ok(list) => Json(json!({ "data": list })).into_response(),
        Err(e) => (StatusCode::BAD_REQUEST, Json(json!({ "error": e }))).into_response(),
    }
}

async fn api_list_tokens(State(state): State<AppState>, headers: HeaderMap) -> impl IntoResponse {
    let info = match require_auth(&state, &headers).await { Ok(i) => i, Err(e) => return e.into_response() };
    let toks: Vec<_> = if info.is_pve_admin() || info.role == "PVEAuditor" {
        list_tokens()
    } else {
        list_tokens().into_iter().filter(|t| t.user == info.username).collect()
    };
    Json(json!({ "data": toks })).into_response()
}

async fn api_create_token(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(req): Json<CreateTokenRequest>,
) -> impl IntoResponse {
    if let Err(e) = require_admin(&state, &headers).await { return e.into_response(); }
    match create_token(req) {
        Ok(tok) => {
            state.tasks.record_instant("token-create", &tok.id, &Ok(())).await;
            (StatusCode::CREATED, Json(json!({ "data": tok }))).into_response()
        }
        Err(e) => (StatusCode::BAD_REQUEST, Json(json!({ "error": e }))).into_response(),
    }
}

async fn api_delete_token(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> impl IntoResponse {
    if let Err(e) = require_admin(&state, &headers).await { return e.into_response(); }
    match delete_token(&id) {
        Ok(()) => Json(json!({ "ok": true })).into_response(),
        Err(e) => (StatusCode::BAD_REQUEST, Json(json!({ "error": e }))).into_response(),
    }
}

async fn api_list_pci(State(state): State<AppState>, headers: HeaderMap) -> impl IntoResponse {
    if let Err(e) = require_auth(&state, &headers).await { return e.into_response(); }
    Json(json!({ "data": list_pci_devices() })).into_response()
}

#[derive(Deserialize)]
struct VfioBindRequest {
    bind: bool,
}

async fn api_set_pci_vfio(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(bdf): Path<String>,
    Json(req): Json<VfioBindRequest>,
) -> impl IntoResponse {
    let info = match require_priv(&state, &headers, "/node", "Sys.Modify").await {
        Ok(i) => i,
        Err(e) => return e.into_response(),
    };
    let res = bind_pci_vfio(&bdf, req.bind);
    record_audit(&info.username, "pci-vfio", &bdf, res.is_ok(), res.as_deref().unwrap_or("failed"));
    match res {
        Ok(msg) => Json(json!({ "ok": true, "message": msg })).into_response(),
        Err(e) => (StatusCode::BAD_REQUEST, Json(json!({ "error": e }))).into_response(),
    }
}

async fn api_list_usb(State(state): State<AppState>, headers: HeaderMap) -> impl IntoResponse {
    if let Err(e) = require_auth(&state, &headers).await { return e.into_response(); }
    Json(json!({ "data": list_usb_devices() })).into_response()
}

async fn api_clone_vm(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(id): Path<u32>,
    Json(req): Json<CloneVmRequest>,
) -> impl IntoResponse {
    if let Err(e) = require_priv(&state, &headers, &format!("/vms/{id}"), "VM.Clone").await {
        return e.into_response();
    }
    let linked = req.linked.unwrap_or(false);
    let local_host = std::fs::read_to_string("/etc/hostname").map(|s| s.trim().to_string()).unwrap_or_else(|_| "cerove".into());
    let remote_target = req.target_node.as_deref().map(str::trim).filter(|s| !s.is_empty() && *s != local_host).map(str::to_string);
    if let Some(ref tgt) = remote_target {
        if linked {
            return (StatusCode::BAD_REQUEST, Json(json!({ "error": "Linked clone requires the same node" }))).into_response();
        }
        let known = load_cluster().map(|c| c.nodes.iter().any(|n| n.name == *tgt)).unwrap_or(false);
        if !known {
            return (StatusCode::BAD_REQUEST, Json(json!({ "error": format!("Target node '{tgt}' not found in cluster") }))).into_response();
        }
    }
    let final_res = if let Some(ref tgt) = remote_target {
        match stream_clone_vm_to_peer(id, &req.name, req.target_id, req.target_storage.as_deref(), tgt).await {
            Ok(Some((vm, msg))) => Ok((vm, Some(tgt.clone()), Some(msg))),
            Err(e) => Err(e),
            Ok(None) => {
                let res = if !linked && read_running_pid(id).is_some() {
                    clone_vm_online_opts(id, &req.name, req.target_id, req.target_storage.as_deref()).await
                } else {
                    let name = req.name.clone();
                    let tid = req.target_id;
                    let tst = req.target_storage.clone();
                    tokio::task::spawn_blocking(move || clone_vm_full_opts(id, &name, tid, linked, tst.as_deref()))
                        .await
                        .unwrap_or_else(|e| Err(format!("vm-clone task panicked: {e}")))
                };
                match res {
                    Ok(vm) => match migrate_vm_to_peer(vm.config.id, tgt, false).await {
                        Ok(mig_msg) => Ok((vm, Some(tgt.clone()), Some(mig_msg))),
                        Err(e) => {
                            let _ = delete_vm(vm.config.id);
                            Err(format!("Cross-node clone transfer to '{tgt}' failed (rolled back local clone): {e}"))
                        }
                    },
                    Err(e) => Err(e),
                }
            }
        }
    } else {
        let res = if !linked && read_running_pid(id).is_some() {
            clone_vm_online_opts(id, &req.name, req.target_id, req.target_storage.as_deref()).await
        } else {
            let name = req.name.clone();
            let tid = req.target_id;
            let tst = req.target_storage.clone();
            tokio::task::spawn_blocking(move || clone_vm_full_opts(id, &name, tid, linked, tst.as_deref()))
                .await
                .unwrap_or_else(|e| Err(format!("vm-clone task panicked: {e}")))
        };
        res.map(|vm| (vm, None, None))
    };
    state
        .tasks
        .record_instant("vm-clone", &format!("vm/{id}"), &final_res.as_ref().map(|_| ()).map_err(|e| e.clone()))
        .await;
    match final_res {
        Ok((vm, tgt, mig_msg)) => {
            let mut body = json!({ "data": vm });
            if let Some(t) = tgt { body["target_node"] = json!(t); }
            if let Some(m) = mig_msg { body["message"] = json!(m); }
            (StatusCode::CREATED, Json(body)).into_response()
        }
        Err(e) => (StatusCode::BAD_REQUEST, Json(json!({ "error": e }))).into_response(),
    }
}

async fn api_template_vm(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(id): Path<u32>,
) -> impl IntoResponse {
    if let Err(e) = require_priv(&state, &headers, &format!("/vms/{id}"), "VM.Config.*").await {
        return e.into_response();
    }
    let res = convert_to_template(id);
    state
        .tasks
        .record_instant("vm-template", &format!("vm/{id}"), &res.as_ref().map(|_| ()).map_err(|e| e.clone()))
        .await;
    match res {
        Ok(cfg) => Json(json!({ "data": cfg })).into_response(),
        Err(e) => (StatusCode::BAD_REQUEST, Json(json!({ "error": e }))).into_response(),
    }
}

async fn api_add_vm_disk(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(id): Path<u32>,
    Json(req): Json<AddDiskRequest>,
) -> impl IntoResponse {
    if let Err(e) = require_priv(&state, &headers, &format!("/vms/{id}"), "VM.Config.*").await {
        return e.into_response();
    }
    let res = add_vm_disk_opts(id, req.size_gb, req.storage.as_deref(), req.bus.as_deref());
    state
        .tasks
        .record_instant("vm-add-disk", &format!("vm/{id}"), &res.as_ref().map(|_| ()).map_err(|e| e.clone()))
        .await;
    match res {
        Ok(cfg) => (StatusCode::CREATED, Json(json!({ "data": cfg }))).into_response(),
        Err(e) => (StatusCode::BAD_REQUEST, Json(json!({ "error": e }))).into_response(),
    }
}

async fn api_remove_vm_disk(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path((id, idx)): Path<(u32, usize)>,
) -> impl IntoResponse {
    if let Err(e) = require_priv(&state, &headers, &format!("/vms/{id}"), "VM.Config.*").await {
        return e.into_response();
    }
    let res = remove_vm_extra_disk(id, idx);
    state
        .tasks
        .record_instant("vm-del-disk", &format!("vm/{id}/disk{}", idx + 1), &res.as_ref().map(|_| ()).map_err(|e| e.clone()))
        .await;
    match res {
        Ok(cfg) => Json(json!({ "data": cfg })).into_response(),
        Err(e) => (StatusCode::BAD_REQUEST, Json(json!({ "error": e }))).into_response(),
    }
}

#[derive(Deserialize)]
struct ChangeCdromReq {
    iso: Option<String>,
}

async fn api_change_vm_cdrom(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(id): Path<u32>,
    Json(req): Json<ChangeCdromReq>,
) -> impl IntoResponse {
    let info = match require_write(&state, &headers).await { Ok(i) => i, Err(e) => return e.into_response() };
    if !can_access_object(&info, &format!("/vms/{id}"), true) {
        return (StatusCode::FORBIDDEN, Json(json!({ "error": format!("ACL denied for /vms/{id}") }))).into_response();
    }
    let res = change_vm_cdrom(id, req.iso).await;
    state
        .tasks
        .record_instant("vm-cdrom", &format!("vm/{id}"), &res.as_ref().map(|_| ()).map_err(|e| e.clone()))
        .await;
    match res {
        Ok(msg) => Json(json!({ "ok": true, "message": msg })).into_response(),
        Err(e) => (StatusCode::BAD_REQUEST, Json(json!({ "error": e }))).into_response(),
    }
}

async fn api_migrate_vm(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(id): Path<u32>,
    Json(req): Json<MigrateVmRequest>,
) -> impl IntoResponse {
    if let Err(e) = require_priv(&state, &headers, &format!("/vms/{id}"), "VM.Migrate").await {
        return e.into_response();
    }
    let res = migrate_vm_to_peer(id, &req.target_node, req.online.unwrap_or(false)).await;
    state
        .tasks
        .record_instant("vm-migrate", &format!("vm/{id}->{}", req.target_node), &res.as_ref().map(|_| ()).map_err(|e| e.clone()))
        .await;
    match res {
        Ok(msg) => Json(json!({ "ok": true, "message": msg })).into_response(),
        Err(e) => (StatusCode::BAD_REQUEST, Json(json!({ "error": e }))).into_response(),
    }
}

async fn api_sync_cluster(State(state): State<AppState>, headers: HeaderMap) -> impl IntoResponse {
    if let Err(e) = require_admin(&state, &headers).await { return e.into_response(); }
    match sync_cluster_configs().await {
        Ok(n) => {
            state.tasks.record_instant("cluster-sync", &format!("{n} peers"), &Ok(())).await;
            Json(json!({ "ok": true, "synced": n })).into_response()
        }
        Err(e) => (StatusCode::BAD_REQUEST, Json(json!({ "error": e }))).into_response(),
    }
}

async fn api_list_pools(State(state): State<AppState>, headers: HeaderMap) -> impl IntoResponse {
    if let Err(e) = require_auth(&state, &headers).await { return e.into_response(); }
    let data = tokio::task::spawn_blocking(list_pools).await.unwrap_or_default();
    Json(json!({ "data": data })).into_response()
}

async fn api_add_pool(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(req): Json<AddPoolRequest>,
) -> impl IntoResponse {
    if let Err(e) = require_admin(&state, &headers).await { return e.into_response(); }
    match add_pool(req) {
        Ok(p) => {
            state.tasks.record_instant("storage-add", &p.id, &Ok(())).await;
            (StatusCode::CREATED, Json(json!({ "data": p }))).into_response()
        }
        Err(e) => (StatusCode::BAD_REQUEST, Json(json!({ "error": e }))).into_response(),
    }
}

async fn api_update_pool(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(id): Path<String>,
    Json(req): Json<UpdatePoolRequest>,
) -> impl IntoResponse {
    if let Err(e) = require_admin(&state, &headers).await { return e.into_response(); }
    match update_pool(&id, req) {
        Ok(p) => {
            state.tasks.record_instant("storage-update", &p.id, &Ok(())).await;
            Json(json!({ "data": p })).into_response()
        }
        Err(e) => (StatusCode::BAD_REQUEST, Json(json!({ "error": e }))).into_response(),
    }
}

async fn api_delete_pool(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> impl IntoResponse {
    if let Err(e) = require_admin(&state, &headers).await { return e.into_response(); }
    match delete_pool(&id) {
        Ok(()) => Json(json!({ "ok": true })).into_response(),
        Err(e) => (StatusCode::BAD_REQUEST, Json(json!({ "error": e }))).into_response(),
    }
}

#[derive(Deserialize)]
struct OrphanPurgeReq {
    uris: Vec<String>,
}

async fn api_list_orphan_volumes(State(state): State<AppState>, headers: HeaderMap) -> impl IntoResponse {
    if let Err(e) = require_admin(&state, &headers).await { return e.into_response(); }
    let list = tokio::task::spawn_blocking(cero_core::storage_pools::find_orphan_volumes).await.unwrap_or_default();
    Json(json!({ "data": list })).into_response()
}

async fn api_purge_orphan_volumes(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(req): Json<OrphanPurgeReq>,
) -> impl IntoResponse {
    let info = match require_admin(&state, &headers).await { Ok(i) => i, Err(e) => return e.into_response() };
    let res = tokio::task::spawn_blocking(move || cero_core::storage_pools::purge_orphan_volumes(&req.uris))
        .await
        .unwrap_or_else(|e| Err(format!("purge task failed: {e}")));
    record_audit(&info.username, "storage-orphan-purge", "storage", res.is_ok(), "");
    match res {
        Ok(deleted) => Json(json!({ "ok": true, "deleted": deleted })).into_response(),
        Err(e) => (StatusCode::BAD_REQUEST, Json(json!({ "error": e }))).into_response(),
    }
}

async fn api_create_zfs_pool(State(state): State<AppState>, headers: HeaderMap, Json(req): Json<ZfsCreateRequest>) -> impl IntoResponse {
    if let Err(e) = require_admin(&state, &headers).await { return e.into_response(); }
    let raid = req.raid_level.as_deref().unwrap_or("single");
    let res = create_zfs_pool_opts(
        &req.name,
        raid,
        &req.devices,
        req.ashift,
        req.compression.as_deref(),
        req.checksum.as_deref(),
    );
    if res.is_ok() && req.add_storage.unwrap_or(true) {
        let _ = add_pool(AddPoolRequest {
            id: req.name.clone(),
            kind: "zfs".into(),
            target: req.name.clone(),
            content: Some("images, rootdir".into()),
            username: None,
            password: None,
        });
    }
    state.tasks.record_instant("zfs-create", &req.name, &res.as_ref().map(|_| ()).map_err(|e| e.clone())).await;
    match res {
        Ok(msg) => (StatusCode::CREATED, Json(json!({ "ok": true, "message": msg }))).into_response(),
        Err(e) => (StatusCode::BAD_REQUEST, Json(json!({ "error": e }))).into_response(),
    }
}

async fn api_list_lvmthin(State(state): State<AppState>, headers: HeaderMap) -> impl IntoResponse {
    if let Err(e) = require_auth(&state, &headers).await { return e.into_response(); }
    Json(json!({ "data": list_lvm_thin() })).into_response()
}

async fn api_create_lvmthin(State(state): State<AppState>, headers: HeaderMap, Json(req): Json<LvmCreateRequest>) -> impl IntoResponse {
    if let Err(e) = require_admin(&state, &headers).await { return e.into_response(); }
    let res = create_lvm_thin(&req.name, &req.device);
    if res.is_ok() && req.add_storage.unwrap_or(true) {
        let _ = add_pool(AddPoolRequest {
            id: req.name.clone(),
            kind: "lvmthin".into(),
            target: format!("{}/thinpool", req.name),
            content: Some("images, rootdir".into()),
            username: None,
            password: None,
        });
    }
    state.tasks.record_instant("lvmthin-create", &req.name, &res.as_ref().map(|_| ()).map_err(|e| e.clone())).await;
    match res {
        Ok(msg) => (StatusCode::CREATED, Json(json!({ "ok": true, "message": msg }))).into_response(),
        Err(e) => (StatusCode::BAD_REQUEST, Json(json!({ "error": e }))).into_response(),
    }
}

async fn api_add_bond(State(state): State<AppState>, headers: HeaderMap, Json(req): Json<CreateBondRequest>) -> impl IntoResponse {
    if let Err(e) = require_admin(&state, &headers).await { return e.into_response(); }
    let name = req.name.clone();
    let res = add_bond(req);
    state.tasks.record_instant("net-bond", &name, &res).await;
    match res {
        Ok(()) => (StatusCode::CREATED, Json(json!({ "ok": true }))).into_response(),
        Err(e) => (StatusCode::BAD_REQUEST, Json(json!({ "error": e }))).into_response(),
    }
}

async fn api_add_vlan(State(state): State<AppState>, headers: HeaderMap, Json(req): Json<CreateVlanRequest>) -> impl IntoResponse {
    if let Err(e) = require_admin(&state, &headers).await { return e.into_response(); }
    let name = req.name.clone();
    let res = add_vlan(req);
    state.tasks.record_instant("net-vlan", &name, &res).await;
    match res {
        Ok(()) => (StatusCode::CREATED, Json(json!({ "ok": true }))).into_response(),
        Err(e) => (StatusCode::BAD_REQUEST, Json(json!({ "error": e }))).into_response(),
    }
}

async fn api_update_interface(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(name): Path<String>,
    Json(req): Json<UpdateInterfaceRequest>,
) -> impl IntoResponse {
    if let Err(e) = require_admin(&state, &headers).await { return e.into_response(); }
    let res = update_interface(&name, req);
    state.tasks.record_instant("net-edit", &name, &res).await;
    match res {
        Ok(()) => Json(json!({ "ok": true })).into_response(),
        Err(e) => (StatusCode::BAD_REQUEST, Json(json!({ "error": e }))).into_response(),
    }
}

async fn api_delete_interface(State(state): State<AppState>, headers: HeaderMap, Path(name): Path<String>) -> impl IntoResponse {
    if let Err(e) = require_admin(&state, &headers).await { return e.into_response(); }
    let res = delete_interface(&name);
    state.tasks.record_instant("net-delete", &name, &res).await;
    match res {
        Ok(()) => Json(json!({ "ok": true })).into_response(),
        Err(e) => (StatusCode::BAD_REQUEST, Json(json!({ "error": e }))).into_response(),
    }
}

async fn api_update_host_sysinfo(State(state): State<AppState>, headers: HeaderMap, Json(req): Json<HostSysUpdateRequest>) -> impl IntoResponse {
    if let Err(e) = require_admin(&state, &headers).await { return e.into_response(); }
    if let Some(dns) = req.dns.as_deref() {
        if let Err(e) = update_host_dns(dns) {
            return (StatusCode::BAD_REQUEST, Json(json!({ "error": e }))).into_response();
        }
    }
    if let Some(hosts) = req.hosts.as_deref() {
        if let Err(e) = update_host_hosts(hosts) {
            return (StatusCode::BAD_REQUEST, Json(json!({ "error": e }))).into_response();
        }
    }
    if let Some(tz) = req.timezone.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
        if let Err(e) = set_host_timezone(tz) {
            return (StatusCode::BAD_REQUEST, Json(json!({ "error": e }))).into_response();
        }
    }
    state.tasks.record_instant("host-sysinfo", "node", &Ok(())).await;
    Json(json!({ "ok": true, "data": get_host_system_info() })).into_response()
}

async fn api_list_fw_aliases(State(state): State<AppState>, headers: HeaderMap) -> impl IntoResponse {
    if let Err(e) = require_auth(&state, &headers).await { return e.into_response(); }
    Json(json!({ "data": list_aliases() })).into_response()
}

async fn api_add_fw_alias(State(state): State<AppState>, headers: HeaderMap, Json(req): Json<FwAliasRequest>) -> impl IntoResponse {
    if let Err(e) = require_admin(&state, &headers).await { return e.into_response(); }
    match add_alias(&req.name, &req.cidr, req.comment.as_deref().unwrap_or("")) {
        Ok(list) => (StatusCode::CREATED, Json(json!({ "data": list }))).into_response(),
        Err(e) => (StatusCode::BAD_REQUEST, Json(json!({ "error": e }))).into_response(),
    }
}

async fn api_del_fw_alias(State(state): State<AppState>, headers: HeaderMap, Path(name): Path<String>) -> impl IntoResponse {
    if let Err(e) = require_admin(&state, &headers).await { return e.into_response(); }
    match delete_alias(&name) {
        Ok(list) => Json(json!({ "data": list })).into_response(),
        Err(e) => (StatusCode::BAD_REQUEST, Json(json!({ "error": e }))).into_response(),
    }
}

async fn api_list_fw_groups(State(state): State<AppState>, headers: HeaderMap) -> impl IntoResponse {
    if let Err(e) = require_auth(&state, &headers).await { return e.into_response(); }
    Json(json!({ "data": list_security_groups() })).into_response()
}

async fn api_add_fw_group(State(state): State<AppState>, headers: HeaderMap, Json(req): Json<FwGroupRequest>) -> impl IntoResponse {
    if let Err(e) = require_admin(&state, &headers).await { return e.into_response(); }
    let rules = req.rules.unwrap_or_default();
    let (proto, ports) = if let Some(first) = rules.first() {
        (first.protocol.clone(), first.ports.clone())
    } else {
        (req.protocol, req.ports)
    };
    match add_security_group_v2(&req.name, &proto, &ports, req.comment.as_deref().unwrap_or(""), rules) {
        Ok(list) => (StatusCode::CREATED, Json(json!({ "data": list }))).into_response(),
        Err(e) => (StatusCode::BAD_REQUEST, Json(json!({ "error": e }))).into_response(),
    }
}

async fn api_del_fw_group(State(state): State<AppState>, headers: HeaderMap, Path(name): Path<String>) -> impl IntoResponse {
    if let Err(e) = require_admin(&state, &headers).await { return e.into_response(); }
    match delete_security_group(&name) {
        Ok(list) => Json(json!({ "data": list })).into_response(),
        Err(e) => (StatusCode::BAD_REQUEST, Json(json!({ "error": e }))).into_response(),
    }
}

async fn api_fw_log(State(state): State<AppState>, headers: HeaderMap) -> impl IntoResponse {
    if let Err(e) = require_auth(&state, &headers).await { return e.into_response(); }
    Json(json!({ "data": read_firewall_log() })).into_response()
}

async fn api_list_rpools(State(state): State<AppState>, headers: HeaderMap) -> impl IntoResponse {
    if let Err(e) = require_auth(&state, &headers).await { return e.into_response(); }
    Json(json!({ "data": list_resource_pools() })).into_response()
}

async fn api_upsert_rpool(State(state): State<AppState>, headers: HeaderMap, Json(req): Json<UpsertResourcePoolRequest>) -> impl IntoResponse {
    if let Err(e) = require_admin(&state, &headers).await { return e.into_response(); }
    match upsert_resource_pool(req) {
        Ok(list) => (StatusCode::CREATED, Json(json!({ "data": list }))).into_response(),
        Err(e) => (StatusCode::BAD_REQUEST, Json(json!({ "error": e }))).into_response(),
    }
}

async fn api_delete_rpool(State(state): State<AppState>, headers: HeaderMap, Path(id): Path<String>) -> impl IntoResponse {
    if let Err(e) = require_admin(&state, &headers).await { return e.into_response(); }
    match delete_resource_pool(&id) {
        Ok(list) => Json(json!({ "data": list })).into_response(),
        Err(e) => (StatusCode::BAD_REQUEST, Json(json!({ "error": e }))).into_response(),
    }
}

async fn api_list_zfs(State(state): State<AppState>, headers: HeaderMap) -> impl IntoResponse {
    if let Err(e) = require_auth(&state, &headers).await { return e.into_response(); }
    Json(json!({ "data": list_zfs_pools(), "snapshots": list_zfs_snapshots() })).into_response()
}

async fn api_zfs_scrub(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(req): Json<ZfsScrubRequest>,
) -> impl IntoResponse {
    if let Err(e) = require_admin(&state, &headers).await { return e.into_response(); }
    let res = zfs_scrub(&req.pool);
    state.tasks.record_instant("zfs-scrub", &req.pool, &res.as_ref().map(|_| ()).map_err(|e| e.clone())).await;
    match res {
        Ok(msg) => Json(json!({ "ok": true, "message": msg })).into_response(),
        Err(e) => (StatusCode::BAD_REQUEST, Json(json!({ "error": e }))).into_response(),
    }
}

async fn api_list_zfs_snaps(State(state): State<AppState>, headers: HeaderMap) -> impl IntoResponse {
    if let Err(e) = require_auth(&state, &headers).await { return e.into_response(); }
    Json(json!({ "data": list_zfs_snapshots() })).into_response()
}

async fn api_create_zfs_snap(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(req): Json<ZfsSnapRequest>,
) -> impl IntoResponse {
    if let Err(e) = require_pve_admin(&state, &headers).await { return e.into_response(); }
    let res = create_zfs_snapshot(&req.dataset, &req.name);
    state.tasks.record_instant("zfs-snap", &req.dataset, &res.as_ref().map(|_| ()).map_err(|e| e.clone())).await;
    match res {
        Ok(msg) => (StatusCode::CREATED, Json(json!({ "ok": true, "message": msg }))).into_response(),
        Err(e) => (StatusCode::BAD_REQUEST, Json(json!({ "error": e }))).into_response(),
    }
}

async fn api_list_lxc_templates(State(state): State<AppState>, headers: HeaderMap, Query(q): Query<StorageQuery>) -> impl IntoResponse {
    if let Err(e) = require_auth(&state, &headers).await { return e.into_response(); }
    if template_catalog_stale() {
        let _ = refresh_template_catalog().await;
    }
    Json(json!({
        "data": list_lxc_templates_in(q.storage.as_deref()),
        "local": list_local_lxc_templates_in(q.storage.as_deref())
    })).into_response()
}

async fn api_update_lxc_templates(State(state): State<AppState>, headers: HeaderMap, Query(q): Query<StorageQuery>) -> impl IntoResponse {
    let info = match require_pve_admin(&state, &headers).await { Ok(i) => i, Err(e) => return e.into_response() };
    let res = refresh_template_catalog().await;
    state
        .tasks
        .record_instant("lxc-template-update", "pveam-catalog", &res.as_ref().map(|_| ()).map_err(|e| e.clone()))
        .await;
    match res {
        Ok(cnt) => {
            record_audit(&info.username, "lxc-template-update", "catalog", true, &format!("{cnt} templates"));
            Json(json!({
                "ok": true,
                "count": cnt,
                "data": list_lxc_templates_in(q.storage.as_deref()),
                "local": list_local_lxc_templates_in(q.storage.as_deref())
            })).into_response()
        }
        Err(e) => (StatusCode::BAD_REQUEST, Json(json!({ "error": e }))).into_response(),
    }
}

async fn api_download_lxc_template_url(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(q): Query<StorageQuery>,
    Json(req): Json<DownloadIsoRequest>,
) -> impl IntoResponse {
    if let Err(e) = require_pve_admin(&state, &headers).await { return e.into_response(); }
    let res = download_lxc_template_url_in(q.storage.as_deref(), &req.url, &req.filename).await;
    state
        .tasks
        .record_instant("lxc-template-url", &req.filename, &res.as_ref().map(|_| ()).map_err(|e| e.clone()))
        .await;
    match res {
        Ok(name) => (StatusCode::CREATED, Json(json!({ "ok": true, "name": name }))).into_response(),
        Err(e) => (StatusCode::BAD_REQUEST, Json(json!({ "error": e }))).into_response(),
    }
}

async fn api_upload_lxc_template(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(q): Query<StorageQuery>,
    mut multipart: Multipart,
) -> impl IntoResponse {
    let info = match require_write(&state, &headers).await { Ok(i) => i, Err(e) => return e.into_response() };
    if !can_access_storage(&info, q.storage.as_deref(), true) {
        return (StatusCode::FORBIDDEN, Json(json!({ "error": format!("ACL denied for /storage/{}", q.storage.as_deref().unwrap_or("local")) }))).into_response();
    }
    let dir = templates_cache_dir_for(q.storage.as_deref());
    let _ = fs::create_dir_all(&dir);
    while let Ok(Some(mut field)) = multipart.next_field().await {
        let Some(fname) = field.file_name().map(String::from) else { continue };
        let Ok(clean) = sanitize_filename(&fname) else {
            return (StatusCode::BAD_REQUEST, Json(json!({ "error": "Invalid template filename" }))).into_response();
        };
        let dest = dir.join(&clean);
        let Ok(mut f) = tokio::fs::File::create(&dest).await else {
            return (StatusCode::INTERNAL_SERVER_ERROR, Json(json!({ "error": "Failed creating file" }))).into_response();
        };
        while let Ok(Some(chunk)) = field.chunk().await {
            if f.write_all(&chunk).await.is_err() {
                let _ = fs::remove_file(&dest);
                return (StatusCode::INTERNAL_SERVER_ERROR, Json(json!({ "error": "Write failed" }))).into_response();
            }
        }
        state.tasks.record_instant("lxc-template-upload", &clean, &Ok(())).await;
        return (StatusCode::CREATED, Json(json!({ "ok": true, "name": clean }))).into_response();
    }
    (StatusCode::BAD_REQUEST, Json(json!({ "error": "No file uploaded" }))).into_response()
}

async fn api_delete_lxc_template(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(q): Query<StorageQuery>,
    Path(name): Path<String>,
) -> impl IntoResponse {
    if let Err(e) = require_pve_admin(&state, &headers).await { return e.into_response(); }
    match delete_lxc_template_in(q.storage.as_deref(), &name) {
        Ok(()) => Json(json!({ "ok": true })).into_response(),
        Err(e) => (StatusCode::BAD_REQUEST, Json(json!({ "error": e }))).into_response(),
    }
}

async fn api_download_lxc_template(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(q): Query<StorageQuery>,
    Json(req): Json<DownloadTemplateRequest>,
) -> impl IntoResponse {
    let info = match require_write(&state, &headers).await { Ok(i) => i, Err(e) => return e.into_response() };
    if !can_access_storage(&info, q.storage.as_deref(), true) {
        return (StatusCode::FORBIDDEN, Json(json!({ "error": format!("ACL denied for /storage/{}", q.storage.as_deref().unwrap_or("local")) }))).into_response();
    }
    let url_opt = req.url.as_deref().map(str::trim).filter(|s| !s.is_empty());
    let fname_opt = req.filename.as_deref().map(str::trim).filter(|s| !s.is_empty());
    let target = if let Some(f) = fname_opt { f.to_string() } else { format!("{}/{}", req.dist, req.release) };
    let tid = state.tasks.start("lxc-template-dl", &target).await;
    let res = if let (Some(u), Some(f)) = (url_opt, fname_opt) {
        download_lxc_template_url_in(q.storage.as_deref(), u, f).await
    } else {
        download_lxc_template_in(q.storage.as_deref(), &req.dist, &req.release).await
    };
    match res {
        Ok(path) => {
            record_audit(&info.username, "lxc-template-dl", &target, true, &path);
            state.tasks.finish(&tid, true, format!("Downloaded {path}")).await;
            Json(json!({ "ok": true, "path": path })).into_response()
        }
        Err(e) => {
            record_audit(&info.username, "lxc-template-dl", &target, false, &e);
            state.tasks.finish(&tid, false, e.clone()).await;
            (StatusCode::BAD_REQUEST, Json(json!({ "error": e }))).into_response()
        }
    }
}

async fn api_pull_oci_template(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(q): Query<StorageQuery>,
    Json(req): Json<PullOciRequest>,
) -> impl IntoResponse {
    let info = match require_pve_admin(&state, &headers).await { Ok(i) => i, Err(e) => return e.into_response() };
    let tid = state.tasks.start("lxc-template-oci", &req.image_ref).await;
    let res = pull_oci_template_in(q.storage.as_deref(), &req.image_ref, req.filename.as_deref()).await;
    match res {
        Ok(name) => {
            record_audit(&info.username, "lxc-template-oci", &req.image_ref, true, &name);
            state.tasks.finish(&tid, true, format!("Pulled {name}")).await;
            (StatusCode::CREATED, Json(json!({ "ok": true, "name": name }))).into_response()
        }
        Err(e) => {
            record_audit(&info.username, "lxc-template-oci", &req.image_ref, false, &e);
            state.tasks.finish(&tid, false, e.clone()).await;
            (StatusCode::BAD_REQUEST, Json(json!({ "error": e }))).into_response()
        }
    }
}

async fn api_list_sdn(State(state): State<AppState>, headers: HeaderMap) -> impl IntoResponse {
    if let Err(e) = require_auth(&state, &headers).await { return e.into_response(); }
    Json(json!({ "data": list_vnets() })).into_response()
}

async fn api_add_sdn(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(req): Json<AddVnetRequest>,
) -> impl IntoResponse {
    if let Err(e) = require_admin(&state, &headers).await { return e.into_response(); }
    match add_vnet(req) {
        Ok(v) => {
            state.tasks.record_instant("sdn-add", &v.name, &Ok(())).await;
            (StatusCode::CREATED, Json(json!({ "data": v }))).into_response()
        }
        Err(e) => (StatusCode::BAD_REQUEST, Json(json!({ "error": e }))).into_response(),
    }
}

async fn api_delete_sdn(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(name): Path<String>,
) -> impl IntoResponse {
    if let Err(e) = require_admin(&state, &headers).await { return e.into_response(); }
    match delete_vnet(&name) {
        Ok(()) => Json(json!({ "ok": true })).into_response(),
        Err(e) => (StatusCode::BAD_REQUEST, Json(json!({ "error": e }))).into_response(),
    }
}

async fn api_apply_sdn(State(state): State<AppState>, headers: HeaderMap) -> impl IntoResponse {
    if let Err(e) = require_admin(&state, &headers).await { return e.into_response(); }
    let res = apply_sdn();
    state.tasks.record_instant("sdn-apply", "vxlan", &res).await;
    match res {
        Ok(()) => Json(json!({ "ok": true })).into_response(),
        Err(e) => (StatusCode::BAD_REQUEST, Json(json!({ "error": e }))).into_response(),
    }
}

async fn api_list_rep(State(state): State<AppState>, headers: HeaderMap) -> impl IntoResponse {
    if let Err(e) = require_auth(&state, &headers).await { return e.into_response(); }
    Json(json!({ "data": list_replication_jobs() })).into_response()
}

async fn api_add_rep(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(req): Json<AddReplicationRequest>,
) -> impl IntoResponse {
    if let Err(e) = require_admin(&state, &headers).await { return e.into_response(); }
    match add_replication_job(req) {
        Ok(j) => {
            state.tasks.record_instant("replication-add", &j.dataset, &Ok(())).await;
            (StatusCode::CREATED, Json(json!({ "data": j }))).into_response()
        }
        Err(e) => (StatusCode::BAD_REQUEST, Json(json!({ "error": e }))).into_response(),
    }
}

async fn api_delete_rep(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(id): Path<u64>,
) -> impl IntoResponse {
    if let Err(e) = require_admin(&state, &headers).await { return e.into_response(); }
    match delete_replication_job(id) {
        Ok(()) => Json(json!({ "ok": true })).into_response(),
        Err(e) => (StatusCode::BAD_REQUEST, Json(json!({ "error": e }))).into_response(),
    }
}

async fn api_prometheus_metrics(State(state): State<AppState>, headers: HeaderMap) -> impl IntoResponse {
    if let Err(e) = require_auth(&state, &headers).await { return e.into_response(); }
    (
        [(header::CONTENT_TYPE, "text/plain; version=0.0.4; charset=utf-8")],
        render_prometheus_metrics(),
    )
        .into_response()
}

async fn api_list_services(State(state): State<AppState>, headers: HeaderMap) -> impl IntoResponse {
    if let Err(e) = require_auth(&state, &headers).await { return e.into_response(); }
    Json(json!({ "data": list_services() })).into_response()
}

async fn api_service_action(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path((unit, action)): Path<(String, String)>,
) -> impl IntoResponse {
    if let Err(e) = require_admin(&state, &headers).await { return e.into_response(); }
    let res = service_action(&unit, &action);
    state.tasks.record_instant(&format!("svc-{action}"), &unit, &res).await;
    match res {
        Ok(()) => Json(json!({ "ok": true })).into_response(),
        Err(e) => (StatusCode::BAD_REQUEST, Json(json!({ "error": e }))).into_response(),
    }
}

async fn api_syslog(State(state): State<AppState>, headers: HeaderMap) -> impl IntoResponse {
    if let Err(e) = require_auth(&state, &headers).await { return e.into_response(); }
    Json(json!({ "data": read_syslog(120) })).into_response()
}

async fn api_list_updates(State(state): State<AppState>, headers: HeaderMap) -> impl IntoResponse {
    if let Err(e) = require_auth(&state, &headers).await { return e.into_response(); }
    let (upgrading, log) = apt_upgrade_status();
    Json(json!({ "data": list_apt_updates(), "upgrading": upgrading, "log": log })).into_response()
}

async fn api_refresh_updates(State(state): State<AppState>, headers: HeaderMap) -> impl IntoResponse {
    if let Err(e) = require_admin(&state, &headers).await { return e.into_response(); }
    match refresh_apt_updates().await {
        Ok(n) => {
            state.tasks.record_instant("apt-update", &format!("{n} upgradable"), &Ok(())).await;
            Json(json!({ "ok": true, "upgradable": n })).into_response()
        }
        Err(e) => (StatusCode::BAD_REQUEST, Json(json!({ "error": e }))).into_response(),
    }
}

async fn api_get_notifications(State(state): State<AppState>, headers: HeaderMap) -> impl IntoResponse {
    if let Err(e) = require_auth(&state, &headers).await { return e.into_response(); }
    let mut cfg = get_notification_config();
    if !cfg.smtp_pass.is_empty() { cfg.smtp_pass = "********".into(); }
    if !cfg.gotify_token.is_empty() { cfg.gotify_token = "********".into(); }
    if !cfg.webhook_url.is_empty() { cfg.webhook_url = "********".into(); }
    Json(json!({ "data": cfg })).into_response()
}

async fn api_save_notifications(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(mut req): Json<NotificationConfig>,
) -> impl IntoResponse {
    if let Err(e) = require_admin(&state, &headers).await { return e.into_response(); }
    let prev = get_notification_config();
    if req.smtp_pass == "********" { req.smtp_pass = prev.smtp_pass; }
    if req.gotify_token == "********" { req.gotify_token = prev.gotify_token; }
    if req.webhook_url == "********" { req.webhook_url = prev.webhook_url; }
    match save_notification_config(req) {
        Ok(cfg) => {
            state.tasks.record_instant("notifications-save", "datacenter", &Ok(())).await;
            Json(json!({ "data": cfg })).into_response()
        }
        Err(e) => (StatusCode::BAD_REQUEST, Json(json!({ "error": e }))).into_response(),
    }
}

async fn api_resize_vm_disk(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(id): Path<u32>,
    Json(req): Json<ResizeVmDiskRequest>,
) -> impl IntoResponse {
    if let Err(e) = require_priv(&state, &headers, &format!("/vms/{id}"), "VM.Config.*").await {
        return e.into_response();
    }
    let res = resize_vm_disk_idx(id, req.size_gb, req.disk_idx.unwrap_or(0));
    state
        .tasks
        .record_instant("vm-disk-resize", &format!("vm/{id} +{}G", req.size_gb), &res.as_ref().map(|_| ()).map_err(|e| e.clone()))
        .await;
    match res {
        Ok(cfg) => Json(json!({ "data": cfg })).into_response(),
        Err(e) => (StatusCode::BAD_REQUEST, Json(json!({ "error": e }))).into_response(),
    }
}

async fn api_upgrade_updates(State(state): State<AppState>, headers: HeaderMap) -> impl IntoResponse {
    if let Err(e) = require_admin(&state, &headers).await { return e.into_response(); }
    let res = upgrade_apt_packages().await;
    state
        .tasks
        .record_instant("apt-upgrade", "node", &res.as_ref().map(|_| ()).map_err(|e| e.clone()))
        .await;
    match res {
        Ok(msg) => Json(json!({ "ok": true, "message": msg })).into_response(),
        Err(e) => (StatusCode::BAD_REQUEST, Json(json!({ "error": e }))).into_response(),
    }
}

async fn api_list_notes(State(state): State<AppState>, headers: HeaderMap) -> impl IntoResponse {
    if let Err(e) = require_auth(&state, &headers).await { return e.into_response(); }
    Json(json!({ "data": list_notes() })).into_response()
}

async fn api_save_note(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(req): Json<SaveNoteRequest>,
) -> impl IntoResponse {
    let info = match require_write(&state, &headers).await { Ok(i) => i, Err(e) => return e.into_response() };
    let stripped_key = req.key.strip_prefix("cero-notes:").unwrap_or(&req.key);
    let allowed = if info.is_pve_admin() {
        true
    } else if let Some(vid) = stripped_key.strip_prefix("vm:") {
        can_access_object(&info, &format!("/vms/{vid}"), true)
    } else if let Some(ct) = stripped_key.strip_prefix("ct:") {
        can_access_object(&info, &format!("/cts/{ct}"), true)
    } else {
        false
    };
    if !allowed {
        return (StatusCode::FORBIDDEN, Json(json!({ "error": format!("ACL denied for note '{}'", req.key) }))).into_response();
    }
    match save_note(&req.key, req.text) {
        Ok(()) => Json(json!({ "ok": true })).into_response(),
        Err(e) => (StatusCode::BAD_REQUEST, Json(json!({ "error": e }))).into_response(),
    }
}

async fn api_ceph_status(State(state): State<AppState>, headers: HeaderMap) -> impl IntoResponse {
    if let Err(e) = require_auth(&state, &headers).await { return e.into_response(); }
    let data = match tokio::task::spawn_blocking(ceph_status).await {
        Ok(d) => d,
        Err(e) => return (StatusCode::INTERNAL_SERVER_ERROR, Json(json!({ "error": e.to_string() }))).into_response(),
    };
    Json(json!({ "data": data })).into_response()
}

async fn api_ceph_install(State(state): State<AppState>, headers: HeaderMap) -> impl IntoResponse {
    if let Err(e) = require_admin(&state, &headers).await { return e.into_response(); }
    let res = install_ceph().await;
    state.tasks.record_instant("ceph-install", "node", &res).await;
    match res {
        Ok(()) => Json(json!({ "ok": true })).into_response(),
        Err(e) => (StatusCode::BAD_REQUEST, Json(json!({ "error": e }))).into_response(),
    }
}

async fn api_ceph_osd(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(req): Json<CephOsdRequest>,
) -> impl IntoResponse {
    if let Err(e) = require_admin(&state, &headers).await { return e.into_response(); }
    let res = create_ceph_osd(&req.device);
    state
        .tasks
        .record_instant("ceph-osd-create", &req.device, &res.as_ref().map(|_| ()).map_err(|e| e.clone()))
        .await;
    match res {
        Ok(msg) => Json(json!({ "ok": true, "message": msg })).into_response(),
        Err(e) => (StatusCode::BAD_REQUEST, Json(json!({ "error": e }))).into_response(),
    }
}

async fn csrf_guard_mw(req: Request<Body>, next: Next) -> Response {
    let method = req.method().as_str();
    let is_mutation = matches!(method, "POST" | "PUT" | "PATCH" | "DELETE");
    let path = req.uri().path();
    let is_login = matches!(path, "/api/v1/auth/login" | "/api/v1/auth/tfa/finish");
    if is_mutation && !is_login {
        let headers = req.headers();
        let has_cookie = headers
            .get(header::COOKIE)
            .and_then(|v| v.to_str().ok())
            .is_some_and(|c| c.contains("CeroSession="));
        let has_api_token = headers.get(header::AUTHORIZATION).is_some()
            || headers.get("x-cero-cluster-token").is_some()
            || headers.get("x-cero-mtls-cn").is_some();
        if has_cookie && !has_api_token {
            let sfs = headers.get("sec-fetch-site").and_then(|v| v.to_str().ok()).unwrap_or("");
            if sfs.eq_ignore_ascii_case("cross-site") {
                return (StatusCode::FORBIDDEN, Json(json!({ "error": "Cross-site request blocked (CSRF)" }))).into_response();
            }
            if let Some(origin) = headers.get(header::ORIGIN).and_then(|v| v.to_str().ok()) {
                let host = headers
                    .get("x-forwarded-host")
                    .or_else(|| headers.get(header::HOST))
                    .and_then(|v| v.to_str().ok())
                    .unwrap_or("");
                let origin_hp = origin
                    .strip_prefix("https://")
                    .or_else(|| origin.strip_prefix("http://"))
                    .and_then(|s| s.split('/').next())
                    .unwrap_or("");
                fn host_only(s: &str) -> &str {
                    if let Some(r) = s.strip_prefix('[') {
                        r.split(']').next().unwrap_or("")
                    } else {
                        s.split(':').next().unwrap_or("")
                    }
                }
                if !host.is_empty() && !host_only(origin_hp).eq_ignore_ascii_case(host_only(host)) {
                    return (StatusCode::FORBIDDEN, Json(json!({ "error": "Origin mismatch (CSRF)" }))).into_response();
                }
            }
        }
    }
    next.run(req).await
}

async fn quorum_write_gate_mw(req: Request<Body>, next: Next) -> Response {
    if is_quorum_gated_mutation(req.method().as_str(), req.uri().path()) {
        let check = tokio::task::spawn_blocking(ensure_cluster_write_quorum)
            .await
            .unwrap_or_else(|e| Err(format!("Quorum gate task failed: {e}")));
        if let Err(msg) = check {
            return (
                StatusCode::SERVICE_UNAVAILABLE,
                Json(json!({ "error": msg, "code": "CLUSTER_NOT_QUORATE", "config_mode": "ro" })),
            )
                .into_response();
        }
    }
    next.run(req).await
}

async fn api_quorum_status(State(state): State<AppState>, headers: HeaderMap) -> impl IntoResponse {
    if let Err(e) = require_auth(&state, &headers).await { return e.into_response(); }
    Json(json!({ "data": quorum_status(), "config": cluster_config_state() })).into_response()
}

#[derive(Deserialize)]
struct FenceReq {
    action: Option<String>,
}

#[derive(Deserialize)]
struct QDeviceReq {
    host: String,
    port: Option<u16>,
    algorithm: Option<String>,
}

fn mask_stonith(mut list: Vec<StonithDevice>) -> Vec<StonithDevice> {
    for d in &mut list {
        if !d.password.is_empty() {
            d.password = "********".into();
        }
    }
    list
}

async fn api_list_stonith(State(state): State<AppState>, headers: HeaderMap) -> impl IntoResponse {
    if let Err(e) = require_admin(&state, &headers).await { return e.into_response(); }
    Json(json!({ "data": mask_stonith(list_stonith_devices()) })).into_response()
}

async fn api_upsert_stonith(State(state): State<AppState>, headers: HeaderMap, Json(dev): Json<StonithDevice>) -> impl IntoResponse {
    let info = match require_admin(&state, &headers).await { Ok(i) => i, Err(e) => return e.into_response() };
    let node = dev.node.clone();
    let res = upsert_stonith_device(dev);
    record_audit(&info.username, "stonith-upsert", &node, res.is_ok(), "");
    match res {
        Ok(list) => Json(json!({ "ok": true, "data": mask_stonith(list) })).into_response(),
        Err(e) => (StatusCode::BAD_REQUEST, Json(json!({ "error": e }))).into_response(),
    }
}

async fn api_delete_stonith(State(state): State<AppState>, headers: HeaderMap, Path(node): Path<String>) -> impl IntoResponse {
    let info = match require_admin(&state, &headers).await { Ok(i) => i, Err(e) => return e.into_response() };
    let res = delete_stonith_device(&node);
    record_audit(&info.username, "stonith-delete", &node, res.is_ok(), "");
    match res {
        Ok(list) => Json(json!({ "ok": true, "data": mask_stonith(list) })).into_response(),
        Err(e) => (StatusCode::BAD_REQUEST, Json(json!({ "error": e }))).into_response(),
    }
}

async fn api_fence_stonith(State(state): State<AppState>, headers: HeaderMap, Path(node): Path<String>, Json(req): Json<FenceReq>) -> impl IntoResponse {
    let info = match require_admin(&state, &headers).await { Ok(i) => i, Err(e) => return e.into_response() };
    let act = req.action.unwrap_or_else(|| "reset".into());
    let res = fence_node(&node, &act).await;
    record_audit(&info.username, "stonith-fence", &node, res.is_ok(), &act);
    match res {
        Ok(msg) => Json(json!({ "ok": true, "message": msg })).into_response(),
        Err(e) => (StatusCode::BAD_REQUEST, Json(json!({ "error": e }))).into_response(),
    }
}

async fn api_get_qdevice(State(state): State<AppState>, headers: HeaderMap) -> impl IntoResponse {
    if let Err(e) = require_admin(&state, &headers).await { return e.into_response(); }
    Json(json!({ "data": qdevice_status() })).into_response()
}

async fn api_set_qdevice(State(state): State<AppState>, headers: HeaderMap, Json(req): Json<QDeviceReq>) -> impl IntoResponse {
    let info = match require_admin(&state, &headers).await { Ok(i) => i, Err(e) => return e.into_response() };
    let res = configure_qdevice(&req.host, req.port.unwrap_or(5403), req.algorithm.as_deref().unwrap_or("ffsplit"));
    record_audit(&info.username, "qdevice-set", &req.host, res.is_ok(), "");
    match res {
        Ok(cfg) => Json(json!({ "ok": true, "data": cfg })).into_response(),
        Err(e) => (StatusCode::BAD_REQUEST, Json(json!({ "error": e }))).into_response(),
    }
}

async fn api_delete_qdevice(State(state): State<AppState>, headers: HeaderMap) -> impl IntoResponse {
    let info = match require_admin(&state, &headers).await { Ok(i) => i, Err(e) => return e.into_response() };
    let res = remove_qdevice();
    record_audit(&info.username, "qdevice-delete", "cluster", res.is_ok(), "");
    match res {
        Ok(()) => Json(json!({ "ok": true })).into_response(),
        Err(e) => (StatusCode::BAD_REQUEST, Json(json!({ "error": e }))).into_response(),
    }
}

async fn api_corosync_init(State(state): State<AppState>, headers: HeaderMap) -> impl IntoResponse {
    if let Err(e) = require_admin(&state, &headers).await { return e.into_response(); }
    let res = init_corosync();
    state
        .tasks
        .record_instant("corosync-init", "cluster", &res.as_ref().map(|_| ()).map_err(|e| e.clone()))
        .await;
    match res {
        Ok(conf) => Json(json!({ "ok": true, "config": conf })).into_response(),
        Err(e) => (StatusCode::BAD_REQUEST, Json(json!({ "error": e }))).into_response(),
    }
}

async fn api_list_realms(State(state): State<AppState>, headers: HeaderMap) -> impl IntoResponse {
    if let Err(e) = require_auth(&state, &headers).await { return e.into_response(); }
    let mut list = list_realms();
    for r in &mut list {
        if !r.client_secret.is_empty() {
            r.client_secret = "********".into();
        }
    }
    Json(json!({ "data": list })).into_response()
}

async fn api_add_realm(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(req): Json<AddRealmRequest>,
) -> impl IntoResponse {
    if let Err(e) = require_admin(&state, &headers).await { return e.into_response(); }
    match add_realm(req) {
        Ok(r) => {
            state.tasks.record_instant("realm-add", &r.name, &Ok(())).await;
            (StatusCode::CREATED, Json(json!({ "data": r }))).into_response()
        }
        Err(e) => (StatusCode::BAD_REQUEST, Json(json!({ "error": e }))).into_response(),
    }
}

async fn api_delete_realm(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(name): Path<String>,
) -> impl IntoResponse {
    if let Err(e) = require_admin(&state, &headers).await { return e.into_response(); }
    match delete_realm(&name) {
        Ok(()) => Json(json!({ "ok": true })).into_response(),
        Err(e) => (StatusCode::BAD_REQUEST, Json(json!({ "error": e }))).into_response(),
    }
}

#[derive(Deserialize, Default)]
struct RealmSyncRequest {
    #[serde(default)]
    dry_run: bool,
    bind_dn: Option<String>,
    bind_password: Option<String>,
}

async fn api_sync_realm(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(name): Path<String>,
    body: Option<Json<RealmSyncRequest>>,
) -> impl IntoResponse {
    let info = match require_admin(&state, &headers).await { Ok(i) => i, Err(e) => return e.into_response() };
    let req = body.map(|Json(b)| b).unwrap_or_default();
    let res = sync_realm(
        &name,
        req.dry_run,
        req.bind_dn.as_deref(),
        req.bind_password.as_deref(),
    );
    state.tasks.record_instant("realm-sync", &name, &res.as_ref().map(|_| ()).map_err(|e| e.clone())).await;
    match res {
        Ok(data) => {
            record_audit(&info.username, "realm-sync", &name, true, &format!("found={} added={} dry_run={}", data.users_found, data.users_added, data.dry_run));
            Json(json!({ "data": data })).into_response()
        }
        Err(e) => {
            record_audit(&info.username, "realm-sync", &name, false, &e);
            (StatusCode::BAD_REQUEST, Json(json!({ "error": e }))).into_response()
        }
    }
}

async fn api_get_acme(State(state): State<AppState>, headers: HeaderMap) -> impl IntoResponse {
    if let Err(e) = require_auth(&state, &headers).await { return e.into_response(); }
    let mut cfg = get_acme_config();
    if !cfg.dns_api_token.is_empty() {
        cfg.dns_api_token = "********".into();
    }
    Json(json!({ "data": cfg })).into_response()
}

async fn api_save_acme(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(mut req): Json<AcmeConfig>,
) -> impl IntoResponse {
    if let Err(e) = require_admin(&state, &headers).await { return e.into_response(); }
    if req.dns_api_token == "********" {
        req.dns_api_token = get_acme_config().dns_api_token;
    }
    match save_acme_config(req) {
        Ok(c) => Json(json!({ "data": c })).into_response(),
        Err(e) => (StatusCode::BAD_REQUEST, Json(json!({ "error": e }))).into_response(),
    }
}

async fn api_renew_acme(State(state): State<AppState>, headers: HeaderMap) -> impl IntoResponse {
    if let Err(e) = require_admin(&state, &headers).await { return e.into_response(); }
    let res = renew_acme_cert().await;
    state
        .tasks
        .record_instant("acme-renew", "tls", &res.as_ref().map(|_| ()).map_err(|e| e.clone()))
        .await;
    match res {
        Ok(msg) => Json(json!({ "ok": true, "message": msg })).into_response(),
        Err(e) => (StatusCode::BAD_REQUEST, Json(json!({ "error": e }))).into_response(),
    }
}

async fn api_backup_ct(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(name): Path<String>,
    Query(q): Query<BackupOptsQuery>,
) -> impl IntoResponse {
    let info = match require_priv(&state, &headers, &format!("/cts/{name}"), "VM.Backup").await {
        Ok(i) => i,
        Err(e) => return e.into_response(),
    };
    if !can_access_storage(&info, q.storage.as_deref(), true) {
        return (StatusCode::FORBIDDEN, Json(json!({ "error": format!("ACL denied for /storage/{}", q.storage.as_deref().unwrap_or("local")) }))).into_response();
    }
    let comp = q.compression.unwrap_or_else(|| "zstd".into());
    let mode = q.mode.unwrap_or_else(|| "snapshot".into());
    let was_running = mode == "stop"
        && list_containers()
            .unwrap_or_default()
            .iter()
            .any(|c| c.name == name && c.state == "running");
    if was_running {
        let _ = container_action(&name, "stop");
    }
    let res = create_ct_backup_opts(&name, q.storage.as_deref(), &comp, &mode).await;
    if was_running {
        let _ = container_action(&name, "start");
    }
    state
        .tasks
        .record_instant("ct-backup", &format!("ct/{name} ({mode})"), &res.as_ref().map(|_| ()).map_err(|e| e.clone()))
        .await;
    match res {
        Ok(archive) => (StatusCode::CREATED, Json(json!({ "archive": archive }))).into_response(),
        Err(e) => (StatusCode::BAD_REQUEST, Json(json!({ "error": e }))).into_response(),
    }
}

async fn api_list_ct_snaps(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(name): Path<String>,
) -> impl IntoResponse {
    if let Err(e) = require_priv(&state, &headers, &format!("/cts/{name}"), "VM.Audit").await { return e.into_response(); }
    Json(json!({ "data": list_ct_snapshots(&name) })).into_response()
}

#[derive(Deserialize)]
struct CreateCtSnapReq {
    name: Option<String>,
}

async fn api_create_ct_snap(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(name): Path<String>,
    body: Option<Json<CreateCtSnapReq>>,
) -> impl IntoResponse {
    if let Err(e) = require_priv(&state, &headers, &format!("/cts/{name}"), "VM.Snapshot").await {
        return e.into_response();
    }
    let snap_name = body.and_then(|Json(b)| b.name);
    let name_c = name.clone();
    let res = tokio::task::spawn_blocking(move || create_ct_snapshot_named(&name_c, snap_name.as_deref()))
        .await
        .unwrap_or_else(|e| Err(format!("ct-snapshot panicked: {e}")));
    state.tasks.record_instant("ct-snapshot", &format!("ct/{name}"), &res).await;
    match res {
        Ok(()) => (StatusCode::CREATED, Json(json!({ "ok": true }))).into_response(),
        Err(e) => (StatusCode::BAD_REQUEST, Json(json!({ "error": e }))).into_response(),
    }
}

async fn api_delete_ct_snap(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path((name, snap)): Path<(String, String)>,
) -> impl IntoResponse {
    if let Err(e) = require_priv(&state, &headers, &format!("/cts/{name}"), "VM.Snapshot").await {
        return e.into_response();
    }
    match delete_ct_snapshot(&name, &snap) {
        Ok(()) => Json(json!({ "ok": true })).into_response(),
        Err(e) => (StatusCode::BAD_REQUEST, Json(json!({ "error": e }))).into_response(),
    }
}

async fn api_rollback_ct_snap(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path((name, snap)): Path<(String, String)>,
) -> impl IntoResponse {
    if let Err(e) = require_priv(&state, &headers, &format!("/cts/{name}"), "VM.Snapshot").await {
        return e.into_response();
    }
    let name_c = name.clone();
    let snap_c = snap.clone();
    let res = tokio::task::spawn_blocking(move || rollback_ct_snapshot(&name_c, &snap_c))
        .await
        .unwrap_or_else(|e| Err(format!("ct-rollback panicked: {e}")));
    state
        .tasks
        .record_instant("ct-rollback", &format!("ct/{name}@{snap}"), &res.as_ref().map(|_| ()).map_err(|e| e.clone()))
        .await;
    match res {
        Ok(msg) => Json(json!({ "ok": true, "message": msg })).into_response(),
        Err(e) => (StatusCode::BAD_REQUEST, Json(json!({ "error": e }))).into_response(),
    }
}

async fn api_host_system_info(State(state): State<AppState>, headers: HeaderMap) -> impl IntoResponse {
    if let Err(e) = require_auth(&state, &headers).await { return e.into_response(); }
    Json(json!({ "data": get_host_system_info() })).into_response()
}

async fn api_node_power(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(action): Path<String>,
) -> impl IntoResponse {
    if let Err(e) = require_admin(&state, &headers).await { return e.into_response(); }
    let res = node_power_action(&action);
    state.tasks.record_instant(&format!("node-{action}"), "host", &res).await;
    match res {
        Ok(()) => Json(json!({ "ok": true })).into_response(),
        Err(e) => (StatusCode::BAD_REQUEST, Json(json!({ "error": e }))).into_response(),
    }
}

async fn api_import_vm_disk(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(id): Path<u32>,
    Json(req): Json<ImportDiskRequest>,
) -> impl IntoResponse {
    if let Err(e) = require_pve_admin(&state, &headers).await { return e.into_response(); }
    let res = import_vm_disk(id, &req.source_path);
    state
        .tasks
        .record_instant("vm-import-disk", &format!("vm/{id}"), &res.as_ref().map(|_| ()).map_err(|e| e.clone()))
        .await;
    match res {
        Ok(cfg) => Json(json!({ "data": cfg })).into_response(),
        Err(e) => (StatusCode::BAD_REQUEST, Json(json!({ "error": e }))).into_response(),
    }
}

async fn api_disks_detailed(State(state): State<AppState>, headers: HeaderMap) -> impl IntoResponse {
    if let Err(e) = require_auth(&state, &headers).await { return e.into_response(); }
    Json(json!({ "data": list_disks_detailed() })).into_response()
}

async fn api_disk_detail(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(q): Query<DiskDetailQuery>,
) -> impl IntoResponse {
    if let Err(e) = require_auth(&state, &headers).await { return e.into_response(); }
    match get_disk_detail(&q.device) {
        Ok(detail) => Json(json!({ "data": detail })).into_response(),
        Err(e) => (StatusCode::BAD_REQUEST, Json(json!({ "error": e }))).into_response(),
    }
}

async fn api_disk_mount(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(req): Json<MountDiskRequest>,
) -> impl IntoResponse {
    if let Err(e) = require_admin(&state, &headers).await { return e.into_response(); }
    let res = mount_physical_disk(&req.device, &req.label, req.register_pool.unwrap_or(true));
    state
        .tasks
        .record_instant("disk-mount", &req.device, &res.as_ref().map(|_| ()).map_err(|e| e.clone()))
        .await;
    match res {
        Ok(pool) => (StatusCode::CREATED, Json(json!({ "ok": true, "pool": pool }))).into_response(),
        Err(e) => (StatusCode::BAD_REQUEST, Json(json!({ "error": e }))).into_response(),
    }
}

async fn api_disk_format(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(req): Json<FormatDiskRequest>,
) -> impl IntoResponse {
    if let Err(e) = require_admin(&state, &headers).await { return e.into_response(); }
    let res = format_physical_disk(&req.device, &req.fstype);
    state
        .tasks
        .record_instant("disk-format", &format!("{} ({})", req.device, req.fstype), &res.as_ref().map(|_| ()).map_err(|e| e.clone()))
        .await;
    match res {
        Ok(msg) => Json(json!({ "ok": true, "message": msg })).into_response(),
        Err(e) => (StatusCode::BAD_REQUEST, Json(json!({ "error": e }))).into_response(),
    }
}

async fn api_disk_spindown(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(req): Json<SpindownRequest>,
) -> impl IntoResponse {
    if let Err(e) = require_admin(&state, &headers).await { return e.into_response(); }
    match set_disk_spindown(&req.device, req.timeout_mins) {
        Ok(msg) => Json(json!({ "ok": true, "message": msg })).into_response(),
        Err(e) => (StatusCode::BAD_REQUEST, Json(json!({ "error": e }))).into_response(),
    }
}

async fn api_disk_sleep(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(req): Json<DeviceRequest>,
) -> impl IntoResponse {
    if let Err(e) = require_admin(&state, &headers).await { return e.into_response(); }
    match sleep_disk_now(&req.device) {
        Ok(msg) => Json(json!({ "ok": true, "message": msg })).into_response(),
        Err(e) => (StatusCode::BAD_REQUEST, Json(json!({ "error": e }))).into_response(),
    }
}

async fn api_disk_wipe(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(req): Json<DeviceRequest>,
) -> impl IntoResponse {
    let info = match require_admin(&state, &headers).await { Ok(i) => i, Err(e) => return e.into_response() };
    let res = wipe_physical_disk(&req.device);
    record_audit(&info.username, "disk-wipe", &req.device, res.is_ok(), res.as_deref().unwrap_or_else(|e| e));
    state
        .tasks
        .record_instant("disk-wipe", &req.device, &res.as_ref().map(|_| ()).map_err(|e| e.clone()))
        .await;
    match res {
        Ok(msg) => Json(json!({ "ok": true, "message": msg })).into_response(),
        Err(e) => (StatusCode::BAD_REQUEST, Json(json!({ "error": e }))).into_response(),
    }
}

async fn api_disk_init_gpt(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(req): Json<DeviceRequest>,
) -> impl IntoResponse {
    let info = match require_admin(&state, &headers).await { Ok(i) => i, Err(e) => return e.into_response() };
    let res = init_gpt_disk(&req.device);
    record_audit(&info.username, "disk-init-gpt", &req.device, res.is_ok(), res.as_deref().unwrap_or_else(|e| e));
    state
        .tasks
        .record_instant("disk-init-gpt", &req.device, &res.as_ref().map(|_| ()).map_err(|e| e.clone()))
        .await;
    match res {
        Ok(msg) => Json(json!({ "ok": true, "message": msg })).into_response(),
        Err(e) => (StatusCode::BAD_REQUEST, Json(json!({ "error": e }))).into_response(),
    }
}

async fn api_list_raid(State(state): State<AppState>, headers: HeaderMap) -> impl IntoResponse {
    if let Err(e) = require_auth(&state, &headers).await { return e.into_response(); }
    Json(json!({ "data": list_raid_arrays() })).into_response()
}

async fn api_create_raid(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(req): Json<CreateRaidRequest>,
) -> impl IntoResponse {
    if let Err(e) = require_admin(&state, &headers).await { return e.into_response(); }
    let label = format!("{}/{}", req.engine, req.name);
    let res = create_raid_array(req);
    state
        .tasks
        .record_instant("raid-create", &label, &res.as_ref().map(|_| ()).map_err(|e| e.clone()))
        .await;
    match res {
        Ok(msg) => (StatusCode::CREATED, Json(json!({ "ok": true, "message": msg }))).into_response(),
        Err(e) => (StatusCode::BAD_REQUEST, Json(json!({ "error": e }))).into_response(),
    }
}

async fn api_scan_raid(State(state): State<AppState>, headers: HeaderMap) -> impl IntoResponse {
    if let Err(e) = require_admin(&state, &headers).await { return e.into_response(); }
    let res = scan_and_import_raid();
    state
        .tasks
        .record_instant("raid-scan", "host", &res.as_ref().map(|_| ()).map_err(|e| e.clone()))
        .await;
    match res {
        Ok(msg) => Json(json!({ "ok": true, "message": msg })).into_response(),
        Err(e) => (StatusCode::BAD_REQUEST, Json(json!({ "error": e }))).into_response(),
    }
}

async fn api_smb_status(State(state): State<AppState>, headers: HeaderMap) -> impl IntoResponse {
    if let Err(e) = require_auth(&state, &headers).await { return e.into_response(); }
    Json(json!({ "data": smb_status() })).into_response()
}

async fn api_smb_install(State(state): State<AppState>, headers: HeaderMap) -> impl IntoResponse {
    if let Err(e) = require_admin(&state, &headers).await { return e.into_response(); }
    let res = install_samba().await;
    state.tasks.record_instant("smb-install", "samba", &res).await;
    match res {
        Ok(()) => Json(json!({ "ok": true })).into_response(),
        Err(e) => (StatusCode::BAD_REQUEST, Json(json!({ "error": e }))).into_response(),
    }
}

async fn api_smb_add_share(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(req): Json<AddShareRequest>,
) -> impl IntoResponse {
    if let Err(e) = require_admin(&state, &headers).await { return e.into_response(); }
    let name = req.name.clone();
    let res = add_share(req);
    state
        .tasks
        .record_instant("smb-share-add", &name, &res.as_ref().map(|_| ()).map_err(|e| e.clone()))
        .await;
    match res {
        Ok(s) => (StatusCode::CREATED, Json(json!({ "data": s }))).into_response(),
        Err(e) => (StatusCode::BAD_REQUEST, Json(json!({ "error": e }))).into_response(),
    }
}

async fn api_smb_update_share(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(name): Path<String>,
    Json(req): Json<UpdateShareRequest>,
) -> impl IntoResponse {
    if let Err(e) = require_admin(&state, &headers).await { return e.into_response(); }
    let res = update_share(&name, req);
    state
        .tasks
        .record_instant("smb-share-update", &name, &res.as_ref().map(|_| ()).map_err(|e| e.clone()))
        .await;
    match res {
        Ok(s) => Json(json!({ "data": s })).into_response(),
        Err(e) if e.contains("not found") => (StatusCode::NOT_FOUND, Json(json!({ "error": e }))).into_response(),
        Err(e) => (StatusCode::BAD_REQUEST, Json(json!({ "error": e }))).into_response(),
    }
}

async fn api_smb_del_share(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(name): Path<String>,
) -> impl IntoResponse {
    if let Err(e) = require_admin(&state, &headers).await { return e.into_response(); }
    match delete_share(&name) {
        Ok(()) => Json(json!({ "ok": true })).into_response(),
        Err(e) if e.contains("not found") => (StatusCode::NOT_FOUND, Json(json!({ "error": e }))).into_response(),
        Err(e) => (StatusCode::BAD_REQUEST, Json(json!({ "error": e }))).into_response(),
    }
}

async fn api_smb_set_user(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(req): Json<SetSmbUserRequest>,
) -> impl IntoResponse {
    if let Err(e) = require_admin(&state, &headers).await { return e.into_response(); }
    let res = set_smb_user(&req.username, &req.password);
    state.tasks.record_instant("smb-user-set", &req.username, &res).await;
    match res {
        Ok(()) => (StatusCode::CREATED, Json(json!({ "ok": true }))).into_response(),
        Err(e) => (StatusCode::BAD_REQUEST, Json(json!({ "error": e }))).into_response(),
    }
}

async fn api_smb_del_user(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(username): Path<String>,
) -> impl IntoResponse {
    if let Err(e) = require_admin(&state, &headers).await { return e.into_response(); }
    match delete_smb_user(&username) {
        Ok(()) => Json(json!({ "ok": true })).into_response(),
        Err(e) if e.contains("not found") => (StatusCode::NOT_FOUND, Json(json!({ "error": e }))).into_response(),
        Err(e) => (StatusCode::BAD_REQUEST, Json(json!({ "error": e }))).into_response(),
    }
}

#[derive(Deserialize)]
struct FilesPathQuery {
    path: String,
    #[serde(default)]
    inline: Option<u8>,
}

#[derive(Deserialize)]
struct FilesSearchQuery {
    root: String,
    q: String,
}

#[derive(Deserialize)]
struct FilesRootQuery {
    root: String,
}

#[derive(Deserialize)]
struct FilesDirQuery {
    dir: String,
}

#[derive(Deserialize)]
struct FilesMkdirReq {
    path: String,
}

#[derive(Deserialize)]
struct FilesRenameReq {
    path: String,
    new_name: String,
}

#[derive(Deserialize)]
struct FilesDeleteReq {
    path: String,
    #[serde(default)]
    permanent: bool,
}

#[derive(Deserialize)]
struct FilesRestoreReq {
    root: String,
    id: String,
}

async fn api_files_volumes(State(state): State<AppState>, headers: HeaderMap) -> impl IntoResponse {
    if let Err(e) = require_admin(&state, &headers).await { return e.into_response(); }
    match tokio::task::spawn_blocking(list_file_volumes).await {
        Ok(vols) => Json(json!({ "data": vols })).into_response(),
        Err(e) => (StatusCode::INTERNAL_SERVER_ERROR, Json(json!({ "error": e.to_string() }))).into_response(),
    }
}

async fn api_files_list(State(state): State<AppState>, headers: HeaderMap, Query(q): Query<FilesPathQuery>) -> impl IntoResponse {
    if let Err(e) = require_admin(&state, &headers).await { return e.into_response(); }
    let p = q.path;
    match tokio::task::spawn_blocking(move || list_dir_entries(&p)).await {
        Ok(Ok(entries)) => Json(json!({ "data": entries })).into_response(),
        Ok(Err(e)) if e.contains("not found") => (StatusCode::NOT_FOUND, Json(json!({ "error": e }))).into_response(),
        Ok(Err(e)) => (StatusCode::BAD_REQUEST, Json(json!({ "error": e }))).into_response(),
        Err(e) => (StatusCode::INTERNAL_SERVER_ERROR, Json(json!({ "error": e.to_string() }))).into_response(),
    }
}

async fn api_files_search(State(state): State<AppState>, headers: HeaderMap, Query(q): Query<FilesSearchQuery>) -> impl IntoResponse {
    if let Err(e) = require_admin(&state, &headers).await { return e.into_response(); }
    match tokio::task::spawn_blocking(move || search_files(&q.root, &q.q)).await {
        Ok(Ok(entries)) => Json(json!({ "data": entries })).into_response(),
        Ok(Err(e)) => (StatusCode::BAD_REQUEST, Json(json!({ "error": e }))).into_response(),
        Err(e) => (StatusCode::INTERNAL_SERVER_ERROR, Json(json!({ "error": e.to_string() }))).into_response(),
    }
}

async fn api_files_mkdir(State(state): State<AppState>, headers: HeaderMap, Json(req): Json<FilesMkdirReq>) -> impl IntoResponse {
    let info = match require_admin(&state, &headers).await { Ok(i) => i, Err(e) => return e.into_response() };
    let res = create_nas_dir(&req.path);
    record_audit(&info.username, "nas-mkdir", &req.path, res.is_ok(), "");
    match res {
        Ok(p) => (StatusCode::CREATED, Json(json!({ "ok": true, "path": p }))).into_response(),
        Err(e) => (StatusCode::BAD_REQUEST, Json(json!({ "error": e }))).into_response(),
    }
}

#[derive(Deserialize)]
struct FilesMoveReq {
    path: String,
    dest_dir: String,
}

async fn api_files_move(State(state): State<AppState>, headers: HeaderMap, Json(req): Json<FilesMoveReq>) -> impl IntoResponse {
    let info = match require_admin(&state, &headers).await { Ok(i) => i, Err(e) => return e.into_response() };
    let res = move_nas_entry(&req.path, &req.dest_dir);
    record_audit(&info.username, "nas-move", &req.path, res.is_ok(), &req.dest_dir);
    match res {
        Ok(p) => Json(json!({ "ok": true, "path": p })).into_response(),
        Err(e) => (StatusCode::BAD_REQUEST, Json(json!({ "error": e }))).into_response(),
    }
}

#[derive(Deserialize)]
struct FilesCopyReq {
    path: String,
    #[serde(default)]
    dest_dir: Option<String>,
}

async fn api_files_copy(State(state): State<AppState>, headers: HeaderMap, Json(req): Json<FilesCopyReq>) -> impl IntoResponse {
    let info = match require_admin(&state, &headers).await { Ok(i) => i, Err(e) => return e.into_response() };
    let dst_lbl = req.dest_dir.as_deref().unwrap_or("");
    let res = copy_nas_entry(&req.path, req.dest_dir.as_deref());
    record_audit(&info.username, "nas-copy", &req.path, res.is_ok(), dst_lbl);
    match res {
        Ok(p) => (StatusCode::CREATED, Json(json!({ "ok": true, "path": p }))).into_response(),
        Err(e) => (StatusCode::BAD_REQUEST, Json(json!({ "error": e }))).into_response(),
    }
}

async fn api_files_rename(State(state): State<AppState>, headers: HeaderMap, Json(req): Json<FilesRenameReq>) -> impl IntoResponse {
    let info = match require_admin(&state, &headers).await { Ok(i) => i, Err(e) => return e.into_response() };
    let res = rename_nas_entry(&req.path, &req.new_name);
    record_audit(&info.username, "nas-rename", &req.path, res.is_ok(), &req.new_name);
    match res {
        Ok(p) => Json(json!({ "ok": true, "path": p })).into_response(),
        Err(e) => (StatusCode::BAD_REQUEST, Json(json!({ "error": e }))).into_response(),
    }
}

async fn api_files_delete(State(state): State<AppState>, headers: HeaderMap, Json(req): Json<FilesDeleteReq>) -> impl IntoResponse {
    let info = match require_admin(&state, &headers).await { Ok(i) => i, Err(e) => return e.into_response() };
    let res = delete_nas_entry(&req.path, req.permanent);
    record_audit(&info.username, if req.permanent { "nas-delete" } else { "nas-trash" }, &req.path, res.is_ok(), "");
    match res {
        Ok(()) => Json(json!({ "ok": true })).into_response(),
        Err(e) => (StatusCode::BAD_REQUEST, Json(json!({ "error": e }))).into_response(),
    }
}

async fn api_files_trash_list(State(state): State<AppState>, headers: HeaderMap, Query(q): Query<FilesRootQuery>) -> impl IntoResponse {
    if let Err(e) = require_admin(&state, &headers).await { return e.into_response(); }
    match tokio::task::spawn_blocking(move || list_trash(&q.root)).await {
        Ok(Ok(items)) => Json(json!({ "data": items })).into_response(),
        Ok(Err(e)) => (StatusCode::BAD_REQUEST, Json(json!({ "error": e }))).into_response(),
        Err(e) => (StatusCode::INTERNAL_SERVER_ERROR, Json(json!({ "error": e.to_string() }))).into_response(),
    }
}

async fn api_files_trash_restore(State(state): State<AppState>, headers: HeaderMap, Json(req): Json<FilesRestoreReq>) -> impl IntoResponse {
    let info = match require_admin(&state, &headers).await { Ok(i) => i, Err(e) => return e.into_response() };
    let res = restore_trash_item(&req.root, &req.id);
    record_audit(&info.username, "nas-trash-restore", &req.id, res.is_ok(), "");
    match res {
        Ok(p) => Json(json!({ "ok": true, "path": p })).into_response(),
        Err(e) => (StatusCode::BAD_REQUEST, Json(json!({ "error": e }))).into_response(),
    }
}

async fn api_files_trash_empty(State(state): State<AppState>, headers: HeaderMap, Json(req): Json<FilesRootQuery>) -> impl IntoResponse {
    let info = match require_admin(&state, &headers).await { Ok(i) => i, Err(e) => return e.into_response() };
    let res = empty_trash(&req.root);
    record_audit(&info.username, "nas-trash-empty", &req.root, res.is_ok(), "");
    match res {
        Ok(()) => Json(json!({ "ok": true })).into_response(),
        Err(e) => (StatusCode::BAD_REQUEST, Json(json!({ "error": e }))).into_response(),
    }
}

async fn api_files_upload(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(q): Query<FilesDirQuery>,
    mut multipart: Multipart,
) -> impl IntoResponse {
    let info = match require_admin(&state, &headers).await { Ok(i) => i, Err(e) => return e.into_response() };
    let (dir, _) = match resolve_jailed_existing(&q.dir) {
        Ok(v) if v.0.is_dir() => v,
        Ok(_) => return (StatusCode::BAD_REQUEST, Json(json!({ "error": "Destination is not a directory" }))).into_response(),
        Err(e) => return (StatusCode::BAD_REQUEST, Json(json!({ "error": e }))).into_response(),
    };
    let mut uploaded = Vec::new();
    while let Ok(Some(mut field)) = multipart.next_field().await {
        let Some(raw_name) = field.file_name().map(|s| s.to_string()) else {
            continue;
        };
        let clean = match sanitize_nas_filename(&raw_name) {
            Ok(n) => n,
            Err(e) => return (StatusCode::BAD_REQUEST, Json(json!({ "error": e }))).into_response(),
        };
        let dest = dir.join(&clean);
        let ts = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_nanos()).unwrap_or(0);
        let tmp = dir.join(format!(".cero-up-{ts}-{clean}.tmp"));
        let mut file = match tokio::fs::File::create(&tmp).await {
            Ok(f) => f,
            Err(e) => return (StatusCode::INTERNAL_SERVER_ERROR, Json(json!({ "error": e.to_string() }))).into_response(),
        };
        while let Ok(Some(chunk)) = field.chunk().await {
            if let Err(e) = file.write_all(&chunk).await {
                let _ = tokio::fs::remove_file(&tmp).await;
                return (StatusCode::INTERNAL_SERVER_ERROR, Json(json!({ "error": e.to_string() }))).into_response();
            }
        }
        if let Err(e) = file.flush().await {
            let _ = tokio::fs::remove_file(&tmp).await;
            return (StatusCode::INTERNAL_SERVER_ERROR, Json(json!({ "error": e.to_string() }))).into_response();
        }
        drop(file);
        if let Err(e) = tokio::fs::rename(&tmp, &dest).await {
            let _ = tokio::fs::remove_file(&tmp).await;
            return (StatusCode::INTERNAL_SERVER_ERROR, Json(json!({ "error": e.to_string() }))).into_response();
        }
        record_audit(&info.username, "nas-upload", &dest.to_string_lossy(), true, "");
        uploaded.push(clean);
    }
    if uploaded.is_empty() {
        return (StatusCode::BAD_REQUEST, Json(json!({ "error": "No file field provided" }))).into_response();
    }
    (StatusCode::CREATED, Json(json!({ "ok": true, "files": uploaded }))).into_response()
}

#[derive(Deserialize)]
struct FilesUploadInitReq {
    dir: String,
    name: String,
    size: u64,
    #[serde(default)]
    hint_id: Option<String>,
}

#[derive(Deserialize)]
struct FilesUploadIdQuery {
    id: String,
}

#[derive(Deserialize)]
struct FilesUploadChunkQuery {
    id: String,
    offset: u64,
}

#[derive(Deserialize)]
struct FilesUploadFinishReq {
    id: String,
}

async fn api_files_upload_init(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(req): Json<FilesUploadInitReq>,
) -> impl IntoResponse {
    if let Err(e) = require_admin(&state, &headers).await { return e.into_response(); }
    match init_nas_upload(&req.dir, &req.name, req.size, req.hint_id.as_deref()) {
        Ok((sess, offset)) => Json(json!({
            "id": sess.id,
            "offset": offset,
            "chunk_size": UPLOAD_CHUNK_BYTES,
            "size": sess.size,
        })).into_response(),
        Err(e) => (StatusCode::BAD_REQUEST, Json(json!({ "error": e }))).into_response(),
    }
}

async fn api_files_upload_status(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(q): Query<FilesUploadIdQuery>,
) -> impl IntoResponse {
    if let Err(e) = require_admin(&state, &headers).await { return e.into_response(); }
    match load_nas_upload(&q.id) {
        Ok(sess) => Json(json!({
            "id": sess.id,
            "dir": sess.dir,
            "name": sess.name,
            "size": sess.size,
            "offset": nas_upload_offset(&sess),
            "chunk_size": UPLOAD_CHUNK_BYTES,
        })).into_response(),
        Err(e) => (StatusCode::NOT_FOUND, Json(json!({ "error": e }))).into_response(),
    }
}

async fn api_files_upload_chunk(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(q): Query<FilesUploadChunkQuery>,
    body: axum::body::Bytes,
) -> impl IntoResponse {
    if let Err(e) = require_admin(&state, &headers).await { return e.into_response(); }
    let sess = match load_nas_upload(&q.id) {
        Ok(s) => s,
        Err(e) => return (StatusCode::NOT_FOUND, Json(json!({ "error": e }))).into_response(),
    };
    let cur = nas_upload_offset(&sess);
    if q.offset != cur {
        return (StatusCode::CONFLICT, Json(json!({ "error": "Offset mismatch", "offset": cur }))).into_response();
    }
    if (body.len() as u64) > UPLOAD_CHUNK_BYTES * 4 {
        return (StatusCode::PAYLOAD_TOO_LARGE, Json(json!({ "error": "Chunk exceeds maximum size" }))).into_response();
    }
    let next_len = cur.saturating_add(body.len() as u64);
    if next_len > sess.size {
        return (StatusCode::BAD_REQUEST, Json(json!({ "error": "Chunk exceeds declared file size" }))).into_response();
    }
    let mut file = match tokio::fs::OpenOptions::new().append(true).open(&sess.part_path).await {
        Ok(f) => f,
        Err(e) => return (StatusCode::INTERNAL_SERVER_ERROR, Json(json!({ "error": e.to_string() }))).into_response(),
    };
    if let Err(e) = file.write_all(&body).await {
        return (StatusCode::INTERNAL_SERVER_ERROR, Json(json!({ "error": e.to_string() }))).into_response();
    }
    if let Err(e) = file.flush().await {
        return (StatusCode::INTERNAL_SERVER_ERROR, Json(json!({ "error": e.to_string() }))).into_response();
    }
    Json(json!({ "ok": true, "offset": next_len })).into_response()
}

async fn api_files_upload_finish(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(req): Json<FilesUploadFinishReq>,
) -> impl IntoResponse {
    let info = match require_admin(&state, &headers).await { Ok(i) => i, Err(e) => return e.into_response() };
    let res = finish_nas_upload(&req.id);
    record_audit(&info.username, "nas-upload-chunked", &req.id, res.is_ok(), "");
    match res {
        Ok(path) => (StatusCode::CREATED, Json(json!({ "ok": true, "path": path }))).into_response(),
        Err(e) => (StatusCode::BAD_REQUEST, Json(json!({ "error": e }))).into_response(),
    }
}

async fn api_files_upload_cancel(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> impl IntoResponse {
    if let Err(e) = require_admin(&state, &headers).await { return e.into_response(); }
    match cancel_nas_upload(&id) {
        Ok(()) => Json(json!({ "ok": true })).into_response(),
        Err(e) => (StatusCode::BAD_REQUEST, Json(json!({ "error": e }))).into_response(),
    }
}

fn parse_http_range(raw: &str, size: u64) -> Option<Result<(u64, u64), ()>> {
    let spec = raw.trim().strip_prefix("bytes=")?.trim();
    if spec.contains(',') || spec.is_empty() {
        return None;
    }
    let (a, b) = spec.split_once('-')?;
    let a = a.trim();
    let b = b.trim();
    if size == 0 {
        return Some(Err(()));
    }
    if a.is_empty() {
        let suffix: u64 = b.parse().ok()?;
        if suffix == 0 {
            return Some(Err(()));
        }
        return Some(Ok((size.saturating_sub(suffix), size - 1)));
    }
    let start: u64 = a.parse().ok()?;
    if start >= size {
        return Some(Err(()));
    }
    let end = if b.is_empty() {
        size - 1
    } else {
        b.parse::<u64>().ok()?.min(size - 1)
    };
    if end < start {
        return Some(Err(()));
    }
    Some(Ok((start, end)))
}

async fn api_files_download(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(q): Query<FilesPathQuery>,
) -> impl IntoResponse {
    if let Err(e) = require_admin(&state, &headers).await { return e.into_response(); }
    let (target, _) = match resolve_jailed_existing(&q.path) {
        Ok(v) if v.0.is_file() => v,
        Ok(_) => return (StatusCode::BAD_REQUEST, Json(json!({ "error": "Not a file" }))).into_response(),
        Err(e) => return (StatusCode::NOT_FOUND, Json(json!({ "error": e }))).into_response(),
    };
    let name = target.file_name().and_then(|s| s.to_str()).unwrap_or("download").to_string();
    let safe_name = name.replace(['"', '\\', '\r', '\n'], "_");
    let inline_ct = if q.inline == Some(1) { safe_inline_content_type(&name) } else { None };
    let (ct, disp) = match inline_ct {
        Some(c) => (c, format!("inline; filename=\"{safe_name}\"")),
        None => ("application/octet-stream", format!("attachment; filename=\"{safe_name}\"")),
    };
    let mut file = match tokio::fs::File::open(&target).await {
        Ok(f) => f,
        Err(e) => return (StatusCode::INTERNAL_SERVER_ERROR, Json(json!({ "error": e.to_string() }))).into_response(),
    };
    let size = file.metadata().await.map(|m| m.len()).unwrap_or(0);
    let mut status = StatusCode::OK;
    let mut remaining = size;
    let mut resp_headers = HeaderMap::new();
    resp_headers.insert(header::ACCEPT_RANGES, HeaderValue::from_static("bytes"));
    if let Some(rh) = headers.get(header::RANGE).and_then(|v| v.to_str().ok()) {
        match parse_http_range(rh, size) {
            Some(Ok((s, e))) => {
                if let Err(err) = file.seek(std::io::SeekFrom::Start(s)).await {
                    return (StatusCode::INTERNAL_SERVER_ERROR, Json(json!({ "error": err.to_string() }))).into_response();
                }
                status = StatusCode::PARTIAL_CONTENT;
                remaining = e - s + 1;
                if let Ok(v) = HeaderValue::from_str(&format!("bytes {s}-{e}/{size}")) {
                    resp_headers.insert(header::CONTENT_RANGE, v);
                }
            }
            Some(Err(())) => {
                if let Ok(v) = HeaderValue::from_str(&format!("bytes */{size}")) {
                    resp_headers.insert(header::CONTENT_RANGE, v);
                }
                return (StatusCode::RANGE_NOT_SATISFIABLE, resp_headers, Body::empty()).into_response();
            }
            None => {}
        }
    }
    let body_stream = stream::unfold((file, remaining), |(mut f, rem)| async move {
        if rem == 0 {
            return None;
        }
        let want = rem.min(65536) as usize;
        let mut buf = vec![0u8; want];
        match f.read(&mut buf).await {
            Ok(0) => None,
            Ok(n) => {
                buf.truncate(n);
                Some((Ok::<Vec<u8>, std::io::Error>(buf), (f, rem.saturating_sub(n as u64))))
            }
            Err(e) => Some((Err(e), (f, 0))),
        }
    });
    resp_headers.insert(header::CONTENT_TYPE, HeaderValue::from_static(ct));
    resp_headers.insert(header::X_CONTENT_TYPE_OPTIONS, HeaderValue::from_static("nosniff"));
    if let Ok(v) = HeaderValue::from_str(&disp) {
        resp_headers.insert(header::CONTENT_DISPOSITION, v);
    }
    if let Ok(v) = HeaderValue::from_str(&remaining.to_string()) {
        resp_headers.insert(header::CONTENT_LENGTH, v);
    }
    (status, resp_headers, Body::from_stream(body_stream)).into_response()
}

// --- Phase C Enterprise Handlers ---

async fn api_cluster_peers(State(state): State<AppState>, headers: HeaderMap, Query(q): Query<PeersQuery>) -> impl IntoResponse {
    if let Err(e) = require_auth(&state, &headers).await { return e.into_response(); }
    if q.fresh == Some(true) {
        let cookie = headers.get(header::COOKIE).and_then(|v| v.to_str().ok());
        let auth = headers.get(header::AUTHORIZATION).and_then(|v| v.to_str().ok());
        let fresh = fetch_cluster_peers(cookie, auth).await;
        *state.peers_cache.write().await = fresh.clone();
        return Json(json!({ "data": fresh })).into_response();
    }
    let cached = state.peers_cache.read().await.clone();
    Json(json!({ "data": cached })).into_response()
}

fn peer_proxy_path_allowed(info: &SessionInfo, method: &str, path: &str) -> bool {
    if info.is_admin() {
        return true;
    }
    let base_path = path.split('?').next().unwrap_or(path);
    let rel = base_path.strip_prefix("/api/v1/").unwrap_or("");
    let segs: Vec<&str> = rel.split('/').filter(|s| !s.is_empty()).collect();
    let is_get = method == "GET";
    let is_post = method == "POST";
    let admin_only = matches!(
        segs.first().copied(),
        Some("cluster" | "users" | "tokens" | "realms" | "auth" | "shell" | "acme" | "metrics" | "notifications" | "raid" | "zfs" | "lvmthin" | "ha")
    ) || matches!(segs.as_slice(), ["node", "power" | "cert"] | ["disks", "wipe" | "format"])
        || (!is_get && matches!(segs.as_slice(), ["storage", "zfs" | "lvmthin" | "iscsi" | "pools" | "snippets", ..]));
    if admin_only {
        return false;
    }
    if is_get {
        let safe_read_prefix = matches!(
            segs.as_slice(),
            ["telemetry" | "rrd" | "vms" | "containers" | "backups" | "network" | "tasks" | "firewall" | "sdn" | "pools" | "volumes" | "replication" | "updates"]
                | ["node", "services" | "pcie" | "pci" | "usb" | "certificates" | "cert" | "syslog" | "logs" | "updates" | "telemetry"]
                | ["disks", ..]
                | ["storage", "pools" | "volumes" | "isos" | "lxc-templates" | "snippets", ..]
                | ["ceph", "status"]
                | ["tasks", _]
                | ["backups", _, "files" | "download"]
                | ["vms", _, "snapshots" | "rrd"]
                | ["containers", _, "snapshots" | "rrd"]
        );
        if info.role == "PVEAuditor" || info.is_pve_admin() {
            return safe_read_prefix;
        }
        return match segs.as_slice() {
            ["vms", id] | ["vms", id, "snapshots" | "rrd"] => {
                !id.is_empty() && can_access_object(info, &format!("/vms/{id}"), false)
            }
            ["containers", ct] | ["containers", ct, "snapshots" | "rrd"] => {
                !ct.is_empty() && can_access_object(info, &format!("/cts/{ct}"), false)
            }
            _ => false,
        };
    }
    if info.is_pve_admin() {
        if matches!(segs.as_slice(), ["vms", _, "monitor"] | ["storage", "snippets", ..]) {
            return false;
        }
        return matches!(segs.first().copied(), Some("vms" | "containers" | "backups" | "tasks"));
    }
    if is_post {
        return match segs.as_slice() {
            ["vms", id, action]
                if matches!(*action, "start" | "stop" | "shutdown" | "reboot" | "reset" | "pause" | "resume" | "backup") =>
            {
                !id.is_empty() && can_access_object(info, &format!("/vms/{id}"), true)
            }
            ["containers", ct, action]
                if matches!(*action, "start" | "stop" | "kill" | "shutdown" | "reboot" | "reset" | "pause" | "resume" | "backup") =>
            {
                !ct.is_empty() && can_access_object(info, &format!("/cts/{ct}"), true)
            }
            _ => false,
        };
    }
    false
}

#[derive(Deserialize)]
struct BulkClusterRequest {
    action: String,
    #[serde(default)]
    vms: Vec<u32>,
    #[serde(default)]
    cts: Vec<String>,
    #[serde(default)]
    target_node: Option<String>,
}

async fn api_cluster_bulk(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(req): Json<BulkClusterRequest>,
) -> impl IntoResponse {
    let info = match require_write(&state, &headers).await { Ok(i) => i, Err(e) => return e.into_response() };
    let act = req.action.trim().to_ascii_lowercase();
    if !matches!(act.as_str(), "start" | "stop" | "shutdown" | "reboot" | "pause" | "resume" | "migrate") {
        return (StatusCode::BAD_REQUEST, Json(json!({ "error": "Bulk action must be start, stop, shutdown, reboot, pause, resume, or migrate" }))).into_response();
    }
    if act == "migrate" && req.target_node.as_deref().map(str::trim).unwrap_or("").is_empty() {
        return (StatusCode::BAD_REQUEST, Json(json!({ "error": "target_node required for bulk migrate" }))).into_response();
    }
    let need_priv = if act == "migrate" { "VM.Migrate" } else { "VM.PowerMgmt" };
    let mut ok_count = 0usize;
    let mut errs: Vec<String> = Vec::new();
    for vid in req.vms {
        if !has_privilege(&info, &format!("/vms/{vid}"), need_priv) {
            errs.push(format!("VM {vid}: ACL denied"));
            continue;
        }
        let r = match act.as_str() {
            "start" => start_vm(vid),
            "stop" => stop_vm(vid, false),
            "shutdown" => qmp_shutdown(vid).await,
            "reboot" | "reset" => qmp_simple_action(vid, "reset").await.map(|_| ()),
            "pause" => qmp_simple_action(vid, "pause").await.map(|_| ()),
            "resume" => qmp_simple_action(vid, "resume").await.map(|_| ()),
            "migrate" => migrate_vm_to_peer(vid, req.target_node.as_deref().unwrap_or(""), false).await.map(|_| ()),
            _ => Ok(()),
        };
        match r {
            Ok(()) => ok_count += 1,
            Err(e) => errs.push(format!("VM {vid}: {e}")),
        }
    }
    for cname in req.cts {
        if !has_privilege(&info, &format!("/cts/{cname}"), need_priv) {
            errs.push(format!("CT {cname}: ACL denied"));
            continue;
        }
        let r = match act.as_str() {
            "start" | "stop" | "shutdown" | "reboot" | "pause" | "resume" => {
                let c_act = if act == "shutdown" { "stop" } else { act.as_str() };
                container_action(&cname, c_act)
            }
            "migrate" => migrate_ct_to_peer(&cname, req.target_node.as_deref().unwrap_or(""), true).await.map(|_| ()),
            _ => Ok(()),
        };
        match r {
            Ok(()) => ok_count += 1,
            Err(e) => errs.push(format!("CT {cname}: {e}")),
        }
    }
    state.tasks.record_instant("cluster-bulk", &format!("{act} ({ok_count} ok, {} err)", errs.len()), &if errs.is_empty() { Ok(()) } else { Err(errs.join("; ")) }).await;
    if errs.is_empty() {
        Json(json!({ "ok": true, "succeeded": ok_count, "errors": errs })).into_response()
    } else if ok_count > 0 {
        Json(json!({ "ok": true, "succeeded": ok_count, "errors": errs })).into_response()
    } else {
        (StatusCode::BAD_REQUEST, Json(json!({ "error": errs.join("; "), "errors": errs }))).into_response()
    }
}

async fn api_cluster_proxy(State(state): State<AppState>, headers: HeaderMap, Json(req): Json<PeerProxyRequest>) -> impl IntoResponse {
    if let Err(e) = cero_core::cluster::validate_peer_proxy_path(&req.path) {
        return (StatusCode::BAD_REQUEST, Json(json!({ "error": e }))).into_response();
    }
    let method_upper = req.method.to_uppercase();
    let is_get = method_upper == "GET";
    let info = if is_get {
        match require_auth(&state, &headers).await { Ok(i) => i, Err(e) => return e.into_response() }
    } else {
        match require_write(&state, &headers).await { Ok(i) => i, Err(e) => return e.into_response() }
    };
    if !peer_proxy_path_allowed(&info, &method_upper, &req.path) {
        return (StatusCode::FORBIDDEN, Json(json!({ "error": format!("ACL denied for peer proxy {}", req.path) }))).into_response();
    }
    let cookie = headers.get(header::COOKIE).and_then(|v| v.to_str().ok());
    let auth = headers.get(header::AUTHORIZATION).and_then(|v| v.to_str().ok());
    let res = proxy_peer_api(&req.node, &req.method, &req.path, req.body, cookie, auth).await;
    record_audit(&info.username, "peer-proxy", &format!("{}:{}", req.node, req.path), res.is_ok(), &req.method);
    match res {
        Ok(val) => Json(val).into_response(),
        Err(e) => (StatusCode::BAD_GATEWAY, Json(json!({ "error": e }))).into_response(),
    }
}

async fn api_ct_criu_check(State(state): State<AppState>, headers: HeaderMap, Path(name): Path<String>) -> impl IntoResponse {
    if let Err(e) = require_auth(&state, &headers).await { return e.into_response(); }
    Json(json!({ "data": cero_core::cluster::ct_criu_preflight(&name) })).into_response()
}

async fn api_migrate_ct(State(state): State<AppState>, headers: HeaderMap, Path(name): Path<String>, Json(req): Json<MigrateVmRequest>) -> impl IntoResponse {
    let info = match require_priv(&state, &headers, &format!("/cts/{name}"), "VM.Migrate").await {
        Ok(i) => i,
        Err(e) => return e.into_response(),
    };
    let res = if req.live == Some(true) {
        cero_core::cluster::migrate_ct_live_criu(&name, &req.target_node).await
    } else {
        migrate_ct_to_peer(&name, &req.target_node, req.online.unwrap_or(true)).await
    };
    state.tasks.record_instant("ct-migrate", &format!("{name}->{}", req.target_node), &res.as_ref().map(|_| ()).map_err(|e| e.clone())).await;
    record_audit(&info.username, "ct-migrate", &name, res.is_ok(), &req.target_node);
    match res {
        Ok(msg) => Json(json!({ "ok": true, "message": msg })).into_response(),
        Err(e) => (StatusCode::BAD_REQUEST, Json(json!({ "error": e }))).into_response(),
    }
}

async fn api_ceph_bootstrap(State(state): State<AppState>, headers: HeaderMap, Json(req): Json<CephBootstrapRequest>) -> impl IntoResponse {
    let info = match require_admin(&state, &headers).await { Ok(i) => i, Err(e) => return e.into_response() };
    let res = bootstrap_ceph_mon(req.public_network.as_deref().unwrap_or(""));
    state.tasks.record_instant("ceph-bootstrap", "mon+mgr", &res.as_ref().map(|_| ()).map_err(|e| e.clone())).await;
    record_audit(&info.username, "ceph-bootstrap", "ceph", res.is_ok(), "");
    match res {
        Ok(msg) => Json(json!({ "ok": true, "message": msg })).into_response(),
        Err(e) => (StatusCode::BAD_REQUEST, Json(json!({ "error": e }))).into_response(),
    }
}

async fn api_list_ceph_pools(State(state): State<AppState>, headers: HeaderMap) -> impl IntoResponse {
    if let Err(e) = require_auth(&state, &headers).await { return e.into_response(); }
    let data = tokio::task::spawn_blocking(list_ceph_pools).await.unwrap_or_default();
    Json(json!({ "data": data })).into_response()
}

async fn api_create_ceph_pool(State(state): State<AppState>, headers: HeaderMap, Json(req): Json<CephPoolRequest>) -> impl IntoResponse {
    let info = match require_admin(&state, &headers).await { Ok(i) => i, Err(e) => return e.into_response() };
    let res = create_ceph_pool(&req.name, req.pg_num.unwrap_or(32), req.register_storage.unwrap_or(true));
    state.tasks.record_instant("ceph-pool", &req.name, &res.as_ref().map(|_| ()).map_err(|e| e.clone())).await;
    record_audit(&info.username, "ceph-pool", &req.name, res.is_ok(), "");
    match res {
        Ok(msg) => (StatusCode::CREATED, Json(json!({ "ok": true, "message": msg }))).into_response(),
        Err(e) => (StatusCode::BAD_REQUEST, Json(json!({ "error": e }))).into_response(),
    }
}

async fn api_create_cephfs(State(state): State<AppState>, headers: HeaderMap, Json(req): Json<CephFsRequest>) -> impl IntoResponse {
    let info = match require_admin(&state, &headers).await { Ok(i) => i, Err(e) => return e.into_response() };
    let res = create_cephfs(&req.name);
    state.tasks.record_instant("ceph-fs", &req.name, &res.as_ref().map(|_| ()).map_err(|e| e.clone())).await;
    record_audit(&info.username, "ceph-fs", &req.name, res.is_ok(), "");
    match res {
        Ok(msg) => (StatusCode::CREATED, Json(json!({ "ok": true, "message": msg }))).into_response(),
        Err(e) => (StatusCode::BAD_REQUEST, Json(json!({ "error": e }))).into_response(),
    }
}

async fn api_list_iscsi(State(state): State<AppState>, headers: HeaderMap) -> impl IntoResponse {
    if let Err(e) = require_auth(&state, &headers).await { return e.into_response(); }
    Json(json!({ "data": list_iscsi_sessions() })).into_response()
}

async fn api_list_multipath(State(state): State<AppState>, headers: HeaderMap) -> impl IntoResponse {
    if let Err(e) = require_auth(&state, &headers).await { return e.into_response(); }
    let list = tokio::task::spawn_blocking(cero_core::storage_pools::list_multipath_devices).await.unwrap_or_default();
    Json(json!({ "data": list })).into_response()
}

#[derive(Deserialize)]
struct LuksFormatRequest { device: String, passphrase: String }
#[derive(Deserialize)]
struct LuksOpenRequest { device: String, mapper: String, passphrase: String }
#[derive(Deserialize)]
struct LuksCloseRequest { mapper: String }
#[derive(Deserialize)]
struct ZfsEncryptedRequest { dataset: String, passphrase: String, compression: Option<String> }
#[derive(Deserialize)]
struct ZfsKeyRequest { dataset: String, action: String, passphrase: Option<String> }

async fn api_luks_status(State(state): State<AppState>, headers: HeaderMap, Path(mapper): Path<String>) -> impl IntoResponse {
    if let Err(e) = require_auth(&state, &headers).await { return e.into_response(); }
    match tokio::task::spawn_blocking(move || cero_core::raid::luks_status(&mapper)).await.unwrap_or_else(|e| Err(e.to_string())) {
        Ok(msg) => Json(json!({ "active": true, "output": msg })).into_response(),
        Err(e) => (StatusCode::BAD_REQUEST, Json(json!({ "active": false, "error": e }))).into_response(),
    }
}

async fn api_luks_format(State(state): State<AppState>, headers: HeaderMap, Json(req): Json<LuksFormatRequest>) -> impl IntoResponse {
    let info = match require_priv(&state, &headers, "/node", "Sys.Modify").await { Ok(i) => i, Err(e) => return e.into_response() };
    let dev = req.device.clone();
    let res = tokio::task::spawn_blocking(move || cero_core::raid::luks_format(&req.device, &req.passphrase)).await.unwrap_or_else(|e| Err(e.to_string()));
    record_audit(&info.username, "luks-format", &dev, res.is_ok(), res.as_deref().unwrap_or("failed"));
    match res {
        Ok(msg) => Json(json!({ "ok": true, "message": msg })).into_response(),
        Err(e) => (StatusCode::BAD_REQUEST, Json(json!({ "error": e }))).into_response(),
    }
}

async fn api_luks_open(State(state): State<AppState>, headers: HeaderMap, Json(req): Json<LuksOpenRequest>) -> impl IntoResponse {
    let info = match require_priv(&state, &headers, "/node", "Sys.Modify").await { Ok(i) => i, Err(e) => return e.into_response() };
    let target = format!("{}:{}", req.device, req.mapper);
    let res = tokio::task::spawn_blocking(move || cero_core::raid::luks_open(&req.device, &req.mapper, &req.passphrase)).await.unwrap_or_else(|e| Err(e.to_string()));
    record_audit(&info.username, "luks-open", &target, res.is_ok(), res.as_deref().unwrap_or("failed"));
    match res {
        Ok(msg) => Json(json!({ "ok": true, "message": msg })).into_response(),
        Err(e) => (StatusCode::BAD_REQUEST, Json(json!({ "error": e }))).into_response(),
    }
}

async fn api_luks_close(State(state): State<AppState>, headers: HeaderMap, Json(req): Json<LuksCloseRequest>) -> impl IntoResponse {
    let info = match require_priv(&state, &headers, "/node", "Sys.Modify").await { Ok(i) => i, Err(e) => return e.into_response() };
    let mapper = req.mapper.clone();
    let res = tokio::task::spawn_blocking(move || cero_core::raid::luks_close(&req.mapper)).await.unwrap_or_else(|e| Err(e.to_string()));
    record_audit(&info.username, "luks-close", &mapper, res.is_ok(), res.as_deref().unwrap_or("failed"));
    match res {
        Ok(msg) => Json(json!({ "ok": true, "message": msg })).into_response(),
        Err(e) => (StatusCode::BAD_REQUEST, Json(json!({ "error": e }))).into_response(),
    }
}

async fn api_list_zfs_encrypted(State(state): State<AppState>, headers: HeaderMap) -> impl IntoResponse {
    if let Err(e) = require_auth(&state, &headers).await { return e.into_response(); }
    let list = tokio::task::spawn_blocking(cero_core::storage_pools::list_zfs_encrypted).await.unwrap_or_default();
    Json(json!({ "data": list })).into_response()
}

async fn api_create_zfs_encrypted(State(state): State<AppState>, headers: HeaderMap, Json(req): Json<ZfsEncryptedRequest>) -> impl IntoResponse {
    let info = match require_priv(&state, &headers, "/node", "Sys.Modify").await { Ok(i) => i, Err(e) => return e.into_response() };
    let ds = req.dataset.clone();
    let res = tokio::task::spawn_blocking(move || cero_core::storage_pools::create_zfs_encrypted_dataset(&req.dataset, &req.passphrase, req.compression.as_deref())).await.unwrap_or_else(|e| Err(e.to_string()));
    record_audit(&info.username, "zfs-encrypt-create", &ds, res.is_ok(), res.as_deref().unwrap_or("failed"));
    match res {
        Ok(msg) => (StatusCode::CREATED, Json(json!({ "ok": true, "message": msg }))).into_response(),
        Err(e) => (StatusCode::BAD_REQUEST, Json(json!({ "error": e }))).into_response(),
    }
}

async fn api_zfs_key_action(State(state): State<AppState>, headers: HeaderMap, Json(req): Json<ZfsKeyRequest>) -> impl IntoResponse {
    let info = match require_priv(&state, &headers, "/node", "Sys.Modify").await { Ok(i) => i, Err(e) => return e.into_response() };
    let target = format!("{}:{}", req.dataset, req.action);
    let res = tokio::task::spawn_blocking(move || cero_core::storage_pools::zfs_key_action(&req.dataset, &req.action, req.passphrase.as_deref())).await.unwrap_or_else(|e| Err(e.to_string()));
    record_audit(&info.username, "zfs-key", &target, res.is_ok(), res.as_deref().unwrap_or("failed"));
    match res {
        Ok(msg) => Json(json!({ "ok": true, "message": msg })).into_response(),
        Err(e) => (StatusCode::BAD_REQUEST, Json(json!({ "error": e }))).into_response(),
    }
}

async fn api_login_iscsi(State(state): State<AppState>, headers: HeaderMap, Json(req): Json<IscsiRequest>) -> impl IntoResponse {
    let info = match require_admin(&state, &headers).await { Ok(i) => i, Err(e) => return e.into_response() };
    let portal = req.portal.clone();
    let iqn = req.iqn.clone();
    let cu = req.chap_user.clone();
    let cp = req.chap_password.clone();
    let res = tokio::task::spawn_blocking(move || {
        cero_core::storage_pools::login_iscsi_chap(&portal, iqn.as_deref(), cu.as_deref(), cp.as_deref())
    })
    .await
    .unwrap_or_else(|e| Err(format!("iscsi task failed: {e}")));
    state.tasks.record_instant("iscsi-login", &req.portal, &res.as_ref().map(|_| ()).map_err(|e| e.clone())).await;
    record_audit(&info.username, "iscsi-login", &req.portal, res.is_ok(), "");
    match res {
        Ok(msg) => (StatusCode::CREATED, Json(json!({ "ok": true, "message": msg }))).into_response(),
        Err(e) => (StatusCode::BAD_REQUEST, Json(json!({ "error": e }))).into_response(),
    }
}

async fn api_logout_iscsi(State(state): State<AppState>, headers: HeaderMap, Json(req): Json<IscsiRequest>) -> impl IntoResponse {
    if let Err(e) = require_admin(&state, &headers).await { return e.into_response(); }
    let iqn = req.iqn.as_deref().unwrap_or("");
    match logout_iscsi(&req.portal, iqn) {
        Ok(()) => Json(json!({ "ok": true })).into_response(),
        Err(e) => (StatusCode::BAD_REQUEST, Json(json!({ "error": e }))).into_response(),
    }
}

async fn api_get_remote_backup(State(state): State<AppState>, headers: HeaderMap) -> impl IntoResponse {
    if let Err(e) = require_admin(&state, &headers).await { return e.into_response(); }
    let mut cfg = get_remote_backup_config();
    if !cfg.secret_key.is_empty() { cfg.secret_key = "********".into(); }
    if !cfg.encryption_key.is_empty() { cfg.encryption_key = "********".into(); }
    Json(json!({ "data": cfg })).into_response()
}

async fn api_save_remote_backup(State(state): State<AppState>, headers: HeaderMap, Json(mut req): Json<RemoteBackupConfig>) -> impl IntoResponse {
    let info = match require_admin(&state, &headers).await { Ok(i) => i, Err(e) => return e.into_response() };
    let prev = get_remote_backup_config();
    if req.secret_key == "********" { req.secret_key = prev.secret_key; }
    if req.encryption_key == "********" { req.encryption_key = prev.encryption_key; }
    let res = save_remote_backup_config(req);
    record_audit(&info.username, "backup-remote-config", "backup", res.is_ok(), "");
    match res {
        Ok(_) => Json(json!({ "ok": true })).into_response(),
        Err(e) => (StatusCode::BAD_REQUEST, Json(json!({ "error": e }))).into_response(),
    }
}

async fn api_encrypt_backup(State(state): State<AppState>, headers: HeaderMap, Query(q): Query<StorageQuery>, Path(name): Path<String>) -> impl IntoResponse {
    let info = match require_write(&state, &headers).await { Ok(i) => i, Err(e) => return e.into_response() };
    if !can_access_storage(&info, q.storage.as_deref(), true) {
        return (StatusCode::FORBIDDEN, Json(json!({ "error": format!("ACL denied for /storage/{}", q.storage.as_deref().unwrap_or("local")) }))).into_response();
    }
    let res = encrypt_backup_in(q.storage.as_deref(), &name).await;
    state.tasks.record_instant("backup-encrypt", &name, &res.as_ref().map(|_| ()).map_err(|e| e.clone())).await;
    record_audit(&info.username, "backup-encrypt", &name, res.is_ok(), "");
    match res {
        Ok(enc) => Json(json!({ "ok": true, "file": enc })).into_response(),
        Err(e) => (StatusCode::BAD_REQUEST, Json(json!({ "error": e }))).into_response(),
    }
}

async fn api_sync_backup(State(state): State<AppState>, headers: HeaderMap, Query(q): Query<StorageQuery>, Path(name): Path<String>) -> impl IntoResponse {
    let info = match require_write(&state, &headers).await { Ok(i) => i, Err(e) => return e.into_response() };
    if !can_access_storage(&info, q.storage.as_deref(), true) {
        return (StatusCode::FORBIDDEN, Json(json!({ "error": format!("ACL denied for /storage/{}", q.storage.as_deref().unwrap_or("local")) }))).into_response();
    }
    let res = sync_backup_to_remote(q.storage.as_deref(), &name).await;
    state.tasks.record_instant("backup-sync", &name, &res.as_ref().map(|_| ()).map_err(|e| e.clone())).await;
    record_audit(&info.username, "backup-sync", &name, res.is_ok(), "");
    match res {
        Ok(msg) => Json(json!({ "ok": true, "message": msg })).into_response(),
        Err(e) => (StatusCode::BAD_REQUEST, Json(json!({ "error": e }))).into_response(),
    }
}

async fn api_list_backup_files(State(state): State<AppState>, headers: HeaderMap, Query(q): Query<StorageQuery>, Path(name): Path<String>) -> impl IntoResponse {
    let info = match require_auth(&state, &headers).await { Ok(i) => i, Err(e) => return e.into_response() };
    if !can_access_storage(&info, q.storage.as_deref(), false) {
        return (StatusCode::FORBIDDEN, Json(json!({ "error": format!("ACL denied for /storage/{}", q.storage.as_deref().unwrap_or("local")) }))).into_response();
    }
    match list_backup_files(q.storage.as_deref(), &name).await {
        Ok(files) => Json(json!({ "data": files })).into_response(),
        Err(e) => (StatusCode::BAD_REQUEST, Json(json!({ "error": e }))).into_response(),
    }
}

async fn api_inspect_backup_config(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(q): Query<StorageQuery>,
    Path(name): Path<String>,
) -> impl IntoResponse {
    let info = match require_auth(&state, &headers).await { Ok(i) => i, Err(e) => return e.into_response() };
    if !can_access_storage(&info, q.storage.as_deref(), false) {
        return (StatusCode::FORBIDDEN, Json(json!({ "error": format!("ACL denied for /storage/{}", q.storage.as_deref().unwrap_or("local")) }))).into_response();
    }
    match inspect_backup_config(q.storage.as_deref(), &name) {
        Ok(cfg) => Json(json!({ "config": cfg })).into_response(),
        Err(e) => (StatusCode::BAD_REQUEST, Json(json!({ "error": e }))).into_response(),
    }
}

async fn api_download_backup(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(q): Query<StorageQuery>,
    Path(name): Path<String>,
) -> impl IntoResponse {
    let info = match require_auth(&state, &headers).await { Ok(i) => i, Err(e) => return e.into_response() };
    let st_acl = format!("/storage/{}", q.storage.as_deref().unwrap_or("local"));
    if !info.is_pve_admin() && info.role != "PVEAuditor" && !can_access_object(&info, &st_acl, false) {
        return (StatusCode::FORBIDDEN, Json(json!({ "error": format!("ACL denied for {st_acl}") }))).into_response();
    }
    let clean = match sanitize_filename(&name) {
        Ok(n) => n,
        Err(e) => return (StatusCode::BAD_REQUEST, Json(json!({ "error": e }))).into_response(),
    };
    let path = backups_dir_for(q.storage.as_deref()).join(&clean);
    let Ok(file) = tokio::fs::File::open(&path).await else {
        return (StatusCode::NOT_FOUND, Json(json!({ "error": format!("Backup '{clean}' not found") }))).into_response();
    };
    let file_stream = stream::unfold(file, |mut f| async move {
        let mut buf = vec![0u8; 65536];
        match f.read(&mut buf).await {
            Ok(0) => None,
            Ok(n) => {
                buf.truncate(n);
                Some((Ok::<Vec<u8>, std::io::Error>(buf), f))
            }
            Err(e) => Some((Err(e), f)),
        }
    });
    let disp = format!("attachment; filename=\"{}\"", clean.replace('"', ""));
    let mut out_headers = HeaderMap::new();
    out_headers.insert(header::CONTENT_TYPE, HeaderValue::from_static("application/octet-stream"));
    if let Ok(hv) = HeaderValue::from_str(&disp) {
        out_headers.insert(header::CONTENT_DISPOSITION, hv);
    }
    (StatusCode::OK, out_headers, Body::from_stream(file_stream)).into_response()
}

#[derive(Deserialize)]
struct UploadCertRequest {
    cert_pem: String,
    key_pem: String,
}

async fn api_get_certificates(State(state): State<AppState>, headers: HeaderMap) -> impl IntoResponse {
    if let Err(e) = require_auth(&state, &headers).await { return e.into_response(); }
    Json(json!({ "data": get_tls_cert_info() })).into_response()
}

async fn api_upload_certificate(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(req): Json<UploadCertRequest>,
) -> impl IntoResponse {
    if let Err(e) = require_admin(&state, &headers).await { return e.into_response(); }
    let res = upload_custom_tls_cert(&req.cert_pem, &req.key_pem);
    state.tasks.record_instant("node-cert-upload", "tls", &res.as_ref().map(|_| ()).map_err(|e| e.clone())).await;
    match res {
        Ok(info) => Json(json!({ "ok": true, "data": info })).into_response(),
        Err(e) => (StatusCode::BAD_REQUEST, Json(json!({ "error": e }))).into_response(),
    }
}

#[derive(Deserialize)]
struct AddAptRepoReq {
    line: String,
    filename: Option<String>,
}

#[derive(Deserialize)]
struct ToggleAptRepoReq {
    file: String,
    index: usize,
    enabled: bool,
}

async fn api_list_apt_repos(State(state): State<AppState>, headers: HeaderMap) -> impl IntoResponse {
    if let Err(e) = require_auth(&state, &headers).await { return e.into_response(); }
    Json(json!({ "data": list_apt_repos() })).into_response()
}

async fn api_add_apt_repo(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(req): Json<AddAptRepoReq>,
) -> impl IntoResponse {
    if let Err(e) = require_admin(&state, &headers).await { return e.into_response(); }
    match add_apt_repo(&req.line, req.filename.as_deref()) {
        Ok(repos) => {
            state.tasks.record_instant("apt-repo-add", "node", &Ok(())).await;
            (StatusCode::CREATED, Json(json!({ "data": repos }))).into_response()
        }
        Err(e) => (StatusCode::BAD_REQUEST, Json(json!({ "error": e }))).into_response(),
    }
}

async fn api_toggle_apt_repo(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(req): Json<ToggleAptRepoReq>,
) -> impl IntoResponse {
    if let Err(e) = require_admin(&state, &headers).await { return e.into_response(); }
    match toggle_apt_repo(&req.file, req.index, req.enabled) {
        Ok(repos) => Json(json!({ "data": repos })).into_response(),
        Err(e) => (StatusCode::BAD_REQUEST, Json(json!({ "error": e }))).into_response(),
    }
}

async fn api_add_apt_repo_preset(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(req): Json<AptPresetRequest>,
) -> impl IntoResponse {
    let info = match require_admin(&state, &headers).await { Ok(i) => i, Err(e) => return e.into_response() };
    match add_apt_repo_preset(&req.preset) {
        Ok(repos) => {
            record_audit(&info.username, "apt-repo-preset", &req.preset, true, "enabled DEB822 preset");
            state.tasks.record_instant("apt-repo-preset", &req.preset, &Ok(())).await;
            (StatusCode::CREATED, Json(json!({ "data": repos }))).into_response()
        }
        Err(e) => (StatusCode::BAD_REQUEST, Json(json!({ "error": e }))).into_response(),
    }
}

#[derive(Deserialize)]
struct AptChangelogQuery {
    pkg: String,
}

async fn api_apt_history(State(state): State<AppState>, headers: HeaderMap) -> impl IntoResponse {
    if let Err(e) = require_auth(&state, &headers).await { return e.into_response(); }
    Json(json!({ "data": list_apt_history(100) })).into_response()
}

async fn api_apt_changelog(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(q): Query<AptChangelogQuery>,
) -> impl IntoResponse {
    if let Err(e) = require_auth(&state, &headers).await { return e.into_response(); }
    let pkg = q.pkg;
    let res = tokio::task::spawn_blocking(move || get_apt_changelog(&pkg)).await;
    match res {
        Ok(Ok(text)) => Json(json!({ "data": text })).into_response(),
        Ok(Err(e)) => (StatusCode::NOT_FOUND, Json(json!({ "error": e }))).into_response(),
        Err(e) => (StatusCode::INTERNAL_SERVER_ERROR, Json(json!({ "error": e.to_string() }))).into_response(),
    }
}

async fn api_list_cpu_models(State(state): State<AppState>, headers: HeaderMap) -> impl IntoResponse {
    if let Err(e) = require_auth(&state, &headers).await { return e.into_response(); }
    Json(json!({ "data": list_custom_cpu_models() })).into_response()
}

async fn api_upsert_cpu_model(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(req): Json<CustomCpuModel>,
) -> impl IntoResponse {
    let info = match require_admin(&state, &headers).await { Ok(i) => i, Err(e) => return e.into_response() };
    let cid = req.id.clone();
    match upsert_custom_cpu_model(req) {
        Ok(list) => {
            record_audit(&info.username, "cpu-model-upsert", &cid, true, "");
            (StatusCode::CREATED, Json(json!({ "data": list }))).into_response()
        }
        Err(e) => (StatusCode::BAD_REQUEST, Json(json!({ "error": e }))).into_response(),
    }
}

async fn api_delete_cpu_model(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> impl IntoResponse {
    let info = match require_admin(&state, &headers).await { Ok(i) => i, Err(e) => return e.into_response() };
    match delete_custom_cpu_model(&id) {
        Ok(list) => {
            record_audit(&info.username, "cpu-model-delete", &id, true, "");
            Json(json!({ "data": list })).into_response()
        }
        Err(e) => (StatusCode::BAD_REQUEST, Json(json!({ "error": e }))).into_response(),
    }
}

async fn api_get_dc_options(State(state): State<AppState>, headers: HeaderMap) -> impl IntoResponse {
    if let Err(e) = require_auth(&state, &headers).await { return e.into_response(); }
    Json(json!({ "data": get_datacenter_options() })).into_response()
}

async fn api_save_dc_options(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(req): Json<DatacenterOptions>,
) -> impl IntoResponse {
    let info = match require_admin(&state, &headers).await { Ok(i) => i, Err(e) => return e.into_response() };
    match save_datacenter_options(req) {
        Ok(saved) => {
            record_audit(&info.username, "datacenter-options", "datacenter", true, &saved.mac_prefix);
            state.tasks.record_instant("datacenter-options", "datacenter", &Ok(())).await;
            Json(json!({ "data": saved })).into_response()
        }
        Err(e) => (StatusCode::BAD_REQUEST, Json(json!({ "error": e }))).into_response(),
    }
}

async fn api_vm_rrd(State(state): State<AppState>, headers: HeaderMap, Path(id): Path<u32>, Query(q): Query<HistoryQuery>) -> impl IntoResponse {
    let info = match require_auth(&state, &headers).await { Ok(i) => i, Err(e) => return e.into_response() };
    if !can_access_object(&info, &format!("/vms/{id}"), false) {
        return (StatusCode::FORBIDDEN, Json(json!({ "error": format!("ACL denied for /vms/{id}") }))).into_response();
    }
    let range = q.range.as_deref().unwrap_or("hour");
    Json(json!({ "data": read_guest_rrd_range(&format!("vm:{id}"), range) })).into_response()
}

async fn api_ct_rrd(State(state): State<AppState>, headers: HeaderMap, Path(name): Path<String>, Query(q): Query<HistoryQuery>) -> impl IntoResponse {
    let info = match require_auth(&state, &headers).await { Ok(i) => i, Err(e) => return e.into_response() };
    let clean = match sanitize_tag(&name) {
        Ok(c) => c,
        Err(e) => return (StatusCode::BAD_REQUEST, Json(json!({ "error": e }))).into_response(),
    };
    if !can_access_object(&info, &format!("/cts/{clean}"), false) {
        return (StatusCode::FORBIDDEN, Json(json!({ "error": format!("ACL denied for /cts/{clean}") }))).into_response();
    }
    let range = q.range.as_deref().unwrap_or("hour");
    Json(json!({ "data": read_guest_rrd_range(&format!("ct:{clean}"), range) })).into_response()
}

async fn api_download_backup_file(State(state): State<AppState>, headers: HeaderMap, Query(q): Query<BackupFileQuery>, Path(name): Path<String>) -> impl IntoResponse {
    let info = match require_auth(&state, &headers).await { Ok(i) => i, Err(e) => return e.into_response() };
    let st_acl = format!("/storage/{}", q.storage.as_deref().unwrap_or("local"));
    if !info.is_pve_admin() && info.role != "PVEAuditor" && !can_access_object(&info, &st_acl, false) {
        return (StatusCode::FORBIDDEN, Json(json!({ "error": format!("ACL denied for {st_acl}") }))).into_response();
    }
    match extract_backup_file(q.storage.as_deref(), &name, &q.path).await {
        Ok(bytes) => {
            let fname = q.path.rsplit('/').next().unwrap_or("restored-file");
            let disp = format!("attachment; filename=\"{}\"", fname.replace('"', ""));
            let mut out_headers = HeaderMap::new();
            out_headers.insert(header::CONTENT_TYPE, HeaderValue::from_static("application/octet-stream"));
            if let Ok(hv) = HeaderValue::from_str(&disp) {
                out_headers.insert(header::CONTENT_DISPOSITION, hv);
            }
            (StatusCode::OK, out_headers, bytes).into_response()
        }
        Err(e) => (StatusCode::BAD_REQUEST, Json(json!({ "error": e }))).into_response(),
    }
}

async fn api_realms_public() -> impl IntoResponse {
    let realms: Vec<serde_json::Value> = list_realms()
        .into_iter()
        .map(|r| json!({ "name": r.name, "kind": r.kind }))
        .collect();
    Json(json!({ "data": realms, "version": env!("CARGO_PKG_VERSION"), "hostname": local_hostname() }))
}

async fn api_task_detail(State(state): State<AppState>, headers: HeaderMap, Path(id): Path<String>) -> impl IntoResponse {
    if let Err(e) = require_auth(&state, &headers).await { return e.into_response(); }
    match state.tasks.get_detail(&id).await {
        Some((entry, log)) => Json(json!({ "data": entry, "log": log })).into_response(),
        None => (StatusCode::NOT_FOUND, Json(json!({ "error": "Task not found" }))).into_response(),
    }
}

async fn api_task_cancel(State(state): State<AppState>, headers: HeaderMap, Path(id): Path<String>) -> impl IntoResponse {
    let info = match require_write(&state, &headers).await { Ok(i) => i, Err(e) => return e.into_response() };
    if !info.is_pve_admin() {
        let is_owner = state.tasks.get_detail(&id).await.map(|(e, _)| e.user == info.username).unwrap_or(false);
        if !is_owner {
            return (StatusCode::FORBIDDEN, Json(json!({ "error": "PVEAdmin or task owner required to cancel task" }))).into_response();
        }
    }
    match state.tasks.cancel(&id).await {
        Ok(msg) => Json(json!({ "ok": true, "message": msg })).into_response(),
        Err(e) => (StatusCode::BAD_REQUEST, Json(json!({ "error": e }))).into_response(),
    }
}

async fn api_list_ha_groups(State(state): State<AppState>, headers: HeaderMap) -> impl IntoResponse {
    if let Err(e) = require_auth(&state, &headers).await { return e.into_response(); }
    Json(json!({ "data": list_ha_groups() })).into_response()
}

async fn api_upsert_ha_group(State(state): State<AppState>, headers: HeaderMap, Json(req): Json<UpsertHaGroupRequest>) -> impl IntoResponse {
    if let Err(e) = require_admin(&state, &headers).await { return e.into_response(); }
    match upsert_ha_group(req) {
        Ok(list) => (StatusCode::CREATED, Json(json!({ "data": list }))).into_response(),
        Err(e) => (StatusCode::BAD_REQUEST, Json(json!({ "error": e }))).into_response(),
    }
}

async fn api_delete_ha_group(State(state): State<AppState>, headers: HeaderMap, Path(name): Path<String>) -> impl IntoResponse {
    if let Err(e) = require_admin(&state, &headers).await { return e.into_response(); }
    match delete_ha_group(&name) {
        Ok(list) => Json(json!({ "data": list })).into_response(),
        Err(e) => (StatusCode::BAD_REQUEST, Json(json!({ "error": e }))).into_response(),
    }
}

fn infer_redirect_uri(headers: &HeaderMap) -> String {
    let host = headers.get(header::HOST).and_then(|v| v.to_str().ok()).unwrap_or("127.0.0.1:8006");
    let proto = headers.get("x-forwarded-proto").and_then(|v| v.to_str().ok()).unwrap_or("https");
    format!("{proto}://{host}/api/v1/auth/oidc/callback")
}

async fn api_oidc_start(State(state): State<AppState>, headers: HeaderMap, Query(q): Query<OidcStartQuery>) -> impl IntoResponse {
    let redir = infer_redirect_uri(&headers);
    match state.auth.oidc_start_url(&q.realm, &redir).await {
        Ok(url) => {
            let mut out = HeaderMap::new();
            if let Ok(hv) = HeaderValue::from_str(&url) {
                out.insert(header::LOCATION, hv);
            }
            (StatusCode::FOUND, out, "").into_response()
        }
        Err(e) => (StatusCode::BAD_REQUEST, Json(json!({ "error": e }))).into_response(),
    }
}

async fn api_oidc_callback(State(state): State<AppState>, headers: HeaderMap, Query(q): Query<OidcCallbackQuery>) -> impl IntoResponse {
    let redir = infer_redirect_uri(&headers);
    match state.auth.oidc_complete_callback(&q.code, &q.state, &redir).await {
        Ok((tok, _, _)) => {
            let sec = if is_https_request(&headers) { "; Secure" } else { "" };
            let mut out = HeaderMap::new();
            if let Ok(hv) = HeaderValue::from_str(&format!("CeroSession={tok}; Path=/; HttpOnly; SameSite=Lax{sec}")) {
                out.insert(header::SET_COOKIE, hv);
            }
            out.insert(header::LOCATION, HeaderValue::from_static("/"));
            (StatusCode::FOUND, out, "").into_response()
        }
        Err(e) => (StatusCode::UNAUTHORIZED, Json(json!({ "error": e }))).into_response(),
    }
}

async fn api_get_sec_policy(State(state): State<AppState>, headers: HeaderMap) -> impl IntoResponse {
    if let Err(e) = require_auth(&state, &headers).await { return e.into_response(); }
    Json(json!({ "data": get_security_policy() })).into_response()
}

#[derive(Deserialize)]
struct SiemConfigReq {
    target: String,
}

async fn api_get_siem(State(state): State<AppState>, headers: HeaderMap) -> impl IntoResponse {
    if let Err(e) = require_admin(&state, &headers).await { return e.into_response(); }
    Json(json!({ "data": { "target": get_siem_target() } })).into_response()
}

async fn api_save_siem(State(state): State<AppState>, headers: HeaderMap, Json(req): Json<SiemConfigReq>) -> impl IntoResponse {
    let info = match require_admin(&state, &headers).await { Ok(i) => i, Err(e) => return e.into_response() };
    let res = save_siem_target(&req.target);
    record_audit(&info.username, "security-siem", "udp", res.is_ok(), &req.target);
    match res {
        Ok(target) => Json(json!({ "ok": true, "data": { "target": target } })).into_response(),
        Err(e) => (StatusCode::BAD_REQUEST, Json(json!({ "error": e }))).into_response(),
    }
}

async fn api_save_sec_policy(State(state): State<AppState>, headers: HeaderMap, Json(req): Json<SecurityPolicy>) -> impl IntoResponse {
    let info = match require_admin(&state, &headers).await { Ok(i) => i, Err(e) => return e.into_response() };
    let res = save_security_policy(req);
    record_audit(&info.username, "security-policy", "2fa", res.is_ok(), "");
    match res {
        Ok(p) => Json(json!({ "ok": true, "data": p })).into_response(),
        Err(e) => (StatusCode::BAD_REQUEST, Json(json!({ "error": e }))).into_response(),
    }
}

async fn api_list_audit(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(q): Query<AuditQuery>,
) -> impl IntoResponse {
    if let Err(e) = require_admin(&state, &headers).await { return e.into_response(); }
    let has_filter = q.action.as_deref().map(|s| !s.trim().is_empty()).unwrap_or(false)
        || q.user.as_deref().map(|s| !s.trim().is_empty()).unwrap_or(false);
    let fetch = if has_filter { 1000 } else { q.limit.unwrap_or(200).clamp(1, 1000) };
    Json(json!({ "data": filter_audit(list_audit_log(fetch), &q) })).into_response()
}

async fn api_vm_hotplug(State(state): State<AppState>, headers: HeaderMap, Path(id): Path<u32>, Json(req): Json<HotplugRequest>) -> impl IntoResponse {
    let info = match require_priv(&state, &headers, &format!("/vms/{id}"), "VM.Config.*").await {
        Ok(i) => i,
        Err(e) => return e.into_response(),
    };
    let mut msgs = Vec::new();
    if let Some(mb) = req.memory_mb {
        match qmp_hotplug_memory(id, mb).await {
            Ok(m) => msgs.push(m),
            Err(e) => return (StatusCode::BAD_REQUEST, Json(json!({ "error": e }))).into_response(),
        }
    }
    if let Some(c) = req.cores {
        match qmp_hotplug_vcpu(id, c).await {
            Ok(m) => msgs.push(m),
            Err(e) => return (StatusCode::BAD_REQUEST, Json(json!({ "error": e }))).into_response(),
        }
    }
    if let Some(gb) = req.disk_gb {
        match qmp_hotplug_disk(id, gb).await {
            Ok(m) => msgs.push(m),
            Err(e) => return (StatusCode::BAD_REQUEST, Json(json!({ "error": e }))).into_response(),
        }
    }
    if let Some(ref br) = req.nic_bridge {
        if !br.trim().is_empty() {
            match qmp_hotplug_nic(id, br, req.nic_vlan).await {
                Ok(m) => msgs.push(m),
                Err(e) => return (StatusCode::BAD_REQUEST, Json(json!({ "error": e }))).into_response(),
            }
        }
    }
    let msg = if msgs.is_empty() { "No hotplug parameters provided".into() } else { msgs.join("; ") };
    state.tasks.record_instant("vm-hotplug", &format!("vm-{id}"), &Ok(())).await;
    record_audit(&info.username, "vm-hotplug", &format!("vm-{id}"), true, &msg);
    Json(json!({ "ok": true, "message": msg })).into_response()
}

// --- PVE 9 Parity Handlers (Mappings, IPSet/Options, SDN IPAM, HA Affinity, KSM, Groups, Notify Test) ---

async fn api_list_mappings(State(state): State<AppState>, headers: HeaderMap) -> impl IntoResponse {
    if let Err(e) = require_auth(&state, &headers).await { return e.into_response(); }
    Json(json!({ "data": list_mappings() })).into_response()
}

async fn api_upsert_mapping(State(state): State<AppState>, headers: HeaderMap, Json(req): Json<ResourceMapping>) -> impl IntoResponse {
    let info = match require_admin(&state, &headers).await { Ok(i) => i, Err(e) => return e.into_response() };
    let mid = req.id.clone();
    match upsert_mapping(req) {
        Ok(list) => {
            record_audit(&info.username, "mapping-upsert", &mid, true, "");
            (StatusCode::CREATED, Json(json!({ "data": list }))).into_response()
        }
        Err(e) => (StatusCode::BAD_REQUEST, Json(json!({ "error": e }))).into_response(),
    }
}

async fn api_delete_mapping(State(state): State<AppState>, headers: HeaderMap, Path(id): Path<String>) -> impl IntoResponse {
    if let Err(e) = require_admin(&state, &headers).await { return e.into_response(); }
    match delete_mapping(&id) {
        Ok(list) => Json(json!({ "data": list })).into_response(),
        Err(e) => (StatusCode::BAD_REQUEST, Json(json!({ "error": e }))).into_response(),
    }
}

async fn api_get_ksm(State(state): State<AppState>, headers: HeaderMap) -> impl IntoResponse {
    if let Err(e) = require_auth(&state, &headers).await { return e.into_response(); }
    Json(json!({ "data": get_ksm_status() })).into_response()
}

async fn api_set_ksm(State(state): State<AppState>, headers: HeaderMap, Json(req): Json<KsmUpdateRequest>) -> impl IntoResponse {
    let info = match require_admin(&state, &headers).await { Ok(i) => i, Err(e) => return e.into_response() };
    let res = set_ksm(req.enabled, req.pages_to_scan, req.sleep_millisecs);
    record_audit(&info.username, "node-ksm", "ksm", res.is_ok(), &format!("enabled={}", req.enabled));
    match res {
        Ok(st) => Json(json!({ "ok": true, "data": st })).into_response(),
        Err(e) => (StatusCode::BAD_REQUEST, Json(json!({ "error": e }))).into_response(),
    }
}

async fn api_test_notifications(
    State(state): State<AppState>,
    headers: HeaderMap,
    body: Option<Json<TestNotifyRequest>>,
) -> impl IntoResponse {
    if let Err(e) = require_admin(&state, &headers).await { return e.into_response(); }
    let req = body.map(|Json(b)| b);
    let title = req.as_ref().and_then(|r| r.title.as_deref()).unwrap_or("Cero VE Test Alert");
    let msg = req.as_ref().and_then(|r| r.message.as_deref()).unwrap_or("Notification delivery check from Cero VE.");
    let target = req.as_ref().and_then(|r| r.target.as_deref());
    let matcher = req.as_ref().and_then(|r| r.matcher.as_deref());
    match dispatch_notification_filtered(title, msg, target, matcher).await {
        Ok(targets) => Json(json!({ "ok": true, "delivered": targets })).into_response(),
        Err(e) => (StatusCode::BAD_REQUEST, Json(json!({ "error": e }))).into_response(),
    }
}

async fn api_list_fw_ipsets(State(state): State<AppState>, headers: HeaderMap) -> impl IntoResponse {
    if let Err(e) = require_auth(&state, &headers).await { return e.into_response(); }
    Json(json!({ "data": list_ipsets() })).into_response()
}

async fn api_add_fw_ipset(State(state): State<AppState>, headers: HeaderMap, Json(req): Json<FwIpSetRequest>) -> impl IntoResponse {
    if let Err(e) = require_admin(&state, &headers).await { return e.into_response(); }
    match add_ipset(&req.name, &req.cidrs, req.comment.as_deref().unwrap_or("")) {
        Ok(list) => (StatusCode::CREATED, Json(json!({ "data": list }))).into_response(),
        Err(e) => (StatusCode::BAD_REQUEST, Json(json!({ "error": e }))).into_response(),
    }
}

async fn api_del_fw_ipset(State(state): State<AppState>, headers: HeaderMap, Path(name): Path<String>) -> impl IntoResponse {
    if let Err(e) = require_admin(&state, &headers).await { return e.into_response(); }
    match delete_ipset(&name) {
        Ok(list) => Json(json!({ "data": list })).into_response(),
        Err(e) => (StatusCode::BAD_REQUEST, Json(json!({ "error": e }))).into_response(),
    }
}

async fn api_get_fw_options(State(state): State<AppState>, headers: HeaderMap) -> impl IntoResponse {
    if let Err(e) = require_auth(&state, &headers).await { return e.into_response(); }
    Json(json!({ "data": get_fw_options() })).into_response()
}

async fn api_save_fw_options(State(state): State<AppState>, headers: HeaderMap, Json(req): Json<FwOptions>) -> impl IntoResponse {
    if let Err(e) = require_admin(&state, &headers).await { return e.into_response(); }
    match save_fw_options(req) {
        Ok(opts) => Json(json!({ "ok": true, "data": opts })).into_response(),
        Err(e) => (StatusCode::BAD_REQUEST, Json(json!({ "error": e }))).into_response(),
    }
}

#[derive(Debug, Deserialize)]
struct WafListEntryReq {
    value: String,
    comment: Option<String>,
}

#[derive(Debug, Deserialize)]
struct WafEventsQuery {
    limit: Option<usize>,
    action: Option<String>,
    risk: Option<String>,
    q: Option<String>,
}

#[derive(Debug, Deserialize)]
struct WafBanReq {
    ip: String,
    comment: Option<String>,
    sync_nft: Option<bool>,
}

async fn api_waf_overview(State(state): State<AppState>, headers: HeaderMap) -> impl IntoResponse {
    if let Err(e) = require_admin(&state, &headers).await { return e.into_response(); }
    Json(json!({ "data": cero_core::waf::get_overview() })).into_response()
}

async fn api_waf_config(State(state): State<AppState>, headers: HeaderMap) -> impl IntoResponse {
    if let Err(e) = require_admin(&state, &headers).await { return e.into_response(); }
    Json(json!({
        "data": cero_core::waf::get_config(),
        "status": cero_core::waf::get_runtime_status(),
        "stats": cero_core::waf::get_stats(),
        "temp_bans": cero_core::waf::list_temp_bans(),
    })).into_response()
}

async fn api_waf_settings(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(req): Json<cero_core::waf::WafSettingsUpdate>,
) -> impl IntoResponse {
    if let Err(e) = require_admin(&state, &headers).await { return e.into_response(); }
    match cero_core::waf::update_settings(req) {
        Ok(cfg) => Json(json!({ "ok": true, "data": cfg, "status": cero_core::waf::get_runtime_status() })).into_response(),
        Err(e) => (StatusCode::BAD_REQUEST, Json(json!({ "error": e }))).into_response(),
    }
}

async fn api_waf_threat_feed_sync(State(state): State<AppState>, headers: HeaderMap) -> impl IntoResponse {
    let info = match require_admin(&state, &headers).await { Ok(i) => i, Err(e) => return e.into_response() };
    let res = cero_core::waf::sync_threat_intel_feeds().await;
    record_audit(&info.username, "waf-threat-feed-sync", "waf", res.is_ok(), "");
    match res {
        Ok(data) => Json(json!({ "ok": true, "data": data })).into_response(),
        Err(e) => (StatusCode::BAD_REQUEST, Json(json!({ "error": e }))).into_response(),
    }
}

async fn api_waf_toggles(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(req): Json<cero_core::waf::WafRuleToggles>,
) -> impl IntoResponse {
    if let Err(e) = require_admin(&state, &headers).await { return e.into_response(); }
    match cero_core::waf::update_toggles(req) {
        Ok(cfg) => Json(json!({ "ok": true, "data": cfg })).into_response(),
        Err(e) => (StatusCode::BAD_REQUEST, Json(json!({ "error": e }))).into_response(),
    }
}

async fn api_waf_upsert_rule(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(req): Json<cero_core::waf::WafCustomRuleRequest>,
) -> impl IntoResponse {
    if let Err(e) = require_admin(&state, &headers).await { return e.into_response(); }
    match cero_core::waf::upsert_custom_rule(req) {
        Ok(cfg) => (StatusCode::CREATED, Json(json!({ "ok": true, "data": cfg }))).into_response(),
        Err(e) => (StatusCode::BAD_REQUEST, Json(json!({ "error": e }))).into_response(),
    }
}

async fn api_waf_delete_rule(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> impl IntoResponse {
    if let Err(e) = require_admin(&state, &headers).await { return e.into_response(); }
    match cero_core::waf::delete_custom_rule(&id) {
        Ok(cfg) => Json(json!({ "ok": true, "data": cfg })).into_response(),
        Err(e) => (StatusCode::BAD_REQUEST, Json(json!({ "error": e }))).into_response(),
    }
}

async fn api_waf_upsert_site(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(req): Json<cero_core::waf::WafSiteRequest>,
) -> impl IntoResponse {
    if let Err(e) = require_admin(&state, &headers).await { return e.into_response(); }
    match cero_core::waf::upsert_site(req) {
        Ok(cfg) => (StatusCode::CREATED, Json(json!({ "ok": true, "data": cfg }))).into_response(),
        Err(e) => (StatusCode::BAD_REQUEST, Json(json!({ "error": e }))).into_response(),
    }
}

async fn api_waf_delete_site(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> impl IntoResponse {
    if let Err(e) = require_admin(&state, &headers).await { return e.into_response(); }
    match cero_core::waf::delete_site(&id) {
        Ok(cfg) => Json(json!({ "ok": true, "data": cfg })).into_response(),
        Err(e) => (StatusCode::BAD_REQUEST, Json(json!({ "error": e }))).into_response(),
    }
}

async fn api_waf_add_list(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(kind): Path<String>,
    Json(req): Json<WafListEntryReq>,
) -> impl IntoResponse {
    if let Err(e) = require_admin(&state, &headers).await { return e.into_response(); }
    match cero_core::waf::add_list_entry(&kind, &req.value, req.comment.as_deref().unwrap_or("")) {
        Ok(cfg) => (StatusCode::CREATED, Json(json!({ "ok": true, "data": cfg }))).into_response(),
        Err(e) => (StatusCode::BAD_REQUEST, Json(json!({ "error": e }))).into_response(),
    }
}

async fn api_waf_delete_list(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path((kind, id)): Path<(String, String)>,
) -> impl IntoResponse {
    if let Err(e) = require_admin(&state, &headers).await { return e.into_response(); }
    match cero_core::waf::delete_list_entry(&kind, &id) {
        Ok(cfg) => Json(json!({ "ok": true, "data": cfg })).into_response(),
        Err(e) => (StatusCode::BAD_REQUEST, Json(json!({ "error": e }))).into_response(),
    }
}

async fn api_waf_events(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(q): Query<WafEventsQuery>,
) -> impl IntoResponse {
    if let Err(e) = require_admin(&state, &headers).await { return e.into_response(); }
    let limit = q.limit.unwrap_or(200);
    let action = q.action.as_deref().unwrap_or("all");
    let risk = q.risk.as_deref().unwrap_or("all");
    let needle = q.q.as_deref().unwrap_or("");
    Json(json!({ "data": cero_core::waf::read_events(limit, action, risk, needle) })).into_response()
}

async fn api_waf_clear_events(State(state): State<AppState>, headers: HeaderMap) -> impl IntoResponse {
    if let Err(e) = require_admin(&state, &headers).await { return e.into_response(); }
    match cero_core::waf::clear_events() {
        Ok(()) => Json(json!({ "ok": true })).into_response(),
        Err(e) => (StatusCode::INTERNAL_SERVER_ERROR, Json(json!({ "error": e }))).into_response(),
    }
}

async fn api_waf_ban(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(req): Json<WafBanReq>,
) -> impl IntoResponse {
    if let Err(e) = require_admin(&state, &headers).await { return e.into_response(); }
    match cero_core::waf::ban_ip_with_firewall(
        &req.ip,
        req.comment.as_deref().unwrap_or("Banned from WAF"),
        req.sync_nft.unwrap_or(true),
    ) {
        Ok((cfg, nft_synced, nft_error)) => Json(json!({
            "ok": true,
            "data": cfg,
            "nft_synced": nft_synced,
            "nft_error": nft_error,
        })).into_response(),
        Err(e) => (StatusCode::BAD_REQUEST, Json(json!({ "error": e }))).into_response(),
    }
}

async fn api_waf_delete_temp_ban(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(ip): Path<String>,
) -> impl IntoResponse {
    if let Err(e) = require_admin(&state, &headers).await { return e.into_response(); }
    match cero_core::waf::remove_temp_ban(&ip) {
        Ok(list) => Json(json!({ "ok": true, "temp_bans": list })).into_response(),
        Err(e) => (StatusCode::BAD_REQUEST, Json(json!({ "error": e }))).into_response(),
    }
}

async fn api_sdn_ipam(State(state): State<AppState>, headers: HeaderMap) -> impl IntoResponse {
    if let Err(e) = require_auth(&state, &headers).await { return e.into_response(); }
    Json(json!({ "data": list_sdn_ipam() })).into_response()
}

async fn api_sdn_ipam_allocate(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(req): Json<SdnAllocRequest>,
) -> impl IntoResponse {
    if let Err(e) = require_write(&state, &headers).await { return e.into_response(); }
    match allocate_sdn_ip(&req.vnet) {
        Ok(ip) => Json(json!({ "ok": true, "vnet": req.vnet, "ip": ip })).into_response(),
        Err(e) => (StatusCode::BAD_REQUEST, Json(json!({ "error": e }))).into_response(),
    }
}

async fn api_sdn_frr(State(state): State<AppState>, headers: HeaderMap) -> impl IntoResponse {
    if let Err(e) = require_auth(&state, &headers).await { return e.into_response(); }
    Json(json!({ "data": frr_status() })).into_response()
}

async fn api_sdn_frr_apply(State(state): State<AppState>, headers: HeaderMap) -> impl IntoResponse {
    let info = match require_admin(&state, &headers).await { Ok(i) => i, Err(e) => return e.into_response() };
    let res = apply_frr_live();
    state.tasks.record_instant("sdn-frr-apply", "frr", &res.as_ref().map(|_| ()).map_err(|e| e.clone())).await;
    match res {
        Ok(msg) => {
            record_audit(&info.username, "sdn-frr-apply", "frr", true, &msg);
            Json(json!({ "ok": true, "message": msg, "data": frr_status() })).into_response()
        }
        Err(e) => {
            record_audit(&info.username, "sdn-frr-apply", "frr", false, &e);
            (StatusCode::BAD_REQUEST, Json(json!({ "error": e }))).into_response()
        }
    }
}

#[derive(Deserialize)]
struct CephOsdActionReq {
    weight: Option<f64>,
}

async fn api_ceph_osd_action(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path((id, action)): Path<(u32, String)>,
    body: Option<Json<CephOsdActionReq>>,
) -> impl IntoResponse {
    let info = match require_admin(&state, &headers).await { Ok(i) => i, Err(e) => return e.into_response() };
    let weight = body.and_then(|b| b.weight);
    let target = format!("osd.{id}");
    let res = ceph_osd_action(id, &action, weight);
    state.tasks.record_instant(&format!("ceph-osd-{action}"), &target, &res.as_ref().map(|_| ()).map_err(|e| e.clone())).await;
    match res {
        Ok(msg) => {
            record_audit(&info.username, &format!("ceph-osd-{action}"), &target, true, &msg);
            Json(json!({ "ok": true, "message": msg })).into_response()
        }
        Err(e) => {
            record_audit(&info.username, &format!("ceph-osd-{action}"), &target, false, &e);
            (StatusCode::BAD_REQUEST, Json(json!({ "error": e }))).into_response()
        }
    }
}

async fn api_update_ceph_pool(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(name): Path<String>,
    Json(req): Json<UpdateCephPoolRequest>,
) -> impl IntoResponse {
    let info = match require_admin(&state, &headers).await { Ok(i) => i, Err(e) => return e.into_response() };
    let res = update_ceph_pool(&name, req);
    state.tasks.record_instant("ceph-pool-update", &name, &res.as_ref().map(|_| ()).map_err(|e| e.clone())).await;
    match res {
        Ok(msg) => {
            record_audit(&info.username, "ceph-pool-update", &name, true, &msg);
            Json(json!({ "ok": true, "message": msg })).into_response()
        }
        Err(e) => {
            record_audit(&info.username, "ceph-pool-update", &name, false, &e);
            (StatusCode::BAD_REQUEST, Json(json!({ "error": e }))).into_response()
        }
    }
}

async fn api_pbs_snapshots(State(state): State<AppState>, headers: HeaderMap) -> impl IntoResponse {
    if let Err(e) = require_admin(&state, &headers).await { return e.into_response(); }
    Json(json!({ "data": list_pbs_snapshots().await })).into_response()
}

#[derive(Deserialize)]
struct S3PullReq {
    name: String,
    storage: Option<String>,
}

#[derive(Deserialize)]
struct S3PruneReq {
    keep_last: usize,
}

async fn api_s3_objects(State(state): State<AppState>, headers: HeaderMap) -> impl IntoResponse {
    if let Err(e) = require_admin(&state, &headers).await { return e.into_response(); }
    Json(json!({ "data": list_s3_backups().await })).into_response()
}

async fn api_s3_pull(State(state): State<AppState>, headers: HeaderMap, Json(req): Json<S3PullReq>) -> impl IntoResponse {
    let info = match require_admin(&state, &headers).await { Ok(i) => i, Err(e) => return e.into_response() };
    let res = pull_s3_backup(req.storage.as_deref(), &req.name).await;
    record_audit(&info.username, "s3-pull", &req.name, res.is_ok(), &format!("{:?}", res.as_ref().map(|_| "ok")));
    match res {
        Ok(msg) => Json(json!({ "ok": true, "message": msg })).into_response(),
        Err(e) => (StatusCode::BAD_REQUEST, Json(json!({ "error": e }))).into_response(),
    }
}

async fn api_s3_delete(State(state): State<AppState>, headers: HeaderMap, Path(name): Path<String>) -> impl IntoResponse {
    let info = match require_admin(&state, &headers).await { Ok(i) => i, Err(e) => return e.into_response() };
    let res = delete_s3_backup(&name).await;
    record_audit(&info.username, "s3-delete", &name, res.is_ok(), "");
    match res {
        Ok(msg) => Json(json!({ "ok": true, "message": msg })).into_response(),
        Err(e) => (StatusCode::BAD_REQUEST, Json(json!({ "error": e }))).into_response(),
    }
}

async fn api_s3_prune(State(state): State<AppState>, headers: HeaderMap, Json(req): Json<S3PruneReq>) -> impl IntoResponse {
    let info = match require_admin(&state, &headers).await { Ok(i) => i, Err(e) => return e.into_response() };
    let res = prune_s3_backups(req.keep_last).await;
    record_audit(&info.username, "s3-prune", "s3", res.is_ok(), &format!("keep_last={}", req.keep_last));
    match res {
        Ok((deleted, kept)) => Json(json!({ "ok": true, "deleted": deleted, "kept": kept })).into_response(),
        Err(e) => (StatusCode::BAD_REQUEST, Json(json!({ "error": e }))).into_response(),
    }
}

async fn api_remote_objects(State(state): State<AppState>, headers: HeaderMap) -> impl IntoResponse {
    if let Err(e) = require_admin(&state, &headers).await { return e.into_response(); }
    Json(json!({ "data": list_remote_backups().await })).into_response()
}

async fn api_remote_pull(State(state): State<AppState>, headers: HeaderMap, Json(req): Json<S3PullReq>) -> impl IntoResponse {
    let info = match require_admin(&state, &headers).await { Ok(i) => i, Err(e) => return e.into_response() };
    let res = pull_remote_backup(req.storage.as_deref(), &req.name).await;
    record_audit(&info.username, "remote-pull", &req.name, res.is_ok(), "");
    match res {
        Ok(msg) => Json(json!({ "ok": true, "message": msg })).into_response(),
        Err(e) => (StatusCode::BAD_REQUEST, Json(json!({ "error": e }))).into_response(),
    }
}

async fn api_remote_delete(State(state): State<AppState>, headers: HeaderMap, Path(name): Path<String>) -> impl IntoResponse {
    let info = match require_admin(&state, &headers).await { Ok(i) => i, Err(e) => return e.into_response() };
    let res = delete_remote_backup(&name).await;
    record_audit(&info.username, "remote-delete", &name, res.is_ok(), "");
    match res {
        Ok(msg) => Json(json!({ "ok": true, "message": msg })).into_response(),
        Err(e) => (StatusCode::BAD_REQUEST, Json(json!({ "error": e }))).into_response(),
    }
}

async fn api_list_pbs_jobs(State(state): State<AppState>, headers: HeaderMap) -> impl IntoResponse {
    if let Err(e) = require_auth(&state, &headers).await { return e.into_response(); }
    Json(json!({ "data": list_pbs_jobs() })).into_response()
}

async fn api_add_pbs_job(State(state): State<AppState>, headers: HeaderMap, Json(req): Json<AddPbsJobRequest>) -> impl IntoResponse {
    let info = match require_admin(&state, &headers).await { Ok(i) => i, Err(e) => return e.into_response() };
    match add_pbs_job(req) {
        Ok(j) => {
            record_audit(&info.username, "pbs-job-add", &format!("pbs-job-{}", j.id), true, &format!("kind={} repo={}", j.kind, j.repository));
            (StatusCode::CREATED, Json(json!({ "ok": true, "data": j }))).into_response()
        }
        Err(e) => (StatusCode::BAD_REQUEST, Json(json!({ "error": e }))).into_response(),
    }
}

async fn api_delete_pbs_job(State(state): State<AppState>, headers: HeaderMap, Path(id): Path<u64>) -> impl IntoResponse {
    let info = match require_admin(&state, &headers).await { Ok(i) => i, Err(e) => return e.into_response() };
    match delete_pbs_job(id) {
        Ok(()) => {
            record_audit(&info.username, "pbs-job-del", &format!("pbs-job-{id}"), true, "");
            Json(json!({ "ok": true })).into_response()
        }
        Err(e) => (StatusCode::NOT_FOUND, Json(json!({ "error": e }))).into_response(),
    }
}

async fn api_run_pbs_job(State(state): State<AppState>, headers: HeaderMap, Path(id): Path<u64>) -> impl IntoResponse {
    let info = match require_admin(&state, &headers).await { Ok(i) => i, Err(e) => return e.into_response() };
    let res = run_pbs_job_now(id).await;
    state.tasks.record_instant("pbs-job-run", &format!("pbs-job-{id}"), &res.as_ref().map(|_| ()).map_err(|e| e.clone())).await;
    match res {
        Ok(msg) => {
            record_audit(&info.username, "pbs-job-run", &format!("pbs-job-{id}"), true, &msg);
            Json(json!({ "ok": true, "message": msg })).into_response()
        }
        Err(e) => {
            record_audit(&info.username, "pbs-job-run", &format!("pbs-job-{id}"), false, &e);
            (StatusCode::BAD_REQUEST, Json(json!({ "error": e }))).into_response()
        }
    }
}

async fn api_list_esxi_sources(State(state): State<AppState>, headers: HeaderMap) -> impl IntoResponse {
    if let Err(e) = require_auth(&state, &headers).await { return e.into_response(); }
    Json(json!({ "data": list_esxi_sources() })).into_response()
}

async fn api_upsert_esxi_source(State(state): State<AppState>, headers: HeaderMap, Json(req): Json<UpsertEsxiSourceRequest>) -> impl IntoResponse {
    let info = match require_admin(&state, &headers).await { Ok(i) => i, Err(e) => return e.into_response() };
    match upsert_esxi_source(req) {
        Ok(s) => {
            record_audit(&info.username, "esxi-source-save", &s.name, true, &format!("host={}", s.host));
            Json(json!({ "ok": true, "data": s })).into_response()
        }
        Err(e) => (StatusCode::BAD_REQUEST, Json(json!({ "error": e }))).into_response(),
    }
}

async fn api_delete_esxi_source(State(state): State<AppState>, headers: HeaderMap, Path(name): Path<String>) -> impl IntoResponse {
    let info = match require_admin(&state, &headers).await { Ok(i) => i, Err(e) => return e.into_response() };
    match delete_esxi_source(&name) {
        Ok(()) => {
            record_audit(&info.username, "esxi-source-del", &name, true, "");
            Json(json!({ "ok": true })).into_response()
        }
        Err(e) => (StatusCode::NOT_FOUND, Json(json!({ "error": e }))).into_response(),
    }
}

async fn api_list_esxi_vms(State(state): State<AppState>, headers: HeaderMap, Path(name): Path<String>) -> impl IntoResponse {
    if let Err(e) = require_admin(&state, &headers).await { return e.into_response(); }
    match list_esxi_vms(&name).await {
        Ok(vms) => Json(json!({ "data": vms })).into_response(),
        Err(e) => (StatusCode::BAD_REQUEST, Json(json!({ "error": e }))).into_response(),
    }
}

async fn api_import_esxi_vm(State(state): State<AppState>, headers: HeaderMap, Path(name): Path<String>, Json(req): Json<ImportEsxiVmRequest>) -> impl IntoResponse {
    let info = match require_admin(&state, &headers).await { Ok(i) => i, Err(e) => return e.into_response() };
    let target_label = format!("esxi:{name}");
    let res = import_esxi_vm(&name, req).await;
    state.tasks.record_instant("esxi-import", &target_label, &res.as_ref().map(|_| ()).map_err(|e| e.clone())).await;
    match res {
        Ok(vmid) => {
            record_audit(&info.username, "esxi-import", &format!("vm-{vmid}"), true, &format!("source={name}"));
            (StatusCode::CREATED, Json(json!({ "ok": true, "vmid": vmid }))).into_response()
        }
        Err(e) => {
            record_audit(&info.username, "esxi-import", &target_label, false, &e);
            (StatusCode::BAD_REQUEST, Json(json!({ "error": e }))).into_response()
        }
    }
}

async fn api_corosync_conf(State(state): State<AppState>, headers: HeaderMap) -> impl IntoResponse {
    if let Err(e) = require_admin(&state, &headers).await { return e.into_response(); }
    Json(json!({ "data": read_or_render_corosync_conf() })).into_response()
}

async fn api_ceph_diagnostics(State(state): State<AppState>, headers: HeaderMap) -> impl IntoResponse {
    if let Err(e) = require_auth(&state, &headers).await { return e.into_response(); }
    Json(json!({ "data": ceph_crush_and_logs() })).into_response()
}

#[derive(Deserialize)]
struct CephScrubRequest {
    target: Option<String>,
    deep: Option<bool>,
}

async fn api_ceph_rgw(State(state): State<AppState>, headers: HeaderMap) -> impl IntoResponse {
    if let Err(e) = require_auth(&state, &headers).await { return e.into_response(); }
    Json(json!({ "data": ceph_rgw_status() })).into_response()
}

#[derive(Deserialize)]
struct CephMirrorRequest { mode: String }

async fn api_ceph_mirror_status(State(state): State<AppState>, headers: HeaderMap, Path(pool): Path<String>) -> impl IntoResponse {
    if let Err(e) = require_auth(&state, &headers).await { return e.into_response(); }
    match tokio::task::spawn_blocking(move || cero_core::enterprise::ceph_rbd_mirror_status(&pool)).await.unwrap_or_else(|e| Err(e.to_string())) {
        Ok(data) => Json(json!({ "data": data })).into_response(),
        Err(e) => (StatusCode::BAD_REQUEST, Json(json!({ "error": e }))).into_response(),
    }
}

async fn api_ceph_mirror_set(State(state): State<AppState>, headers: HeaderMap, Path(pool): Path<String>, Json(req): Json<CephMirrorRequest>) -> impl IntoResponse {
    let info = match require_priv(&state, &headers, "/node", "Sys.Modify").await { Ok(i) => i, Err(e) => return e.into_response() };
    let p_audit = pool.clone();
    let m_audit = req.mode.clone();
    let res = tokio::task::spawn_blocking(move || cero_core::enterprise::ceph_rbd_mirror_enable(&pool, &req.mode)).await.unwrap_or_else(|e| Err(e.to_string()));
    record_audit(&info.username, "ceph-mirror", &format!("{p_audit}:{m_audit}"), res.is_ok(), res.as_deref().unwrap_or("failed"));
    match res {
        Ok(msg) => Json(json!({ "ok": true, "message": msg })).into_response(),
        Err(e) => (StatusCode::BAD_REQUEST, Json(json!({ "error": e }))).into_response(),
    }
}

async fn api_ceph_scrub(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(req): Json<CephScrubRequest>,
) -> impl IntoResponse {
    if let Err(e) = require_admin(&state, &headers).await { return e.into_response(); }
    match ceph_scrub(req.target.as_deref().unwrap_or("all"), req.deep.unwrap_or(false)) {
        Ok(msg) => {
            state.tasks.record_instant("ceph-scrub", req.target.as_deref().unwrap_or("all"), &Ok(())).await;
            Json(json!({ "ok": true, "message": msg })).into_response()
        }
        Err(e) => (StatusCode::BAD_REQUEST, Json(json!({ "error": e }))).into_response(),
    }
}

#[derive(Deserialize)]
struct VmBitmapRequest {
    action: String,
    device: Option<String>,
    bitmap: String,
}

#[derive(Deserialize)]
struct VmIncBackupRequest {
    device: Option<String>,
    bitmap: String,
    storage: Option<String>,
}

async fn api_vm_backup_bitmap(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(id): Path<u32>,
    Json(req): Json<VmBitmapRequest>,
) -> impl IntoResponse {
    if let Err(e) = require_priv(&state, &headers, &format!("/vms/{id}"), "VM.Backup").await {
        return e.into_response();
    }
    let dev = req.device.as_deref().unwrap_or("drive0");
    match vm_dirty_bitmap_op(id, &req.action, dev, &req.bitmap).await {
        Ok(msg) => Json(json!({ "ok": true, "message": msg })).into_response(),
        Err(e) => (StatusCode::BAD_REQUEST, Json(json!({ "error": e }))).into_response(),
    }
}

async fn api_vm_backup_incremental(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(id): Path<u32>,
    Json(req): Json<VmIncBackupRequest>,
) -> impl IntoResponse {
    let info = match require_priv(&state, &headers, &format!("/vms/{id}"), "VM.Backup").await {
        Ok(i) => i,
        Err(e) => return e.into_response(),
    };
    if !can_access_storage(&info, req.storage.as_deref(), true) {
        return (StatusCode::FORBIDDEN, Json(json!({ "error": "Datastore permission denied" }))).into_response();
    }
    let dev = req.device.as_deref().unwrap_or("drive0");
    match create_vm_incremental_backup(id, req.storage.as_deref(), dev, &req.bitmap).await {
        Ok(name) => {
            state.tasks.record_instant("vzdump-inc", &id.to_string(), &Ok(())).await;
            (StatusCode::CREATED, Json(json!({ "ok": true, "name": name }))).into_response()
        }
        Err(e) => (StatusCode::BAD_REQUEST, Json(json!({ "error": e }))).into_response(),
    }
}

#[derive(Deserialize)]
struct SriovRequest {
    bdf: String,
    numvfs: u32,
}

async fn api_vm_machine_types(State(state): State<AppState>, headers: HeaderMap) -> impl IntoResponse {
    if let Err(e) = require_auth(&state, &headers).await { return e.into_response(); }
    Json(json!({ "data": list_qemu_machine_types() })).into_response()
}

async fn api_support_bundle(State(state): State<AppState>, headers: HeaderMap) -> impl IntoResponse {
    let info = match require_priv(&state, &headers, "/node", "Sys.Audit").await { Ok(i) => i, Err(e) => return e.into_response() };
    record_audit(&info.username, "support-bundle", "node", true, "generated");
    Json(json!({ "data": collect_support_bundle() })).into_response()
}

async fn api_list_sriov(State(state): State<AppState>, headers: HeaderMap) -> impl IntoResponse {
    if let Err(e) = require_auth(&state, &headers).await { return e.into_response(); }
    Json(json!({ "data": { "sriov": list_sriov_devices(), "mdev": list_mdev_devices() } })).into_response()
}

async fn api_set_sriov(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(req): Json<SriovRequest>,
) -> impl IntoResponse {
    let info = match require_admin(&state, &headers).await { Ok(i) => i, Err(e) => return e.into_response() };
    let res = set_sriov_numvfs(&req.bdf, req.numvfs);
    record_audit(&info.username, "sriov-set", &req.bdf, res.is_ok(), &format!("numvfs={}", req.numvfs));
    match res {
        Ok(msg) => Json(json!({ "ok": true, "message": msg })).into_response(),
        Err(e) => (StatusCode::BAD_REQUEST, Json(json!({ "error": e }))).into_response(),
    }
}

async fn api_verify_backup(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(req): Json<BackupVerifyRequest>,
) -> impl IntoResponse {
    let info = match require_auth(&state, &headers).await { Ok(i) => i, Err(e) => return e.into_response() };
    if !can_access_storage(&info, req.storage.as_deref(), false) {
        return (StatusCode::FORBIDDEN, Json(json!({ "error": format!("ACL denied for /storage/{}", req.storage.as_deref().unwrap_or("local")) }))).into_response();
    }
    let res = verify_backup_in(req.storage.as_deref(), &req.name).await;
    state.tasks.record_instant("backup-verify", &req.name, &res.as_ref().map(|_| ()).map_err(|e| e.clone())).await;
    match res {
        Ok(msg) => Json(json!({ "ok": true, "message": msg })).into_response(),
        Err(e) => (StatusCode::BAD_REQUEST, Json(json!({ "error": e }))).into_response(),
    }
}

#[derive(Deserialize)]
struct DedupPutRequest { snap_id: String, source_file: String }
#[derive(Deserialize)]
struct DedupRestoreRequest { dest_file: String }

fn dedup_allowed_src(raw: &str) -> Result<std::path::PathBuf, String> {
    let p = std::path::Path::new(raw.trim()).canonicalize().map_err(|e| format!("Invalid source_file: {e}"))?;
    if !p.starts_with("/var/lib/cero-ve/backups") && !p.starts_with("/var/lib/cero-ve/images") {
        return Err("source_file must reside under /var/lib/cero-ve/backups or /var/lib/cero-ve/images".into());
    }
    Ok(p)
}

fn dedup_allowed_dst(raw: &str) -> Result<std::path::PathBuf, String> {
    let t = raw.trim();
    if t.contains("..") || t.contains('\0') {
        return Err("Invalid dest_file".into());
    }
    let p = std::path::PathBuf::from(t);
    let parent = p.parent().ok_or("Missing dest_file parent")?.canonicalize().map_err(|e| format!("Invalid dest_file parent: {e}"))?;
    if !parent.starts_with("/var/lib/cero-ve/backups") {
        return Err("dest_file must reside under /var/lib/cero-ve/backups".into());
    }
    let fname = p.file_name().ok_or("Missing dest_file filename")?;
    Ok(parent.join(fname))
}

async fn api_list_dedup(State(state): State<AppState>, headers: HeaderMap) -> impl IntoResponse {
    if let Err(e) = require_auth(&state, &headers).await { return e.into_response(); }
    let list = cero_core::backup::dedup_list_manifests(std::path::Path::new(cero_core::backup::DEDUP_DEFAULT_ROOT));
    Json(json!({ "data": list })).into_response()
}

async fn api_put_dedup(State(state): State<AppState>, headers: HeaderMap, Json(req): Json<DedupPutRequest>) -> impl IntoResponse {
    let info = match require_priv(&state, &headers, "/storage", "Sys.Modify").await { Ok(i) => i, Err(e) => return e.into_response() };
    let src = match dedup_allowed_src(&req.source_file) {
        Ok(p) => p,
        Err(e) => return (StatusCode::BAD_REQUEST, Json(json!({ "error": e }))).into_response(),
    };
    let sid = req.snap_id.clone();
    let res = tokio::task::spawn_blocking(move || {
        cero_core::backup::dedup_put_file(
            std::path::Path::new(cero_core::backup::DEDUP_DEFAULT_ROOT),
            &req.snap_id,
            &src,
            cero_core::backup::DEDUP_CHUNK_SIZE,
        )
    }).await.unwrap_or_else(|e| Err(e.to_string()));
    record_audit(&info.username, "backup-dedup-put", &sid, res.is_ok(), "");
    match res {
        Ok(m) => (StatusCode::CREATED, Json(json!({ "data": m }))).into_response(),
        Err(e) => (StatusCode::BAD_REQUEST, Json(json!({ "error": e }))).into_response(),
    }
}

async fn api_restore_dedup(State(state): State<AppState>, headers: HeaderMap, Path(snap_id): Path<String>, Json(req): Json<DedupRestoreRequest>) -> impl IntoResponse {
    let info = match require_priv(&state, &headers, "/storage", "Sys.Modify").await { Ok(i) => i, Err(e) => return e.into_response() };
    let dst = match dedup_allowed_dst(&req.dest_file) {
        Ok(p) => p,
        Err(e) => return (StatusCode::BAD_REQUEST, Json(json!({ "error": e }))).into_response(),
    };
    let sid = snap_id.clone();
    let res = tokio::task::spawn_blocking(move || {
        cero_core::backup::dedup_restore_file(
            std::path::Path::new(cero_core::backup::DEDUP_DEFAULT_ROOT),
            &snap_id,
            &dst,
        )
    }).await.unwrap_or_else(|e| Err(e.to_string()));
    record_audit(&info.username, "backup-dedup-restore", &sid, res.is_ok(), "");
    match res {
        Ok(bytes) => Json(json!({ "ok": true, "bytes": bytes })).into_response(),
        Err(e) => (StatusCode::BAD_REQUEST, Json(json!({ "error": e }))).into_response(),
    }
}

async fn api_del_dedup(State(state): State<AppState>, headers: HeaderMap, Path(snap_id): Path<String>) -> impl IntoResponse {
    let info = match require_priv(&state, &headers, "/storage", "Sys.Modify").await { Ok(i) => i, Err(e) => return e.into_response() };
    let res = cero_core::backup::dedup_delete_manifest(std::path::Path::new(cero_core::backup::DEDUP_DEFAULT_ROOT), &snap_id);
    record_audit(&info.username, "backup-dedup-delete", &snap_id, res.is_ok(), "");
    match res {
        Ok(()) => Json(json!({ "ok": true })).into_response(),
        Err(e) => (StatusCode::BAD_REQUEST, Json(json!({ "error": e }))).into_response(),
    }
}

#[derive(Deserialize)]
struct DedupPullRequest { peer: String, snap_id: String }

async fn api_get_dedup_manifest(State(state): State<AppState>, headers: HeaderMap, Path(snap_id): Path<String>) -> impl IntoResponse {
    if let Err(e) = require_auth(&state, &headers).await { return e.into_response(); }
    match cero_core::backup::dedup_get_manifest(std::path::Path::new(cero_core::backup::DEDUP_DEFAULT_ROOT), &snap_id) {
        Ok(m) => Json(json!({ "data": m })).into_response(),
        Err(e) => (StatusCode::NOT_FOUND, Json(json!({ "error": e }))).into_response(),
    }
}

async fn api_get_dedup_chunk(State(state): State<AppState>, headers: HeaderMap, Path(hash): Path<String>) -> impl IntoResponse {
    if let Err(e) = require_auth(&state, &headers).await { return e.into_response(); }
    match tokio::task::spawn_blocking(move || cero_core::backup::dedup_read_chunk(std::path::Path::new(cero_core::backup::DEDUP_DEFAULT_ROOT), &hash))
        .await
        .unwrap_or_else(|e| Err(e.to_string()))
    {
        Ok(bytes) => ([(header::CONTENT_TYPE, "application/octet-stream")], bytes).into_response(),
        Err(e) => (StatusCode::NOT_FOUND, Json(json!({ "error": e }))).into_response(),
    }
}

#[derive(Deserialize)]
struct DedupLockRequest {
    #[serde(default)]
    retain_days: u64,
    #[serde(default)]
    immutable_until: u64,
}

#[derive(Deserialize)]
struct DedupPullJobRequest {
    id: String,
    peer: String,
    snap_id: String,
    #[serde(default = "default_pull_interval")]
    interval_mins: u64,
}

fn default_pull_interval() -> u64 { 60 }

async fn api_lock_dedup(State(state): State<AppState>, headers: HeaderMap, Path(snap_id): Path<String>, Json(req): Json<DedupLockRequest>) -> impl IntoResponse {
    let info = match require_priv(&state, &headers, "/storage", "Sys.Modify").await { Ok(i) => i, Err(e) => return e.into_response() };
    let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap_or_default().as_secs();
    let until = if req.immutable_until > 0 { req.immutable_until } else { now.saturating_add(req.retain_days.clamp(1, 3650) * 86_400) };
    let res = cero_core::backup::dedup_set_immutable(std::path::Path::new(cero_core::backup::DEDUP_DEFAULT_ROOT), &snap_id, until);
    record_audit(&info.username, "backup-dedup-lock", &snap_id, res.is_ok(), &format!("until={until}"));
    match res {
        Ok(m) => Json(json!({ "ok": true, "data": m })).into_response(),
        Err(e) => (StatusCode::BAD_REQUEST, Json(json!({ "error": e }))).into_response(),
    }
}

async fn api_list_dedup_pull_jobs(State(state): State<AppState>, headers: HeaderMap) -> impl IntoResponse {
    if let Err(e) = require_auth(&state, &headers).await { return e.into_response(); }
    Json(json!({ "data": cero_core::backup::list_dedup_pull_jobs() })).into_response()
}

async fn api_add_dedup_pull_job(State(state): State<AppState>, headers: HeaderMap, Json(req): Json<DedupPullJobRequest>) -> impl IntoResponse {
    let info = match require_priv(&state, &headers, "/storage", "Sys.Modify").await { Ok(i) => i, Err(e) => return e.into_response() };
    let res = cero_core::backup::add_dedup_pull_job(&req.id, &req.peer, &req.snap_id, req.interval_mins);
    record_audit(&info.username, "backup-dedup-pull-job-add", &req.id, res.is_ok(), "");
    match res {
        Ok(j) => (StatusCode::CREATED, Json(json!({ "ok": true, "data": j }))).into_response(),
        Err(e) => (StatusCode::BAD_REQUEST, Json(json!({ "error": e }))).into_response(),
    }
}

async fn api_del_dedup_pull_job(State(state): State<AppState>, headers: HeaderMap, Path(id): Path<String>) -> impl IntoResponse {
    let info = match require_priv(&state, &headers, "/storage", "Sys.Modify").await { Ok(i) => i, Err(e) => return e.into_response() };
    let res = cero_core::backup::delete_dedup_pull_job(&id);
    record_audit(&info.username, "backup-dedup-pull-job-del", &id, res.is_ok(), "");
    match res {
        Ok(()) => Json(json!({ "ok": true })).into_response(),
        Err(e) => (StatusCode::BAD_REQUEST, Json(json!({ "error": e }))).into_response(),
    }
}

async fn api_run_dedup_pull_job(State(state): State<AppState>, headers: HeaderMap, Path(id): Path<String>) -> impl IntoResponse {
    let info = match require_priv(&state, &headers, "/storage", "Sys.Modify").await { Ok(i) => i, Err(e) => return e.into_response() };
    let Some(job) = cero_core::backup::list_dedup_pull_jobs().into_iter().find(|j| j.id == id) else {
        return (StatusCode::NOT_FOUND, Json(json!({ "error": format!("Job '{id}' not found") }))).into_response();
    };
    let res = cero_core::cluster::pull_dedup_snapshot(&job.peer, &job.snap_id).await;
    cero_core::backup::record_dedup_pull_job_result(&id, if res.is_ok() { "ok" } else { res.as_ref().err().map(String::as_str).unwrap_or("error") });
    record_audit(&info.username, "backup-dedup-pull-job-run", &id, res.is_ok(), "");
    match res {
        Ok(v) => Json(json!({ "ok": true, "data": v })).into_response(),
        Err(e) => (StatusCode::BAD_REQUEST, Json(json!({ "error": e }))).into_response(),
    }
}

async fn api_pull_dedup(State(state): State<AppState>, headers: HeaderMap, Json(req): Json<DedupPullRequest>) -> impl IntoResponse {
    let info = match require_priv(&state, &headers, "/storage", "Sys.Modify").await { Ok(i) => i, Err(e) => return e.into_response() };
    let target = format!("{}:{}", req.peer, req.snap_id);
    let res = cero_core::cluster::pull_dedup_snapshot(&req.peer, &req.snap_id).await;
    record_audit(&info.username, "backup-dedup-pull", &target, res.is_ok(), "");
    match res {
        Ok(v) => Json(json!({ "data": v })).into_response(),
        Err(e) => (StatusCode::BAD_REQUEST, Json(json!({ "error": e }))).into_response(),
    }
}

async fn api_gc_dedup(State(state): State<AppState>, headers: HeaderMap) -> impl IntoResponse {
    let info = match require_priv(&state, &headers, "/storage", "Sys.Modify").await { Ok(i) => i, Err(e) => return e.into_response() };
    let res = tokio::task::spawn_blocking(|| {
        cero_core::backup::dedup_gc(std::path::Path::new(cero_core::backup::DEDUP_DEFAULT_ROOT))
    }).await.unwrap_or_else(|e| Err(e.to_string()));
    record_audit(&info.username, "backup-dedup-gc", "dedup-store", res.is_ok(), "");
    match res {
        Ok(rep) => Json(json!({ "data": rep })).into_response(),
        Err(e) => (StatusCode::BAD_REQUEST, Json(json!({ "error": e }))).into_response(),
    }
}

async fn api_prune_backups(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(req): Json<BackupPruneRequest>,
) -> impl IntoResponse {
    let info = if req.dry_run {
        match require_auth(&state, &headers).await { Ok(i) => i, Err(e) => return e.into_response() }
    } else {
        match require_write(&state, &headers).await { Ok(i) => i, Err(e) => return e.into_response() }
    };
    if !can_access_storage(&info, req.storage.as_deref(), !req.dry_run) {
        return (StatusCode::FORBIDDEN, Json(json!({ "error": format!("ACL denied for /storage/{}", req.storage.as_deref().unwrap_or("local")) }))).into_response();
    }
    let st = req.storage.clone();
    let dry = req.dry_run;
    let res = tokio::task::spawn_blocking(move || {
        prune_backups_in(
            st.as_deref(),
            dry,
            req.keep_last,
            req.keep_daily,
            req.keep_weekly,
            req.keep_monthly,
            req.keep_yearly,
        )
    })
    .await
    .map_err(|e| e.to_string())
    .and_then(|r| r);
    if !dry {
        state.tasks.record_instant("backup-prune", req.storage.as_deref().unwrap_or("local"), &res.as_ref().map(|_| ()).map_err(|e| e.clone())).await;
        record_audit(&info.username, "backup-prune", req.storage.as_deref().unwrap_or("local"), res.is_ok(), "");
    }
    match res {
        Ok((pruned, kept)) => Json(json!({ "ok": true, "dry_run": dry, "pruned": pruned, "kept": kept })).into_response(),
        Err(e) => (StatusCode::BAD_REQUEST, Json(json!({ "error": e }))).into_response(),
    }
}

async fn api_list_ha_affinity(State(state): State<AppState>, headers: HeaderMap) -> impl IntoResponse {
    if let Err(e) = require_auth(&state, &headers).await { return e.into_response(); }
    Json(json!({ "data": list_ha_affinity() })).into_response()
}

async fn api_upsert_ha_affinity(State(state): State<AppState>, headers: HeaderMap, Json(req): Json<UpsertHaAffinityRequest>) -> impl IntoResponse {
    if let Err(e) = require_admin(&state, &headers).await { return e.into_response(); }
    match upsert_ha_affinity(req) {
        Ok(list) => (StatusCode::CREATED, Json(json!({ "data": list }))).into_response(),
        Err(e) => (StatusCode::BAD_REQUEST, Json(json!({ "error": e }))).into_response(),
    }
}

async fn api_delete_ha_affinity(State(state): State<AppState>, headers: HeaderMap, Path(name): Path<String>) -> impl IntoResponse {
    if let Err(e) = require_admin(&state, &headers).await { return e.into_response(); }
    match delete_ha_affinity(&name) {
        Ok(list) => Json(json!({ "data": list })).into_response(),
        Err(e) => (StatusCode::BAD_REQUEST, Json(json!({ "error": e }))).into_response(),
    }
}

async fn api_list_groups(State(state): State<AppState>, headers: HeaderMap) -> impl IntoResponse {
    if let Err(e) = require_auth(&state, &headers).await { return e.into_response(); }
    Json(json!({ "data": list_groups() })).into_response()
}

async fn api_upsert_group(State(state): State<AppState>, headers: HeaderMap, Json(req): Json<UpsertGroupRequest>) -> impl IntoResponse {
    if let Err(e) = require_admin(&state, &headers).await { return e.into_response(); }
    match upsert_group(req) {
        Ok(list) => (StatusCode::CREATED, Json(json!({ "data": list }))).into_response(),
        Err(e) => (StatusCode::BAD_REQUEST, Json(json!({ "error": e }))).into_response(),
    }
}

async fn api_delete_group(State(state): State<AppState>, headers: HeaderMap, Path(name): Path<String>) -> impl IntoResponse {
    if let Err(e) = require_admin(&state, &headers).await { return e.into_response(); }
    match delete_group(&name) {
        Ok(list) => Json(json!({ "data": list })).into_response(),
        Err(e) => (StatusCode::BAD_REQUEST, Json(json!({ "error": e }))).into_response(),
    }
}

async fn api_cluster_proxy_upload(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(q): Query<PeerPathQuery>,
    mut multipart: Multipart,
) -> impl IntoResponse {
    if let Err(e) = cero_core::cluster::validate_peer_proxy_path(&q.path) {
        return (StatusCode::BAD_REQUEST, Json(json!({ "error": e }))).into_response();
    }
    let info = match require_pve_admin(&state, &headers).await { Ok(i) => i, Err(e) => return e.into_response() };
    if !peer_proxy_path_allowed(&info, "POST", &q.path) {
        return (StatusCode::FORBIDDEN, Json(json!({ "error": format!("ACL denied for peer upload {}", q.path) }))).into_response();
    }
    let cookie = headers.get(header::COOKIE).and_then(|v| v.to_str().ok());
    let auth = headers.get(header::AUTHORIZATION).and_then(|v| v.to_str().ok());
    if let Ok(Some(field)) = multipart.next_field().await {
        let fname = field.file_name().unwrap_or("upload.bin").to_string();
        let Ok(bytes) = field.bytes().await else {
            return (StatusCode::BAD_REQUEST, Json(json!({ "error": "Failed reading uploaded file bytes" }))).into_response();
        };
        let res = proxy_peer_upload(&q.node, &q.path, &bytes, &fname, cookie, auth).await;
        record_audit(&info.username, "peer-proxy-upload", &format!("{}:{}", q.node, q.path), res.is_ok(), &fname);
        return match res {
            Ok(v) => Json(v).into_response(),
            Err(e) => (StatusCode::BAD_GATEWAY, Json(json!({ "error": e }))).into_response(),
        };
    }
    (StatusCode::BAD_REQUEST, Json(json!({ "error": "No multipart file uploaded" }))).into_response()
}

async fn api_cluster_proxy_download(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(q): Query<PeerPathQuery>,
) -> impl IntoResponse {
    if let Err(e) = cero_core::cluster::validate_peer_proxy_path(&q.path) {
        return (StatusCode::BAD_REQUEST, Json(json!({ "error": e }))).into_response();
    }
    let info = match require_auth(&state, &headers).await { Ok(i) => i, Err(e) => return e.into_response() };
    if !peer_proxy_path_allowed(&info, "GET", &q.path) {
        return (StatusCode::FORBIDDEN, Json(json!({ "error": format!("ACL denied for peer download {}", q.path) }))).into_response();
    }
    let cookie = headers.get(header::COOKIE).and_then(|v| v.to_str().ok());
    let auth = headers.get(header::AUTHORIZATION).and_then(|v| v.to_str().ok());
    match proxy_peer_download_bytes(&q.node, &q.path, cookie, auth).await {
        Ok((bytes, ctype)) => {
            let ct = ctype.unwrap_or_else(|| "application/octet-stream".into());
            let mut hdr = HeaderMap::new();
            if let Ok(hv) = HeaderValue::from_str(&ct) {
                hdr.insert(header::CONTENT_TYPE, hv);
            }
            let base = q.path.split('?').next().unwrap_or(&q.path);
            let fname = base
                .trim_end_matches("/download")
                .rsplit('/')
                .next()
                .filter(|s| !s.is_empty() && s.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_')))
                .unwrap_or("download.bin");
            if let Ok(disp) = HeaderValue::from_str(&format!("attachment; filename=\"{fname}\"")) {
                hdr.insert(header::CONTENT_DISPOSITION, disp);
            }
            (StatusCode::OK, hdr, Body::from(bytes)).into_response()
        }
        Err(e) => (StatusCode::BAD_GATEWAY, Json(json!({ "error": e }))).into_response(),
    }
}

async fn api_cluster_tasks(State(state): State<AppState>, headers: HeaderMap) -> impl IntoResponse {
    if let Err(e) = require_auth(&state, &headers).await { return e.into_response(); }
    let local_host = fs::read_to_string("/etc/hostname").map(|s| s.trim().to_string()).unwrap_or_else(|_| "cerove".into());
    let mut merged: Vec<serde_json::Value> = Vec::new();
    for t in state.tasks.list().await {
        if let Ok(mut v) = serde_json::to_value(&t) {
            if let Some(obj) = v.as_object_mut() {
                obj.insert("node".into(), json!(local_host));
            }
            merged.push(v);
        }
    }
    if let Some(cl) = load_cluster() {
        let cookie = headers.get(header::COOKIE).and_then(|v| v.to_str().ok());
        let auth = headers.get(header::AUTHORIZATION).and_then(|v| v.to_str().ok());
        for peer in cl.nodes.into_iter().filter(|n| n.name != local_host) {
            if let Ok(resp) = proxy_peer_api(&peer.name, "GET", "/api/v1/tasks", None, cookie, auth).await {
                if let Some(arr) = resp.get("data").and_then(|d| d.as_array()) {
                    for item in arr {
                        let mut v = item.clone();
                        if let Some(obj) = v.as_object_mut() {
                            obj.insert("node".into(), json!(peer.name));
                        }
                        merged.push(v);
                    }
                }
            }
        }
    }
    merged.sort_by(|a, b| {
        let ta = a.get("started_at").and_then(|x| x.as_u64()).unwrap_or(0);
        let tb = b.get("started_at").and_then(|x| x.as_u64()).unwrap_or(0);
        tb.cmp(&ta)
    });
    merged.truncate(200);
    Json(json!({ "data": merged })).into_response()
}

async fn api_get_ha_maintenance(State(state): State<AppState>, headers: HeaderMap) -> impl IntoResponse {
    if let Err(e) = require_auth(&state, &headers).await { return e.into_response(); }
    Json(json!({ "data": get_ha_maintenance() })).into_response()
}

async fn api_set_ha_maintenance(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(req): Json<HaMaintRequest>,
) -> impl IntoResponse {
    if let Err(e) = require_admin(&state, &headers).await { return e.into_response(); }
    match set_ha_maintenance(&req.node, req.enabled) {
        Ok(st) => {
            let act = if req.enabled { "ha-maint-enable" } else { "ha-maint-disable" };
            let evacuated = if req.enabled {
                evacuate_node_ha_guests(&req.node).await
            } else {
                Vec::new()
            };
            state.tasks.record_instant(act, &req.node, &Ok(())).await;
            Json(json!({ "ok": true, "data": st, "evacuated": evacuated })).into_response()
        }
        Err(e) => (StatusCode::BAD_REQUEST, Json(json!({ "error": e }))).into_response(),
    }
}

async fn api_get_metrics_config(State(state): State<AppState>, headers: HeaderMap) -> impl IntoResponse {
    if let Err(e) = require_auth(&state, &headers).await { return e.into_response(); }
    let mut cfg = get_metric_server_config();
    if !cfg.token.is_empty() {
        cfg.token = "********".into();
    }
    Json(json!({ "data": cfg })).into_response()
}

async fn api_save_metrics_config(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(mut cfg): Json<MetricServerConfig>,
) -> impl IntoResponse {
    if let Err(e) = require_admin(&state, &headers).await { return e.into_response(); }
    if cfg.token == "********" {
        cfg.token = get_metric_server_config().token;
    }
    match save_metric_server_config(cfg) {
        Ok(mut saved) => {
            if !saved.token.is_empty() {
                saved.token = "********".into();
            }
            Json(json!({ "ok": true, "data": saved })).into_response()
        }
        Err(e) => (StatusCode::BAD_REQUEST, Json(json!({ "error": e }))).into_response(),
    }
}

async fn api_ceph_join(State(state): State<AppState>, headers: HeaderMap) -> impl IntoResponse {
    let info = match require_admin(&state, &headers).await { Ok(i) => i, Err(e) => return e.into_response() };
    let res = sync_ceph_to_cluster().await;
    record_audit(&info.username, "ceph-join", "cluster", res.is_ok(), "");
    match res {
        Ok(cnt) => Json(json!({ "ok": true, "message": format!("Joined {cnt} peer node(s) to Ceph cluster"), "joined": cnt })).into_response(),
        Err(e) => (StatusCode::BAD_REQUEST, Json(json!({ "error": e }))).into_response(),
    }
}

async fn api_list_ceph_osds(State(state): State<AppState>, headers: HeaderMap) -> impl IntoResponse {
    if let Err(e) = require_auth(&state, &headers).await { return e.into_response(); }
    let data = tokio::task::spawn_blocking(list_ceph_osds).await.unwrap_or_default();
    Json(json!({ "data": data })).into_response()
}

async fn api_delete_ceph_pool(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(name): Path<String>,
) -> impl IntoResponse {
    let info = match require_admin(&state, &headers).await { Ok(i) => i, Err(e) => return e.into_response() };
    let res = delete_ceph_pool(&name);
    record_audit(&info.username, "ceph-pool-delete", &name, res.is_ok(), "");
    match res {
        Ok(msg) => Json(json!({ "ok": true, "message": msg })).into_response(),
        Err(e) => (StatusCode::BAD_REQUEST, Json(json!({ "error": e }))).into_response(),
    }
}

async fn api_zfs_snap_action(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(req): Json<ZfsSnapActionRequest>,
) -> impl IntoResponse {
    if let Err(e) = require_admin(&state, &headers).await { return e.into_response(); }
    let res = zfs_snapshot_action(&req.target, &req.action);
    state.tasks.record_instant(&format!("zfs-snap-{}", req.action), &req.target, &res.as_ref().map(|_| ()).map_err(|e| e.clone())).await;
    match res {
        Ok(msg) => Json(json!({ "ok": true, "message": msg })).into_response(),
        Err(e) => (StatusCode::BAD_REQUEST, Json(json!({ "error": e }))).into_response(),
    }
}

async fn api_revert_vm_pending(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(id): Path<u32>,
) -> impl IntoResponse {
    if let Err(e) = require_priv(&state, &headers, &format!("/vms/{id}"), "VM.Config.*").await {
        return e.into_response();
    }
    match revert_vm_pending(id) {
        Ok(cfg) => Json(json!({ "ok": true, "data": cfg })).into_response(),
        Err(e) => (StatusCode::BAD_REQUEST, Json(json!({ "error": e }))).into_response(),
    }
}

async fn api_vm_agent_action(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path((id, action)): Path<(u32, String)>,
) -> impl IntoResponse {
    let need = if matches!(action.as_str(), "shutdown" | "reboot" | "fsfreeze" | "fsthaw" | "fstrim") {
        "VM.PowerMgmt"
    } else {
        "VM.Audit"
    };
    if let Err(e) = require_priv(&state, &headers, &format!("/vms/{id}"), need).await {
        return e.into_response();
    }
    match qga_exec(id, &action).await {
        Ok(val) => Json(json!({ "ok": true, "data": val })).into_response(),
        Err(e) => (StatusCode::BAD_REQUEST, Json(json!({ "error": e }))).into_response(),
    }
}

async fn api_dump_vm_cloudinit(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(id): Path<u32>,
) -> impl IntoResponse {
    if let Err(e) = require_priv(&state, &headers, &format!("/vms/{id}"), "VM.Audit").await {
        return e.into_response();
    }
    match dump_cloudinit_config(id) {
        Ok(val) => Json(json!({ "data": val })).into_response(),
        Err(e) => (StatusCode::BAD_REQUEST, Json(json!({ "error": e }))).into_response(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn mk_task(id: &str, action: &str, target: &str, status: &str, user: &str, output: &str) -> cero_core::tasks::TaskEntry {
        cero_core::tasks::TaskEntry {
            id: id.into(),
            action: action.into(),
            target: target.into(),
            status: status.into(),
            started_at: 1,
            finished_at: Some(2),
            output: output.into(),
            node: "n1".into(),
            user: user.into(),
            pid: None,
        }
    }

    fn mk_audit(user: &str, action: &str, target: &str) -> cero_core::auth::AuditEvent {
        cero_core::auth::AuditEvent {
            ts: 1,
            user: user.into(),
            action: action.into(),
            target: target.into(),
            ok: true,
            detail: String::new(),
        }
    }

    #[test]
    fn test_filter_tasks_status_query_limit() {
        let rows = vec![
            mk_task("UPID:1", "vm-create", "vm-100", "ok", "root", "done"),
            mk_task("UPID:2", "vm-start", "vm-100", "error", "ops", "oom"),
            mk_task("UPID:3", "ct-start", "ct-10", "error", "root", "failed"),
        ];
        let all = filter_tasks(rows.clone(), &TasksQuery::default());
        assert_eq!(all.len(), 3);
        let errs = filter_tasks(rows.clone(), &TasksQuery { status: Some("ERROR".into()), ..Default::default() });
        assert_eq!(errs.len(), 2);
        let q = filter_tasks(rows.clone(), &TasksQuery { query: Some("oom".into()), ..Default::default() });
        assert_eq!(q.len(), 1);
        assert_eq!(q[0].id, "UPID:2");
        let lim = filter_tasks(rows, &TasksQuery { status: Some("error".into()), limit: Some(1), ..Default::default() });
        assert_eq!(lim.len(), 1);
        assert_eq!(lim[0].id, "UPID:2");
    }

    #[test]
    fn test_filter_audit_action_user_limit() {
        let rows = vec![
            mk_audit("root", "login", "auth"),
            mk_audit("ops", "vm-start", "vm-100"),
            mk_audit("root", "vm-delete", "vm-100"),
        ];
        let by_user = filter_audit(rows.clone(), &AuditQuery { user: Some("ROOT".into()), ..Default::default() });
        assert_eq!(by_user.len(), 2);
        let by_act = filter_audit(rows.clone(), &AuditQuery { action: Some("vm-".into()), user: Some("root".into()), ..Default::default() });
        assert_eq!(by_act.len(), 1);
        assert_eq!(by_act[0].action, "vm-delete");
        let lim = filter_audit(rows, &AuditQuery { limit: Some(2), ..Default::default() });
        assert_eq!(lim.len(), 2);
    }

    #[test]
    fn test_openapi_spec_and_params() {
        let spec = build_openapi_spec();
        assert_eq!(spec["openapi"], "3.1.0");
        let paths = spec["paths"].as_object().unwrap();
        assert!(paths.contains_key("/api/v1/openapi.json"));
        assert!(paths.contains_key("/api2/json/version"));
        assert!(paths.contains_key("/api2/json/nodes/{node}/lxc/{name}/status/current"));
        let p = extract_path_params("/api2/json/nodes/{node}/qemu/{id}/status/current");
        assert_eq!(p.len(), 2);
        assert_eq!(p[0]["name"], "node");
        assert_eq!(p[1]["name"], "id");
    }

    #[test]
    fn test_parse_http_range() {
        assert_eq!(parse_http_range("bytes=0-9", 100), Some(Ok((0, 9))));
        assert_eq!(parse_http_range("bytes=50-", 100), Some(Ok((50, 99))));
        assert_eq!(parse_http_range("bytes=-10", 100), Some(Ok((90, 99))));
        assert_eq!(parse_http_range("bytes=90-999", 100), Some(Ok((90, 99))));
        assert_eq!(parse_http_range("bytes=100-120", 100), Some(Err(())));
        assert_eq!(parse_http_range("bytes=20-10", 100), Some(Err(())));
        assert_eq!(parse_http_range("bytes=-0", 100), Some(Err(())));
        assert_eq!(parse_http_range("bytes=0-1", 0), Some(Err(())));
        assert_eq!(parse_http_range("bytes=0-1, 4-5", 100), None);
    }
}
