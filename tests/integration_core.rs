use cero_core::backup::{dedup_delete_manifest, dedup_gc, dedup_put_file, dedup_restore_file};
use cero_core::cluster::{
    cluster_ssh_kh_for, cluster_ssh_strict_for, config_store_delete_at, config_store_put_at,
    load_config_store_at, merge_kv_entries, peer_curl_tls_args, validate_kv_key, validate_tls_pin,
};
use cero_core::enterprise::validate_rbd_mirror_pool_mode;
use cero_core::esxi::{esxi_folder_url, parse_esxi_vm_path, parse_vmdk_extent_file, parse_vmx_firmware_tpm};
use cero_core::sdn::{render_frr_config, SdnVnet};
use cero_core::kvm::{parse_sysfs_iommu_group, qemu_mem_arg, validate_vfio_bind};
use cero_core::lxc::{parse_proc_device_majors, render_lxc_device_lines};
use cero_core::raid::{validate_encryption_passphrase, validate_luks_mapper};
use cero_core::smb::{render_smb_conf, sanitize_valid_users, SmbShare};
use cero_core::storage_pools::{
    corpus_contains_token, is_cero_guest_vol_name, parse_multipath_ll, parse_zfs_encrypted_list,
    validate_zfs_dataset_name,
};
use cero_core::telemetry::parse_meminfo;

#[test]
fn smb_private_share_defaults_without_root_and_fail_closes() {
    let conf = render_smb_conf(&[
        SmbShare {
            name: "blocked".into(),
            path: "/mnt/cero-disks/blocked".into(),
            browseable: true,
            read_only: false,
            guest_ok: false,
            valid_users: "".into(),
            legacy_force_root: true,
        },
        SmbShare {
            name: "team".into(),
            path: "/mnt/cero-disks/team".into(),
            browseable: true,
            read_only: false,
            guest_ok: false,
            valid_users: "alice".into(),
            legacy_force_root: false,
        },
        SmbShare {
            name: "pubshare".into(),
            path: "/mnt/cero-disks/pub".into(),
            browseable: true,
            read_only: true,
            guest_ok: true,
            valid_users: "".into(),
            legacy_force_root: false,
        },
    ]);
    assert!(!conf.contains("[blocked]"));
    let team_sec = conf.split("[team]").nth(1).unwrap().split("[pubshare]").next().unwrap();
    assert!(team_sec.contains("valid users = alice"));
    assert!(!team_sec.contains("force user = root"));
    let pub_sec = conf.split("[pubshare]").nth(1).unwrap();
    assert!(pub_sec.contains("force user = nobody"));
    assert!(sanitize_valid_users("alice, @ops").is_ok());
    assert!(sanitize_valid_users("alice\nforce user = root").is_err());
}

#[test]
fn lxc_device_passthrough_handles_dri_and_nvidia() {
    let proc_devs = "Character devices:\n195 nvidia-frontend\n236 nvidia-uvm\n238 nvidia-caps\n";
    assert_eq!(parse_proc_device_majors(proc_devs, &["nvidia-uvm", "nvidia-caps"]), vec![236, 238]);

    let dri = render_lxc_device_lines("/dev/dri", proc_devs);
    assert!(dri.contains(&"lxc.cgroup2.devices.allow = c 226:* rwm".to_string()));
    assert!(dri.iter().any(|l| l.contains("/dev/dri dev/dri")));

    let nv = render_lxc_device_lines("/dev/nvidia", proc_devs);
    assert!(nv.contains(&"lxc.cgroup2.devices.allow = c 195:* rwm".to_string()));
    assert!(nv.contains(&"lxc.cgroup2.devices.allow = c 236:* rwm".to_string()));
    assert!(nv.contains(&"lxc.cgroup2.devices.allow = c 238:* rwm".to_string()));
    assert!(nv.iter().any(|l| l.contains("/dev/nvidiactl dev/nvidiactl")));
    assert!(nv.iter().any(|l| l.contains("/dev/nvidia-uvm dev/nvidia-uvm")));
    assert!(nv.iter().any(|l| l.contains("/dev/nvidia-caps dev/nvidia-caps")));
    assert!(nv.iter().any(|l| l.contains("/dev/nvidia0 dev/nvidia0")));

    let single = render_lxc_device_lines("/dev/nvidia0", proc_devs);
    assert!(single.contains(&"lxc.cgroup2.devices.allow = c 195:* rwm".to_string()));
    assert!(single.iter().any(|l| l.contains("/dev/nvidia0 dev/nvidia0")));
}

#[test]
fn cluster_ssh_fails_closed_for_established_peer() {
    assert_eq!(cluster_ssh_strict_for(true, true, true), "StrictHostKeyChecking=yes");
    assert_eq!(cluster_ssh_strict_for(false, true, true), "StrictHostKeyChecking=yes");
    assert_eq!(cluster_ssh_strict_for(false, true, false), "StrictHostKeyChecking=accept-new");
    assert_eq!(cluster_ssh_strict_for(false, false, true), "StrictHostKeyChecking=accept-new");
    assert_eq!(
        cluster_ssh_kh_for(false, true, true),
        "UserKnownHostsFile=/etc/cero-ve/cluster-known-hosts"
    );
    assert_eq!(
        cluster_ssh_kh_for(false, true, false),
        "UserKnownHostsFile=/root/.ssh/known_hosts"
    );
    let pin = format!("sha256//{}", "A".repeat(43) + "=");
    assert!(validate_tls_pin(&pin));
    let args = peer_curl_tls_args("https://10.0.0.2:8006", Some(&pin), "-fsS");
    assert!(args.iter().any(|a| a == "--pinnedpubkey"));
}

#[test]
fn storage_and_telemetry_helpers_work() {
    assert!(is_cero_guest_vol_name("vm-100-disk-0"));
    assert!(is_cero_guest_vol_name("ct-101-disk-0"));
    assert!(!is_cero_guest_vol_name("data_tmeta"));
    assert!(corpus_contains_token("rootfs=/dev/cerove/ct-100-disk-0\n", "ct-100-disk-0"));
    assert!(!corpus_contains_token("rootfs=/dev/cerove/ct-100-disk-01\n", "ct-100-disk-0"));

    let mp = parse_multipath_ll("mpatha (360014050000000000000000000000001) dm-2 LIO-ORG,LUN\nsize=20G features='0' hwhandler='0' wp=rw\n");
    assert_eq!(mp.len(), 1);
    assert_eq!(mp[0].name, "mpatha");

    let (total, used) = parse_meminfo("MemTotal:       8000000 kB\nMemAvailable:   5000000 kB\n");
    assert_eq!(total, 8_000_000 * 1024);
    assert_eq!(used, 3_000_000 * 1024);
}

#[test]
fn kvm_mem_hotplug_and_vfio_guards() {
    assert_eq!(qemu_mem_arg(2048, 0), "2048");
    assert_eq!(qemu_mem_arg(2048, 8192), "2048,slots=8,maxmem=8192M");
    assert_eq!(parse_sysfs_iommu_group("/sys/kernel/iommu_groups/12"), "12");
    assert!(validate_vfio_bind("0000:01:00.0", "VGA compatible controller: NVIDIA").is_ok());
    assert!(validate_vfio_bind("0000:00:1f.2", "SATA controller: AHCI").is_err());
}

#[test]
fn storage_encryption_validators_and_parser() {
    assert_eq!(validate_luks_mapper("nas_crypt-1").unwrap(), "nas_crypt-1");
    assert!(validate_luks_mapper("../x").is_err());
    assert!(validate_encryption_passphrase("1234567", 8).is_err());
    assert!(validate_encryption_passphrase("12345678", 8).is_ok());
    assert_eq!(validate_zfs_dataset_name("labpool/secret").unwrap(), "labpool/secret");
    assert!(validate_zfs_dataset_name("labpool/../bad").is_err());
    let parsed = parse_zfs_encrypted_list(
        "labpool\toff\t-\t/labpool\nlabpool/sec\taes-256-gcm\tavailable\t/labpool/sec\n",
    );
    assert_eq!(parsed.len(), 1);
    assert_eq!(parsed[0].name, "labpool/sec");
    assert_eq!(parsed[0].encryption, "aes-256-gcm");
}

#[test]
fn esxi_streaming_and_rbd_mirror_validators() {
    let (ds, rel) = parse_esxi_vm_path("[ds1] App VM/app.vmx").unwrap();
    assert_eq!(ds, "ds1");
    assert_eq!(rel, "App VM/app.vmx");
    assert!(esxi_folder_url("10.0.0.5", 443, &ds, &rel).unwrap().contains("App%20VM/app.vmx"));
    assert_eq!(parse_vmdk_extent_file("RW 2048 VMFS \"app-flat.vmdk\""), Some("app-flat.vmdk".into()));
    assert_eq!(parse_vmx_firmware_tpm("firmware = \"efi\"\nvtpm.present = \"true\""), ("ovmf", true));
    assert_eq!(validate_rbd_mirror_pool_mode("image").unwrap(), "image");
    assert!(validate_rbd_mirror_pool_mode("bogus").is_err());
}

#[test]
fn sdn_evpn_l3vni_vrf_bfd_ebgp_renders() {
    let cfg = render_frr_config(&[SdnVnet {
        name: "vnet200".into(),
        zone: "evpn".into(),
        zone_kind: "vxlan".into(),
        vni: 200,
        s_vlan: 0,
        peers: String::new(),
        cidr: "10.200.0.1/24".into(),
        dhcp_range: String::new(),
        snat: false,
        bgp_asn: 65020,
        evpn_peers: "10.0.0.2".into(),
        vrf: "vrf-blue".into(),
        l3vni: 10020,
        anycast_gw: "10.200.0.1/24".into(),
        bfd: true,
        ebgp_asn: 65100,
        ebgp_peers: "192.0.2.1".into(),
    }]);
    assert!(cfg.contains("vrf vrf-blue\n vni 10020"));
    assert!(cfg.contains("neighbor 10.0.0.2 bfd"));
    assert!(cfg.contains("neighbor 192.0.2.1 remote-as 65100"));
    assert!(cfg.contains("advertise ipv4 unicast"));
}

#[test]
fn backup_chunked_dedup_and_gc_integration() {
    let base = std::env::temp_dir().join(format!("cero-int-dedup-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&base);
    std::fs::create_dir_all(&base).unwrap();
    let f1 = base.join("v1.bin");
    let f2 = base.join("v2.bin");
    let a = vec![1u8; 65_536];
    let mut b1 = a.clone(); b1.extend_from_slice(&vec![2u8; 65_536]);
    let mut b2 = a; b2.extend_from_slice(&vec![3u8; 65_536]);
    std::fs::write(&f1, &b1).unwrap();
    std::fs::write(&f2, &b2).unwrap();
    let store = base.join("store");
    let _ = dedup_put_file(&store, "s1", &f1, 65_536).unwrap();
    let m2 = dedup_put_file(&store, "s2", &f2, 65_536).unwrap();
    assert_eq!(m2.dedup_ratio_pct, 50.0);
    let out = base.join("out.bin");
    assert_eq!(dedup_restore_file(&store, "s2", &out).unwrap(), 131_072);
    assert_eq!(std::fs::read(&out).unwrap(), b2);
    dedup_delete_manifest(&store, "s1").unwrap();
    let gc = dedup_gc(&store).unwrap();
    assert_eq!(gc.removed_chunks, 1);
    assert_eq!(gc.kept_chunks, 2);
    let _ = std::fs::remove_dir_all(&base);
}

#[test]
fn cluster_kv_crdt_lww_and_tombstone_convergence() {
    let pa = std::env::temp_dir().join(format!("cero-int-kva-{}.json", std::process::id()));
    let pb = std::env::temp_dir().join(format!("cero-int-kvb-{}.json", std::process::id()));
    let _ = std::fs::remove_file(&pa);
    let _ = std::fs::remove_file(&pb);
    let e1 = config_store_put_at(&pa, "n1", "app/mode", serde_json::json!("ha")).unwrap();
    let e2 = config_store_delete_at(&pb, "n2", "app/mode").unwrap();
    assert_eq!(e1.lamport_ts, e2.lamport_ts);
    let mut sa = load_config_store_at(&pa);
    assert_eq!(merge_kv_entries(&mut sa, &[e2]), 1);
    assert!(sa.entries["app/mode"].deleted);
    assert!(validate_kv_key("app/mode").is_ok());
    assert!(validate_kv_key("/bad").is_err());
    let _ = std::fs::remove_file(&pa);
    let _ = std::fs::remove_file(&pb);
}
