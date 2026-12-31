use std::env;
use std::process::{Command, ExitCode};

use cero_core::auth::{create_user, delete_user, list_audit_log, list_users, CreateUserRequest};
use cero_core::backup::{create_ct_backup, create_vm_backup, delete_backup, list_backups, restore_backup};
use cero_core::cluster::{list_ha_resources, load_cluster, migrate_ct_to_peer, migrate_vm_to_peer};
use cero_core::kvm::{
    clone_vm, create_snapshot, create_vm, delete_vm, list_vms, move_vm_disk, qmp_hotplug_memory,
    qmp_hotplug_vcpu, qmp_nbd_export, qmp_nbd_stop, qmp_shutdown, qmp_simple_action, start_vm,
    start_vm_with_incoming, stop_vm, CreateVmRequest,
};
use cero_core::lxc::{
    clone_container, container_action, create_container, create_ct_snapshot_named,
    delete_ct_snapshot, list_containers, list_ct_snapshots, resize_ct_disk, CreateContainerRequest,
};
use cero_core::raid::list_disks_detailed;
use cero_core::storage_pools::{
    add_pool, delete_pool, ensure_remote_pools_mounted, find_orphan_volumes, list_pools,
    purge_orphan_volumes, AddPoolRequest,
};
use cero_core::system::{list_services, service_action};
use cero_core::telemetry::collect_telemetry;
use cero_core::waf::{get_overview, get_runtime_status, list_temp_bans};

fn strip_json_flag(raw: Vec<String>) -> (Vec<String>, bool) {
    let mut json = false;
    let out: Vec<String> = raw
        .into_iter()
        .filter(|a| {
            if a == "--json" {
                json = true;
                false
            } else {
                true
            }
        })
        .collect();
    (out, json)
}

#[tokio::main]
async fn main() -> ExitCode {
    let (args, as_json) = strip_json_flag(env::args().skip(1).collect());
    if args.is_empty() || matches!(args[0].as_str(), "-h" | "--help" | "help") {
        print_help();
        return ExitCode::SUCCESS;
    }

    let res: Result<(), String> = match args[0].as_str() {
        "status" => {
            let t = collect_telemetry();
            if as_json {
                println!("{}", serde_json::to_string_pretty(&t).unwrap_or_else(|_| "{}".into()));
            } else {
                println!(
                    "Cero VE v{} | host={} | kernel={} | cpu={:.1}% ({} cores) | mem={}/{} MiB | kvm={}",
                    env!("CARGO_PKG_VERSION"),
                    t.hostname,
                    t.kernel,
                    t.cpu_usage_pct,
                    t.cpu_cores,
                    t.mem_used_bytes / 1_048_576,
                    t.mem_total_bytes / 1_048_576,
                    t.kvm_available
                );
            }
            Ok(())
        }
        "vm" => handle_vm(&args[1..], as_json).await,
        "ct" => handle_ct(&args[1..], as_json).await,
        "storage" => handle_storage(&args[1..], as_json),
        "user" => handle_user(&args[1..], as_json),
        "backup" => handle_backup(&args[1..], as_json).await,
        "services" => handle_services(&args[1..], as_json),
        "waf" => handle_waf(&args[1..], as_json),
        "tasks" => handle_tasks(&args[1..], as_json),
        "report" => {
            let bundle = cero_core::system::collect_support_bundle();
            if as_json {
                println!("{}", serde_json::to_string_pretty(&bundle).unwrap_or_else(|_| "{}".into()));
            } else {
                print!("{}", bundle.get("text").and_then(|v| v.as_str()).unwrap_or(""));
            }
            Ok(())
        }
        "api" => handle_api(&args[1..]).await,
        "cluster" => {
            if args.get(1).map(String::as_str) == Some("apply-synced") {
                let mounts = ensure_remote_pools_mounted();
                if cero_core::firewall::get_fw_options().enabled {
                    let _ = cero_core::firewall::apply_nftables();
                }
                if !cero_core::sdn::list_vnets().is_empty() {
                    let _ = cero_core::sdn::apply_sdn();
                }
                println!("Applied synced cluster state ({mounts} pool(s) mounted)");
            } else if args.get(1).map(String::as_str) == Some("kv") {
                return match handle_cluster_kv(&args[2..], as_json).await {
                    Ok(()) => ExitCode::SUCCESS,
                    Err(e) => { eprintln!("error: {e}"); ExitCode::FAILURE }
                };
            } else if args.get(1).map(String::as_str) == Some("ca") {
                return match handle_cluster_ca(&args[2..], as_json) {
                    Ok(()) => ExitCode::SUCCESS,
                    Err(e) => { eprintln!("error: {e}"); ExitCode::FAILURE }
                };
            } else if args.get(1).map(String::as_str) == Some("repin-ssh") {
                let Some(peer) = args.get(2) else {
                    eprintln!("error: Usage: cero cluster repin-ssh <peer>");
                    return ExitCode::FAILURE;
                };
                return match cero_core::cluster::repin_peer_ssh_host_key(peer) {
                    Ok(msg) => {
                        if as_json { println!("{}", serde_json::json!({"ok": true, "message": msg})); } else { println!("{msg}"); }
                        ExitCode::SUCCESS
                    }
                    Err(e) => { eprintln!("error: {e}"); ExitCode::FAILURE }
                };
            } else {
                match load_cluster() {
                    Some(c) => {
                        let qs = cero_core::enterprise::quorum_status();
                        if as_json {
                            let safe_nodes: Vec<serde_json::Value> = c.nodes.iter().map(|n| serde_json::json!({"name": n.name, "endpoint": n.endpoint, "role": n.role, "status": n.status, "tls_pin": n.tls_pin})).collect();
                            println!("{}", serde_json::to_string_pretty(&serde_json::json!({"cluster_name": c.cluster_name, "quorate": qs.quorate, "corosync_installed": qs.corosync_installed, "nodes": safe_nodes})).unwrap_or_else(|_| "{}".into()));
                        } else {
                            println!(
                                "Cluster: {} ({} nodes, quorate={}, corosync={})",
                                c.cluster_name,
                                c.nodes.len(),
                                qs.quorate,
                                qs.corosync_installed
                            );
                            for n in c.nodes {
                                println!("  - {} ({}, {})", n.name, n.role, n.endpoint);
                            }
                        }
                    }
                    None => if as_json { println!("{{\"standalone\":true}}"); } else { println!("Standalone node (no cluster configured)"); },
                }
            }
            Ok(())
        }
        "ha" => handle_ha(&args[1..], as_json),
        "node" => handle_node(&args[1..], as_json),
        "network" => handle_network(&args[1..], as_json),
        "replication" => handle_replication(&args[1..], as_json).await,
        "smb" => handle_smb(&args[1..], as_json),
        "stonith" => {
            match args.get(1).map(String::as_str).unwrap_or("list") {
                "fence" => match args.get(2) {
                    Some(node) => {
                        let act = args.get(3).map(String::as_str).unwrap_or("status");
                        cero_core::cluster::fence_node(node, act).await.map(|m| println!("{m}"))
                    }
                    None => Err("Usage: cero stonith fence <node> [status|reset|off]".into()),
                },
                _ => {
                    let mut list = cero_core::cluster::list_stonith_devices();
                    for d in &mut list {
                        if !d.password.is_empty() { d.password = "********".into(); }
                    }
                    if as_json {
                        println!("{}", serde_json::to_string_pretty(&list).unwrap_or_else(|_| "[]".into()));
                    } else if list.is_empty() {
                        println!("No STONITH devices configured");
                    } else {
                        for d in list {
                            println!("{} {} {} enabled={}", d.node, d.kind, d.host, d.enabled);
                        }
                    }
                    Ok(())
                }
            }
        }
        "qdevice" => {
            let st = cero_core::enterprise::qdevice_status();
            if as_json {
                println!("{}", serde_json::to_string_pretty(&st).unwrap_or_else(|_| "{}".into()));
            } else {
                println!("{st}");
            }
            Ok(())
        }
        "firewall" => handle_firewall(&args[1..], as_json),
        "sdn" => handle_sdn(&args[1..], as_json),
        "completion" => handle_completion(&args[1..]),
        "audit" => {
            let limit: usize = args.get(1).and_then(|s| s.parse().ok()).unwrap_or(30).min(500);
            let logs = list_audit_log(limit);
            if as_json {
                println!("{}", serde_json::to_string_pretty(&logs).unwrap_or_else(|_| "[]".into()));
            } else {
                for ev in logs {
                    println!("{} {:<12} {:<18} {:<16} ok={} {}", ev.ts, ev.user, ev.action, ev.target, ev.ok, ev.detail);
                }
            }
            Ok(())
        }
        other => Err(format!("Unknown command '{other}'. Run 'cero --help'.")),
    };

    match res {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("error: {e}");
            ExitCode::FAILURE
        }
    }
}

async fn handle_vm(args: &[String], as_json: bool) -> Result<(), String> {
    match args.first().map(String::as_str) {
        Some("list") | None => {
            let vms = list_vms()?;
            if as_json {
                println!("{}", serde_json::to_string_pretty(&vms).map_err(|e| e.to_string())?);
            } else {
                println!("{:<6} {:<20} {:<10} {:<8} {:<10} {}", "VMID", "NAME", "STATUS", "CORES", "MEM(MiB)", "STORAGE");
                for v in vms {
                    println!(
                        "{:<6} {:<20} {:<10} {:<8} {:<10} {}",
                        v.config.id, v.config.name, v.status, v.config.cores, v.config.memory_mb, v.config.storage
                    );
                }
            }
            Ok(())
        }
        Some("create") => {
            let flags = parse_kv_flags(&args[1..])?;
            let name = flags.get("name").cloned().ok_or("Usage: cero vm create --name <name> [--id N] [--cores N] [--sockets N] [--memory MB] [--disk GB] [--storage pool] [--bridge br] [--iso file] [--vlan tag] [--ostype os] [--onboot]")?;
            let req = CreateVmRequest {
                id: flags.get("id").and_then(|s| s.parse().ok()),
                name,
                sockets: flags.get("sockets").and_then(|s| s.parse().ok()),
                cores: flags.get("cores").and_then(|s| s.parse().ok()).unwrap_or(2),
                cpu_type: flags.get("cpu").cloned(),
                memory_mb: flags.get("memory").and_then(|s| s.parse().ok()).unwrap_or(2048),
                balloon_min_mb: None,
                numa: None,
                cpu_limit: None,
                cpu_units: None,
                disk_gb: flags.get("disk").and_then(|s| s.parse().ok()).unwrap_or(20),
                storage: flags.get("storage").cloned(),
                disk_bus: flags.get("bus").cloned(),
                iso: flags.get("iso").cloned(),
                bridge: flags.get("bridge").cloned(),
                net_mode: flags.get("net-mode").cloned(),
                vlan: flags.get("vlan").and_then(|s| s.parse().ok()),
                net0_rate_mbps: None,
                bios: flags.get("bios").cloned(),
                display: None,
                machine: flags.get("machine").cloned(),
                onboot: flags.get("onboot").map(|v| v != "false" && v != "0"),
                tpm2: None,
                agent: None,
                disk_cache: None,
                iothread: None,
                nic_model: None,
                mac_addr: None,
                startup_order: None,
                startup_delay: None,
                tags: None,
                os_type: flags.get("ostype").cloned(),
                secure_boot: None,
                protection: None,
                rng: None,
                tablet: None,
                localtime: None,
                hookscript: None,
            };
            let v = create_vm(req)?;
            if as_json {
                println!("{}", serde_json::to_string_pretty(&v).map_err(|e| e.to_string())?);
            } else {
                println!("Created VM {} ({})", v.config.id, v.config.name);
            }
            Ok(())
        }
        Some("start") => {
            let id = parse_id(args.get(1))?;
            start_vm(id)?;
            println!("Started VM {id}");
            Ok(())
        }
        Some("stop") => {
            let id = parse_id(args.get(1))?;
            stop_vm(id, true)?;
            println!("Stopped VM {id}");
            Ok(())
        }
        Some("shutdown") => {
            let id = parse_id(args.get(1))?;
            qmp_shutdown(id).await?;
            println!("Sent ACPI shutdown to VM {id}");
            Ok(())
        }
        Some(act @ ("pause" | "resume" | "reset" | "hibernate")) => {
            let id = parse_id(args.get(1))?;
            println!("{}", qmp_simple_action(id, act).await?);
            Ok(())
        }
        Some("move-disk") => {
            let id = parse_id(args.get(1))?;
            let dst = args.get(2).ok_or("Usage: cero vm move-disk <vmid> <storage>")?;
            println!("{}", move_vm_disk(id, dst)?);
            Ok(())
        }
        Some("start-incoming") => {
            let id = parse_id(args.get(1))?;
            let port: u16 = args.get(2).and_then(|s| s.parse().ok()).unwrap_or(49152);
            start_vm_with_incoming(id, Some(port))?;
            println!("Started VM {id} incoming listener on TCP port {port}");
            Ok(())
        }
        Some("nbd-export") => {
            let id = parse_id(args.get(1))?;
            let port: u16 = args.get(2).and_then(|s| s.parse().ok()).unwrap_or(50152);
            let drives: Vec<String> = args.iter().skip(3).cloned().collect();
            qmp_nbd_export(id, port, &drives).await?;
            println!("Exported NBD drives on VM {id} port {port}");
            Ok(())
        }
        Some("nbd-stop") => {
            let id = parse_id(args.get(1))?;
            qmp_nbd_stop(id).await?;
            println!("Stopped NBD server on VM {id}");
            Ok(())
        }
        Some("hotplug") => {
            let id = parse_id(args.get(1))?;
            let kind = args.get(2).map(String::as_str).unwrap_or("");
            let val: u64 = args.get(3).and_then(|s| s.parse().ok()).ok_or("Usage: cero vm hotplug <vmid> <mem|vcpu> <val>")?;
            if kind == "mem" {
                println!("{}", qmp_hotplug_memory(id, val).await?);
            } else if kind == "vcpu" {
                println!("{}", qmp_hotplug_vcpu(id, val as u32).await?);
            } else {
                return Err("Usage: cero vm hotplug <vmid> <mem|vcpu> <val>".into());
            }
            Ok(())
        }
        Some("delete") => {
            let id = parse_id(args.get(1))?;
            delete_vm(id)?;
            println!("Deleted VM {id}");
            Ok(())
        }
        Some("snapshot") => {
            let id = parse_id(args.get(1))?;
            let snap = args.get(2).ok_or("Usage: cero vm snapshot <vmid> <snapname>")?;
            create_snapshot(id, snap)?;
            println!("Created snapshot '{snap}' on VM {id}");
            Ok(())
        }
        Some("clone") => {
            let id = parse_id(args.get(1))?;
            let new_name = args.get(2).ok_or("Usage: cero vm clone <vmid> <new_name> [target_vmid]")?;
            let tid = args.get(3).and_then(|s| s.parse::<u32>().ok());
            let v = clone_vm(id, new_name, tid)?;
            println!("Cloned VM {id} -> {} ({})", v.config.id, v.config.name);
            Ok(())
        }
        Some("migrate") => {
            let id = parse_id(args.get(1))?;
            let node = args.get(2).ok_or("Usage: cero vm migrate <vmid> <node> [--online]")?;
            let online = args.iter().any(|a| a == "--online");
            println!("{}", migrate_vm_to_peer(id, node, online).await?);
            Ok(())
        }
        Some("backup") => {
            let id = parse_id(args.get(1))?;
            let f = create_vm_backup(id).await?;
            println!("Created backup: {f}");
            Ok(())
        }
        _ => Err("Usage: cero vm [list|start|stop|shutdown|pause|resume|reset|hibernate|move-disk|delete|snapshot|clone|migrate|backup]".into()),
    }
}

async fn handle_ct(args: &[String], as_json: bool) -> Result<(), String> {
    match args.first().map(String::as_str) {
        Some("list") | None => {
            let cts = list_containers()?;
            if as_json {
                println!("{}", serde_json::to_string_pretty(&cts).map_err(|e| e.to_string())?);
            } else {
                println!("{:<20} {:<10} {:<16} {:<8} {}", "NAME", "STATE", "IPV4", "CORES", "MEM(MiB)");
                for c in cts {
                    println!("{:<20} {:<10} {:<16} {:<8} {}", c.name, c.state, c.ipv4, c.cores, c.memory_max_mb);
                }
            }
            Ok(())
        }
        Some("create") => {
            let flags = parse_kv_flags(&args[1..])?;
            let name = flags.get("name").cloned().ok_or("Usage: cero ct create --name <name> [--ctid N] [--dist debian] [--release trixie] [--template file] [--cores N] [--memory MB] [--swap MB] [--disk GB] [--storage pool] [--bridge br] [--ip cidr] [--gw ip] [--vlan tag] [--password pw|-] [--onboot] [--nesting] [--privileged]")?;
            let password = match flags.get("password").map(String::as_str) {
                Some("-") => {
                    let mut line = String::new();
                    std::io::stdin().read_line(&mut line).map_err(|e| e.to_string())?;
                    Some(line.trim_end_matches(&['\r', '\n'][..]).to_string())
                }
                Some(p) => Some(p.to_string()),
                None => None,
            };
            let req = CreateContainerRequest {
                ctid: flags.get("ctid").and_then(|s| s.parse().ok()),
                name: name.clone(),
                dist: flags.get("dist").cloned().unwrap_or_else(|| "debian".into()),
                release: flags.get("release").cloned().unwrap_or_else(|| "trixie".into()),
                arch: flags.get("arch").cloned(),
                storage: flags.get("storage").cloned(),
                local_template: flags.get("template").cloned(),
                tpl_storage: None,
                disk_gb: flags.get("disk").and_then(|s| s.parse().ok()),
                cores: flags.get("cores").and_then(|s| s.parse().ok()),
                memory_mb: flags.get("memory").and_then(|s| s.parse().ok()),
                swap_mb: flags.get("swap").and_then(|s| s.parse().ok()),
                bridge: flags.get("bridge").cloned(),
                net_mode: flags.get("net-mode").cloned(),
                ip_cidr: flags.get("ip").cloned(),
                gateway: flags.get("gw").cloned(),
                ipv6_cidr: None,
                ipv6_gateway: None,
                vlan: flags.get("vlan").and_then(|s| s.parse().ok()),
                mac_addr: None,
                rate_mbps: None,
                dns: flags.get("dns").cloned(),
                password,
                onboot: flags.get("onboot").map(|v| v != "false" && v != "0"),
                unprivileged: if flags.contains_key("privileged") { Some(false) } else { Some(true) },
                nesting: flags.get("nesting").map(|v| v != "false" && v != "0"),
                tags: None,
                startup_order: None,
                ssh_key: None,
                searchdomain: None,
                cpu_limit: None,
                cpu_units: None,
            };
            create_container(req)?;
            if as_json {
                println!("{}", serde_json::json!({"ok": true, "name": name}));
            } else {
                println!("Created CT '{name}'");
            }
            Ok(())
        }
        Some(act @ ("start" | "stop" | "reboot" | "kill" | "destroy" | "delete")) => {
            let name = args.get(1).ok_or("Missing container name")?;
            let real_act = if act == "delete" { "destroy" } else { act };
            container_action(name, real_act)?;
            println!("CT '{name}' {real_act} ok");
            Ok(())
        }
        Some("snapshot") => {
            let name = args.get(1).ok_or("Usage: cero ct snapshot <name> [list|create <snap>|delete <snap>]")?;
            match args.get(2).map(String::as_str) {
                None | Some("list") => {
                    for s in list_ct_snapshots(name) {
                        println!("{s}");
                    }
                    Ok(())
                }
                Some("delete") => {
                    let sid = args.get(3).ok_or("Usage: cero ct snapshot <name> delete <snap>")?;
                    delete_ct_snapshot(name, sid)?;
                    println!("Deleted snapshot '{sid}' on CT '{name}'");
                    Ok(())
                }
                Some("create") => {
                    let sid = args.get(3).map(String::as_str);
                    create_ct_snapshot_named(name, sid)?;
                    println!("Created snapshot on CT '{name}'");
                    Ok(())
                }
                Some(sid) => {
                    create_ct_snapshot_named(name, Some(sid))?;
                    println!("Created snapshot '{sid}' on CT '{name}'");
                    Ok(())
                }
            }
        }
        Some("enter") => {
            let name = args.get(1).ok_or("Usage: cero ct enter <name>")?;
            let st = Command::new("lxc-attach")
                .args(["-n", name])
                .status()
                .map_err(|e| format!("lxc-attach failed: {e}"))?;
            if !st.success() {
                return Err("lxc-attach exited with error".into());
            }
            Ok(())
        }
        Some("resize") => {
            let name = args.get(1).ok_or("Usage: cero ct resize <name> <+GB>")?;
            let gb: u64 = args
                .get(2)
                .and_then(|s| s.trim_start_matches('+').parse().ok())
                .ok_or("Invalid GB value")?;
            println!("{}", resize_ct_disk(name, gb)?);
            Ok(())
        }
        Some("clone") => {
            let src = args.get(1).ok_or("Usage: cero ct clone <src> <dst>")?;
            let dst = args.get(2).ok_or("Usage: cero ct clone <src> <dst>")?;
            println!("{}", clone_container(src, dst)?);
            Ok(())
        }
        Some("migrate") => {
            let name = args.get(1).ok_or("Usage: cero ct migrate <name> <node>")?;
            let node = args.get(2).ok_or("Usage: cero ct migrate <name> <node>")?;
            println!("{}", migrate_ct_to_peer(name, node, true).await?);
            Ok(())
        }
        Some("backup") => {
            let name = args.get(1).ok_or("Missing container name")?;
            let f = create_ct_backup(name).await?;
            println!("Created CT backup: {f}");
            Ok(())
        }
        _ => Err("Usage: cero ct [list|start|stop|reboot|enter|resize|clone|backup|destroy]".into()),
    }
}

fn handle_storage(args: &[String], as_json: bool) -> Result<(), String> {
    match args.first().map(String::as_str) {
        Some("disks") => {
            let disks = list_disks_detailed();
            if as_json {
                println!("{}", serde_json::to_string_pretty(&disks).map_err(|e| e.to_string())?);
            } else {
                println!("{:<12} {:<8} {:<8} {:<20} {}", "DEVICE", "SIZE", "FSTYPE", "MODEL", "MOUNT");
                for d in disks {
                    println!("{:<12} {:<8} {:<8} {:<20} {}", d.path, d.size, d.fstype, d.model, d.mountpoint);
                }
            }
            Ok(())
        }
        Some("sync-mounts") => {
            let n = ensure_remote_pools_mounted();
            println!("Mounted {n} remote storage pool(s)");
            Ok(())
        }
        Some("luks") => {
            let read_pw = |raw: &str| -> Result<String, String> {
                if raw == "-" {
                    let mut buf = String::new();
                    std::io::Read::read_to_string(&mut std::io::stdin(), &mut buf).map_err(|e| e.to_string())?;
                    Ok(buf.trim_end_matches(&['\r', '\n'][..]).to_string())
                } else {
                    Ok(raw.to_string())
                }
            };
            match args.get(1).map(String::as_str) {
                Some("status") => {
                    let m = args.get(2).ok_or("Usage: cero storage luks status <mapper>")?;
                    let txt = cero_core::raid::luks_status(m)?;
                    if as_json { println!("{}", serde_json::json!({"active": true, "output": txt})); } else { println!("{txt}"); }
                }
                Some("format") => {
                    let dev = args.get(2).ok_or("Usage: cero storage luks format <dev> <pass|->")?;
                    let pw = read_pw(args.get(3).ok_or("Missing passphrase or '-' for stdin")?)?;
                    println!("{}", cero_core::raid::luks_format(dev, &pw)?);
                }
                Some("open") => {
                    let dev = args.get(2).ok_or("Usage: cero storage luks open <dev> <mapper> <pass|->")?;
                    let m = args.get(3).ok_or("Missing <mapper>")?;
                    let pw = read_pw(args.get(4).ok_or("Missing passphrase or '-' for stdin")?)?;
                    println!("{}", cero_core::raid::luks_open(dev, m, &pw)?);
                }
                Some("close") => {
                    let m = args.get(2).ok_or("Usage: cero storage luks close <mapper>")?;
                    println!("{}", cero_core::raid::luks_close(m)?);
                }
                _ => return Err("Usage: cero storage luks <status|format|open|close> ...".into()),
            }
            Ok(())
        }
        Some("zfs-encrypted") => {
            let read_pw = |raw: &str| -> Result<String, String> {
                if raw == "-" {
                    let mut buf = String::new();
                    std::io::Read::read_to_string(&mut std::io::stdin(), &mut buf).map_err(|e| e.to_string())?;
                    Ok(buf.trim_end_matches(&['\r', '\n'][..]).to_string())
                } else {
                    Ok(raw.to_string())
                }
            };
            match args.get(1).map(String::as_str).unwrap_or("list") {
                "create" => {
                    let ds = args.get(2).ok_or("Usage: cero storage zfs-encrypted create <dataset> <pass|-> [compression]")?;
                    let pw = read_pw(args.get(3).ok_or("Missing passphrase or '-' for stdin")?)?;
                    println!("{}", cero_core::storage_pools::create_zfs_encrypted_dataset(ds, &pw, args.get(4).map(String::as_str))?);
                }
                "load-key" => {
                    let ds = args.get(2).ok_or("Usage: cero storage zfs-encrypted load-key <dataset> <pass|->")?;
                    let pw = read_pw(args.get(3).ok_or("Missing passphrase or '-' for stdin")?)?;
                    println!("{}", cero_core::storage_pools::zfs_key_action(ds, "load", Some(&pw))?);
                }
                "unload-key" => {
                    let ds = args.get(2).ok_or("Usage: cero storage zfs-encrypted unload-key <dataset>")?;
                    println!("{}", cero_core::storage_pools::zfs_key_action(ds, "unload", None)?);
                }
                _ => {
                    let list = cero_core::storage_pools::list_zfs_encrypted();
                    if as_json {
                        println!("{}", serde_json::to_string_pretty(&list).map_err(|e| e.to_string())?);
                    } else if list.is_empty() {
                        println!("No encrypted ZFS datasets");
                    } else {
                        for d in list {
                            println!("{} {} key={} mount={}", d.name, d.encryption, d.keystatus, d.mountpoint);
                        }
                    }
                }
            }
            Ok(())
        }
        Some("add") => {
            let id = args.get(1).ok_or("Usage: cero storage add <id> <dir|nfs|cifs|zfs|lvmthin|rbd|cephfs> <target> [content]")?;
            let kind = args.get(2).ok_or("Missing storage kind")?;
            let target = args.get(3).ok_or("Missing storage target")?;
            let content = args.get(4).cloned();
            let p = add_pool(AddPoolRequest {
                id: id.clone(),
                kind: kind.clone(),
                target: target.clone(),
                content,
                username: None,
                password: None,
            })?;
            if as_json {
                println!("{}", serde_json::to_string_pretty(&p).map_err(|e| e.to_string())?);
            } else {
                println!("Added storage pool '{}' ({}) -> {}", p.id, p.kind, p.mountpoint);
            }
            Ok(())
        }
        Some("delete") => {
            let id = args.get(1).ok_or("Usage: cero storage delete <id>")?;
            delete_pool(id)?;
            println!("Deleted storage pool '{id}'");
            Ok(())
        }
        Some("orphans") => {
            if args.get(1).map(String::as_str) == Some("--purge") {
                let uris: Vec<String> = args.iter().skip(2).cloned().collect();
                let deleted = purge_orphan_volumes(&uris)?;
                if as_json {
                    println!("{}", serde_json::to_string_pretty(&deleted).map_err(|e| e.to_string())?);
                } else {
                    println!("Purged {} orphan volume(s)", deleted.len());
                    for u in deleted { println!("  - {u}"); }
                }
            } else {
                let list = find_orphan_volumes();
                if as_json {
                    println!("{}", serde_json::to_string_pretty(&list).map_err(|e| e.to_string())?);
                } else if list.is_empty() {
                    println!("No orphan guest volumes found");
                } else {
                    for v in list {
                        println!("{:<12} {:<8} {:<10} {}", v.pool_id, v.kind, v.size_bytes, v.uri);
                    }
                }
            }
            Ok(())
        }
        _ => {
            let pools = list_pools();
            if as_json {
                println!("{}", serde_json::to_string_pretty(&pools).map_err(|e| e.to_string())?);
            } else {
                println!("{:<14} {:<8} {:<28} {}", "POOL", "TYPE", "MOUNTPOINT", "USED/TOTAL(GiB)");
                for p in pools {
                    println!(
                        "{:<14} {:<8} {:<28} {:.1}/{:.1}",
                        p.id,
                        p.kind,
                        p.mountpoint,
                        p.used_bytes as f64 / 1073741824.0,
                        p.total_bytes as f64 / 1073741824.0
                    );
                }
            }
            Ok(())
        }
    }
}

fn handle_user(args: &[String], as_json: bool) -> Result<(), String> {
    match args.first().map(String::as_str) {
        None | Some("list") => {
            let users = list_users();
            if as_json {
                println!("{}", serde_json::to_string_pretty(&users).map_err(|e| e.to_string())?);
            } else {
                println!("{:<18} {:<16} {:<8} {}", "USERNAME", "ROLE", "ENABLED", "COMMENT");
                for u in users {
                    println!("{:<18} {:<16} {:<8} {}", u.username, u.role, u.enabled, u.comment);
                }
            }
            Ok(())
        }
        Some("add") => {
            let username = args.get(1).ok_or("Usage: cero user add <username> <role> <password|-> [comment]")?;
            let role = args.get(2).ok_or("Missing role (Administrator|PVEAdmin|PVEVMUser|PVEAuditor)")?;
            let raw_pw = args.get(3).ok_or("Missing password (use '-' to read from stdin)")?;
            let password = if raw_pw == "-" {
                let mut line = String::new();
                std::io::stdin().read_line(&mut line).map_err(|e| e.to_string())?;
                line.trim_end_matches(&['\r', '\n'][..]).to_string()
            } else {
                raw_pw.clone()
            };
            let comment = args.get(4).cloned();
            let (u, _, _) = create_user(CreateUserRequest {
                username: username.clone(),
                password,
                role: role.clone(),
                comment,
                enable_totp: Some(false),
            })?;
            if as_json {
                println!("{}", serde_json::to_string_pretty(&u).map_err(|e| e.to_string())?);
            } else {
                println!("Created user '{}' ({})", u.username, u.role);
            }
            Ok(())
        }
        Some("delete") => {
            let username = args.get(1).ok_or("Usage: cero user delete <username>")?;
            delete_user(username)?;
            println!("Deleted user '{username}'");
            Ok(())
        }
        _ => Err("Usage: cero user [list|add <user> <role> <pass|-> [comment]|delete <user>] [--json]".into()),
    }
}

async fn handle_backup(args: &[String], as_json: bool) -> Result<(), String> {
    match args.first().map(String::as_str) {
        Some("restore") => {
            let archive = args.get(1).ok_or("Usage: cero backup restore <filename>")?;
            println!("{}", restore_backup(archive).await?);
            Ok(())
        }
        Some("delete") => {
            let archive = args.get(1).ok_or("Usage: cero backup delete <filename>")?;
            delete_backup(archive)?;
            println!("Deleted backup '{archive}'");
            Ok(())
        }
        Some("dedup") => {
            let root = std::path::Path::new(cero_core::backup::DEDUP_DEFAULT_ROOT);
            match args.get(1).map(String::as_str).unwrap_or("list") {
                "put" => {
                    let sid = args.get(2).ok_or("Usage: cero backup dedup put <snap_id> <src_file>")?;
                    let src = args.get(3).ok_or("Missing <src_file>")?;
                    let m = cero_core::backup::dedup_put_file(root, sid, std::path::Path::new(src), cero_core::backup::DEDUP_CHUNK_SIZE)?;
                    if as_json { println!("{}", serde_json::to_string_pretty(&m).map_err(|e| e.to_string())?); }
                    else { println!("Stored '{}' total={} new={} dedup={:.1}% chunks={}", m.id, m.total_bytes, m.unique_new_bytes, m.dedup_ratio_pct, m.chunks.len()); }
                }
                "restore" => {
                    let sid = args.get(2).ok_or("Usage: cero backup dedup restore <snap_id> <dst_file>")?;
                    let dst = args.get(3).ok_or("Missing <dst_file>")?;
                    let bytes = cero_core::backup::dedup_restore_file(root, sid, std::path::Path::new(dst))?;
                    if as_json { println!("{}", serde_json::json!({"ok": true, "bytes": bytes})); }
                    else { println!("Restored '{}' ({bytes} bytes) -> {dst}", sid); }
                }
                "delete" => {
                    let sid = args.get(2).ok_or("Usage: cero backup dedup delete <snap_id>")?;
                    cero_core::backup::dedup_delete_manifest(root, sid)?;
                    println!("Deleted dedup manifest '{sid}'");
                }
                "gc" => {
                    let rep = cero_core::backup::dedup_gc(root)?;
                    if as_json { println!("{}", serde_json::to_string_pretty(&rep).map_err(|e| e.to_string())?); }
                    else { println!("GC manifests={} kept={} removed={} reclaimed={}B", rep.manifests, rep.kept_chunks, rep.removed_chunks, rep.reclaimed_bytes); }
                }
                "lock" => {
                    let sid = args.get(2).ok_or("Usage: cero backup dedup lock <snap_id> <days>")?;
                    let days: u64 = args.get(3).and_then(|s| s.parse().ok()).ok_or("Missing numeric <days>")?;
                    let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap_or_default().as_secs();
                    let m = cero_core::backup::dedup_set_immutable(root, sid, now.saturating_add(days.clamp(1, 3650) * 86_400))?;
                    if as_json { println!("{}", serde_json::to_string_pretty(&m).map_err(|e| e.to_string())?); }
                    else { println!("WORM-locked '{}' until {}", m.id, m.immutable_until); }
                }
                "pull-job" => match args.get(2).map(String::as_str).unwrap_or("list") {
                    "add" => {
                        let id = args.get(3).ok_or("Usage: cero backup dedup pull-job add <id> <peer> <snap_id> <interval_mins>")?;
                        let peer = args.get(4).ok_or("Missing <peer>")?;
                        let sid = args.get(5).ok_or("Missing <snap_id>")?;
                        let mins: u64 = args.get(6).and_then(|s| s.parse().ok()).unwrap_or(60);
                        let j = cero_core::backup::add_dedup_pull_job(id, peer, sid, mins)?;
                        println!("{}", serde_json::to_string_pretty(&j).map_err(|e| e.to_string())?);
                    }
                    "delete" => {
                        let id = args.get(3).ok_or("Usage: cero backup dedup pull-job delete <id>")?;
                        cero_core::backup::delete_dedup_pull_job(id)?;
                        println!("Deleted dedup pull job '{id}'");
                    }
                    "run" => {
                        let id = args.get(3).ok_or("Usage: cero backup dedup pull-job run <id>")?;
                        let job = cero_core::backup::list_dedup_pull_jobs().into_iter().find(|j| j.id == *id).ok_or_else(|| format!("Job '{id}' not found"))?;
                        let rep = cero_core::cluster::pull_dedup_snapshot(&job.peer, &job.snap_id).await;
                        cero_core::backup::record_dedup_pull_job_result(id, if rep.is_ok() { "ok" } else { "error" });
                        let v = rep?;
                        println!("{}", serde_json::to_string_pretty(&v).map_err(|e| e.to_string())?);
                    }
                    _ => {
                        let list = cero_core::backup::list_dedup_pull_jobs();
                        println!("{}", serde_json::to_string_pretty(&list).map_err(|e| e.to_string())?);
                    }
                },
                "pull" => {
                    let peer = args.get(2).ok_or("Usage: cero backup dedup pull <peer> <snap_id>")?;
                    let sid = args.get(3).ok_or("Missing <snap_id>")?;
                    let rep = cero_core::cluster::pull_dedup_snapshot(peer, sid).await?;
                    if as_json { println!("{}", serde_json::to_string_pretty(&rep).map_err(|e| e.to_string())?); }
                    else {
                        println!(
                            "Pulled '{}' from {} (fetched={} reused={} bytes={})",
                            sid, peer,
                            rep["fetched_chunks"].as_u64().unwrap_or(0),
                            rep["reused_chunks"].as_u64().unwrap_or(0),
                            rep["fetched_bytes"].as_u64().unwrap_or(0)
                        );
                    }
                }
                _ => {
                    let list = cero_core::backup::dedup_list_manifests(root);
                    if as_json { println!("{}", serde_json::to_string_pretty(&list).map_err(|e| e.to_string())?); }
                    else if list.is_empty() { println!("No dedup snapshots"); }
                    else {
                        for m in list { println!("{} total={} new={} dedup={:.1}% chunks={}", m.id, m.total_bytes, m.unique_new_bytes, m.dedup_ratio_pct, m.chunks.len()); }
                    }
                }
            }
            Ok(())
        }
        _ => {
            let list = list_backups()?;
            if as_json {
                println!("{}", serde_json::to_string_pretty(&list).map_err(|e| e.to_string())?);
            } else {
                for b in list {
                    println!("{:<52} {:.1} MiB", b.name, b.size_bytes as f64 / 1_048_576.0);
                }
            }
            Ok(())
        }
    }
}

fn handle_services(args: &[String], as_json: bool) -> Result<(), String> {
    match args.first().map(String::as_str) {
        None | Some("list") => {
            let list = list_services();
            if as_json {
                println!("{}", serde_json::to_string_pretty(&list).map_err(|e| e.to_string())?);
            } else {
                println!("{:<22} {:<10} {}", "SERVICE", "ACTIVE", "ENABLED");
                for s in list {
                    println!("{:<22} {:<10} {}", s.name, s.active, s.enabled);
                }
            }
            Ok(())
        }
        Some(act @ ("start" | "stop" | "restart")) => {
            let name = args.get(1).ok_or("Usage: cero services [start|stop|restart] <unit>")?;
            service_action(name, act)?;
            println!("Service '{name}' {act} ok");
            Ok(())
        }
        _ => Err("Usage: cero services [list|start|stop|restart <unit>]".into()),
    }
}

fn handle_waf(args: &[String], as_json: bool) -> Result<(), String> {
    match args.first().map(String::as_str) {
        Some("bans") => {
            let bans = list_temp_bans();
            if as_json {
                println!("{}", serde_json::to_string_pretty(&bans).map_err(|e| e.to_string())?);
            } else if bans.is_empty() {
                println!("No active temporary WAF bans");
            } else {
                for b in bans {
                    println!("{:<18} hits={} expires={} reason={}", b.ip, b.hits, b.expires_at, b.reason);
                }
            }
            Ok(())
        }
        None | Some("status") | Some("overview") => {
            let st = get_runtime_status();
            let ov = get_overview();
            if as_json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&serde_json::json!({ "status": st, "overview": ov }))
                        .map_err(|e| e.to_string())?
                );
            } else {
                println!(
                    "WAF running={} listen={} requests={} blocked={} logged={} sites={}",
                    st.running, st.listen_addr, ov.total_requests, ov.blocked_requests, ov.logged_requests, ov.active_sites
                );
            }
            Ok(())
        }
        _ => Err("Usage: cero waf [status|bans] [--json]".into()),
    }
}

fn handle_firewall(args: &[String], as_json: bool) -> Result<(), String> {
    match args.first().map(String::as_str).unwrap_or("status") {
        "add" => {
            let direction = args.get(1).ok_or("Usage: cero firewall add <in|out> <ACCEPT|DROP|REJECT> <tcp|udp|icmp|all> [port] [comment]")?;
            let action = args.get(2).ok_or("Missing action (ACCEPT|DROP|REJECT)")?;
            let protocol = args.get(3).ok_or("Missing protocol (tcp|udp|icmp|all)")?;
            let port = args.get(4).cloned().filter(|s| s != "-");
            let comment = args.get(5).cloned();
            let rules = cero_core::firewall::add_rule(cero_core::firewall::AddFirewallRuleRequest {
                scope: None,
                target_ip: None,
                iface: None,
                security_group: None,
                macro_name: None,
                direction: direction.clone(),
                action: action.clone(),
                protocol: protocol.clone(),
                port,
                src_ip: None,
                src_port: None,
                log_level: None,
                comment,
            })?;
            if as_json {
                println!("{}", serde_json::to_string_pretty(&rules).map_err(|e| e.to_string())?);
            } else {
                println!("Added firewall rule (total={})", rules.len());
            }
        }
        "delete" => {
            let id: u32 = args.get(1).and_then(|s| s.parse().ok()).ok_or("Usage: cero firewall delete <id>")?;
            let rules = cero_core::firewall::delete_rule(id)?;
            if as_json {
                println!("{}", serde_json::to_string_pretty(&rules).map_err(|e| e.to_string())?);
            } else {
                println!("Deleted firewall rule {id} (total={})", rules.len());
            }
        }
        "apply" => {
            cero_core::firewall::apply_nftables()?;
            println!("Applied nftables firewall rules");
        }
        _ => {
            let rules = cero_core::firewall::list_rules();
            let opts = cero_core::firewall::get_fw_options();
            if as_json {
                println!("{}", serde_json::to_string_pretty(&serde_json::json!({"options": opts, "rules": rules})).unwrap_or_else(|_| "{}".into()));
            } else {
                println!("Firewall enabled={} rules={}", opts.enabled, rules.len());
                for r in rules {
                    println!("  #{} {} {} {} port={} {}", r.id, r.direction, r.action, r.protocol, r.port, r.comment);
                }
            }
        }
    }
    Ok(())
}

fn handle_sdn(args: &[String], as_json: bool) -> Result<(), String> {
    match args.first().map(String::as_str).unwrap_or("vnets") {
        "add" => {
            let name = args.get(1).ok_or("Usage: cero sdn add <name> <vxlan|simple|vlan|qinq> <vni> [cidr]")?;
            let zone_kind = args.get(2).cloned();
            let vni = args.get(3).and_then(|s| s.parse::<u32>().ok());
            let cidr = args.get(4).cloned();
            let v = cero_core::sdn::add_vnet(cero_core::sdn::AddVnetRequest {
                name: name.clone(),
                zone: None,
                zone_kind,
                vni,
                s_vlan: None,
                peers: None,
                cidr,
                dhcp_range: None,
                snat: None,
                bgp_asn: None,
                evpn_peers: None,
                vrf: None,
                l3vni: None,
                anycast_gw: None,
                bfd: None,
                ebgp_asn: None,
                ebgp_peers: None,
            })?;
            if as_json {
                println!("{}", serde_json::to_string_pretty(&v).map_err(|e| e.to_string())?);
            } else {
                println!("Added SDN vnet '{}' ({}, vni={})", v.name, v.zone_kind, v.vni);
            }
        }
        "delete" => {
            let name = args.get(1).ok_or("Usage: cero sdn delete <name>")?;
            cero_core::sdn::delete_vnet(name)?;
            println!("Deleted SDN vnet '{name}'");
        }
        "apply" => {
            cero_core::sdn::apply_sdn()?;
            println!("Applied SDN configuration");
        }
        _ => {
            let vnets = cero_core::sdn::list_vnets();
            if as_json {
                println!("{}", serde_json::to_string_pretty(&vnets).unwrap_or_else(|_| "[]".into()));
            } else {
                println!("SDN vnets={}", vnets.len());
                for v in vnets { println!("  - {} ({}, vni={})", v.name, v.zone_kind, v.vni); }
            }
        }
    }
    Ok(())
}

fn handle_ha(args: &[String], as_json: bool) -> Result<(), String> {
    match args.first().map(String::as_str).unwrap_or("status") {
        "enable" => {
            let rtype = args.get(1).ok_or("Usage: cero ha enable <vm|ct> <id> [group]")?;
            if !matches!(rtype.as_str(), "vm" | "ct") {
                return Err("Resource type must be 'vm' or 'ct'".into());
            }
            let vmid = parse_id(args.get(2))?;
            let group = args.get(3).cloned();
            let ct_name = if rtype == "ct" {
                list_containers().ok().and_then(|cs| cs.into_iter().find(|c| c.ctid == vmid).map(|c| c.name))
            } else {
                None
            };
            let list = cero_core::cluster::upsert_ha_resource(cero_core::cluster::UpsertHaRequest {
                vmid,
                resource_type: Some(rtype.clone()),
                ct_name,
                group,
                owner_node: None,
                desired_state: "started".into(),
                max_restart: None,
                max_relocate: None,
                enabled: Some(true),
            })?;
            if as_json {
                println!("{}", serde_json::to_string_pretty(&list).unwrap_or_else(|_| "[]".into()));
            } else {
                println!("Enabled HA for {rtype} {vmid}");
            }
        }
        "disable" => {
            let vmid = parse_id(args.get(1))?;
            let list = cero_core::cluster::delete_ha_resource(vmid)?;
            if as_json {
                println!("{}", serde_json::to_string_pretty(&list).unwrap_or_else(|_| "[]".into()));
            } else {
                println!("Disabled HA for VMID {vmid}");
            }
        }
        "groups" => {
            let groups = cero_core::cluster::list_ha_groups();
            if as_json {
                println!("{}", serde_json::to_string_pretty(&groups).unwrap_or_else(|_| "[]".into()));
            } else if groups.is_empty() {
                println!("No HA groups configured");
            } else {
                for g in groups {
                    println!("{} nodes={} restricted={}", g.name, g.nodes.join(","), g.restricted);
                }
            }
        }
        "affinity" => {
            let rules = cero_core::cluster::list_ha_affinity();
            if as_json {
                println!("{}", serde_json::to_string_pretty(&rules).unwrap_or_else(|_| "[]".into()));
            } else if rules.is_empty() {
                println!("No HA affinity rules configured");
            } else {
                for r in rules {
                    println!("{} kind={} resources={}", r.name, r.kind, r.resources.join(","));
                }
            }
        }
        _ => {
            let list = list_ha_resources();
            if as_json {
                println!("{}", serde_json::to_string_pretty(&list).unwrap_or_else(|_| "[]".into()));
            } else if list.is_empty() {
                println!("No HA resources configured");
            } else {
                println!("{:<6} {:<6} {:<16} {:<10} {:<10} {}", "ID", "TYPE", "OWNER", "STATE", "GROUP", "ENABLED");
                for r in list {
                    println!(
                        "{:<6} {:<6} {:<16} {:<10} {:<10} {}",
                        r.vmid,
                        r.resource_type,
                        if r.owner_node.is_empty() { "-" } else { &r.owner_node },
                        r.desired_state,
                        if r.group.is_empty() { "-" } else { &r.group },
                        r.enabled
                    );
                }
            }
        }
    }
    Ok(())
}

fn handle_node(args: &[String], as_json: bool) -> Result<(), String> {
    match args.first().map(String::as_str).unwrap_or("info") {
        "disks" => {
            let disks = list_disks_detailed();
            if as_json {
                println!("{}", serde_json::to_string_pretty(&disks).unwrap_or_else(|_| "[]".into()));
            } else {
                for d in disks {
                    println!("{:<12} {:>8}  {} {}", d.path, d.size, d.model, d.disk_type);
                }
            }
        }
        "updates" => {
            let pkgs = cero_core::system::list_apt_updates();
            if as_json {
                println!("{}", serde_json::to_string_pretty(&pkgs).unwrap_or_else(|_| "[]".into()));
            } else if pkgs.is_empty() {
                println!("No pending APT updates");
            } else {
                for p in pkgs { println!("{p}"); }
            }
        }
        "repos" => {
            let repos = cero_core::system::list_apt_repos();
            if as_json {
                println!("{}", serde_json::to_string_pretty(&repos).unwrap_or_else(|_| "[]".into()));
            } else {
                for r in repos {
                    println!("[{}] {} ({})", if r.enabled { "on" } else { "off" }, r.uri, r.file);
                }
            }
        }
        "seal-key" => {
            let act = args.get(1).map(String::as_str).unwrap_or("status");
            let out = if act == "seal" {
                let rm = args.iter().any(|a| a == "--remove-plain");
                cero_core::auth::seal_master_key_with_systemd_creds(rm)?
            } else {
                cero_core::auth::master_key_seal_status()
            };
            println!("{}", serde_json::to_string_pretty(&out).unwrap_or_else(|_| "{}".into()));
        }
        _ => {
            let t = collect_telemetry();
            if as_json {
                println!("{}", serde_json::to_string_pretty(&t).unwrap_or_else(|_| "{}".into()));
            } else {
                println!(
                    "node={} kernel={} cpu={:.1}% ({} cores) mem={}/{} MiB kvm={}",
                    t.hostname, t.kernel, t.cpu_usage_pct, t.cpu_cores,
                    t.mem_used_bytes / 1_048_576, t.mem_total_bytes / 1_048_576, t.kvm_available
                );
            }
        }
    }
    Ok(())
}

fn handle_network(args: &[String], as_json: bool) -> Result<(), String> {
    match args.first().map(String::as_str).unwrap_or("list") {
        "diff" => {
            let diff = cero_core::network::get_network_pending_diff();
            if as_json {
                println!("{}", serde_json::to_string_pretty(&serde_json::json!({"diff": diff})).unwrap_or_else(|_| "{}".into()));
            } else if diff.trim().is_empty() {
                println!("No pending network changes");
            } else {
                println!("{diff}");
            }
        }
        "apply" => {
            let secs = args
                .windows(2)
                .find(|w| w[0] == "--rollback-secs")
                .and_then(|w| w[1].parse::<u64>().ok())
                .unwrap_or(0);
            cero_core::network::apply_network_with_rollback(secs)?;
            if secs > 0 {
                let st = cero_core::network::network_rollback_status();
                println!("Applied network configuration with dead-man rollback (confirm via 'cero network confirm'): {st}");
            } else {
                println!("Applied network configuration");
            }
        }
        "confirm" => {
            cero_core::network::confirm_network_apply()?;
            println!("Confirmed network configuration (rollback timer cancelled)");
        }
        "revert" => {
            cero_core::network::revert_network_pending()?;
            println!("Reverted pending network changes");
        }
        _ => {
            let ifaces = cero_core::network::list_interfaces();
            if as_json {
                println!("{}", serde_json::to_string_pretty(&ifaces).unwrap_or_else(|_| "[]".into()));
            } else {
                println!("{:<14} {:<10} {:<8} {}", "IFACE", "TYPE", "STATE", "CIDR");
                for i in ifaces {
                    println!(
                        "{:<14} {:<10} {:<8} {}",
                        i.name,
                        i.kind,
                        i.state,
                        if i.ipv4.is_empty() { "-".into() } else { i.ipv4.join(",") }
                    );
                }
            }
        }
    }
    Ok(())
}

async fn handle_replication(args: &[String], as_json: bool) -> Result<(), String> {
    match args.first().map(String::as_str).unwrap_or("list") {
        "add" => {
            let dataset = args.get(1).ok_or("Usage: cero replication add <dataset> <target_host> <target_dataset> [interval_mins]")?;
            let target_host = args.get(2).ok_or("Missing <target_host>")?;
            let target_dataset = args.get(3).ok_or("Missing <target_dataset>")?;
            let interval_mins: u64 = args.get(4).and_then(|s| s.parse().ok()).unwrap_or(15);
            let job = cero_core::sdn::add_replication_job(cero_core::sdn::AddReplicationRequest {
                dataset: dataset.clone(),
                target_host: target_host.clone(),
                target_dataset: target_dataset.clone(),
                interval_mins,
            })?;
            if as_json {
                println!("{}", serde_json::to_string_pretty(&job).unwrap_or_else(|_| "{}".into()));
            } else {
                println!("Added replication job #{} ({} -> {}:{})", job.id, job.dataset, job.target_host, job.target_dataset);
            }
        }
        "delete" => {
            let id: u64 = args.get(1).and_then(|s| s.parse().ok()).ok_or("Usage: cero replication delete <id>")?;
            cero_core::sdn::delete_replication_job(id)?;
            println!("Deleted replication job #{id}");
        }
        "run" => {
            cero_core::sdn::run_due_replications().await;
            println!("Triggered due replication jobs");
        }
        _ => {
            let jobs = cero_core::sdn::list_replication_jobs();
            if as_json {
                println!("{}", serde_json::to_string_pretty(&jobs).unwrap_or_else(|_| "[]".into()));
            } else if jobs.is_empty() {
                println!("No replication jobs configured");
            } else {
                for j in jobs {
                    println!("#{} {} -> {}:{} ({}m) {}", j.id, j.dataset, j.target_host, j.target_dataset, j.interval_mins, j.last_status);
                }
            }
        }
    }
    Ok(())
}

fn handle_smb(args: &[String], as_json: bool) -> Result<(), String> {
    let st = cero_core::smb::smb_status();
    if args.first().map(String::as_str) == Some("shares") {
        if as_json {
            println!("{}", serde_json::to_string_pretty(&st.shares).unwrap_or_else(|_| "[]".into()));
        } else if st.shares.is_empty() {
            println!("No SMB shares configured");
        } else {
            for s in st.shares {
                println!("{} {} guest={} ro={} legacy_root={} users={}", s.name, s.path, s.guest_ok, s.read_only, s.legacy_force_root, s.valid_users);
            }
        }
    } else if as_json {
        println!("{}", serde_json::to_string_pretty(&st).unwrap_or_else(|_| "{}".into()));
    } else {
        println!("SMB installed={} active={} shares={} users={}", st.installed, st.active, st.shares.len(), st.users.len());
    }
    Ok(())
}

fn handle_cluster_ca(args: &[String], as_json: bool) -> Result<(), String> {
    match args.first().map(String::as_str).unwrap_or("status") {
        "init" => {
            let out = cero_core::cluster::init_cluster_ca()?;
            if as_json { println!("{}", serde_json::to_string_pretty(&out).unwrap_or_else(|_| "{}".into())); }
            else { println!("Cluster CA ready: cn={} serial={}", out["client_cn"], out["client_serial"]); }
        }
        "issue" => {
            let node = args.get(1).ok_or("Usage: cero cluster ca issue <node> [--rotate]")?;
            let rotate = args.iter().any(|a| a == "--rotate");
            let out = cero_core::cluster::issue_cluster_client_cert(node, rotate)?;
            println!("{}", serde_json::to_string_pretty(&out).unwrap_or_else(|_| "{}".into()));
        }
        "revoke" => {
            let target = args.get(1).ok_or("Usage: cero cluster ca revoke <node_or_serial>")?;
            let msg = if let Some(ser) = cero_core::cluster::revoke_cluster_node_cert(target)? {
                format!("Revoked node '{target}' serial={ser}")
            } else {
                let list = cero_core::cluster::revoke_cluster_serial(target)?;
                format!("Revoked serial '{target}' (total={})", list.len())
            };
            if as_json { println!("{}", serde_json::json!({"ok": true, "message": msg})); } else { println!("{msg}"); }
        }
        "mode" => {
            let v = match args.get(1).map(String::as_str) {
                Some("on" | "true" | "mtls") => true,
                Some("off" | "false" | "hybrid") => false,
                _ => return Err("Usage: cero cluster ca mode <on|off>".into()),
            };
            let res = cero_core::cluster::set_cluster_require_mtls(v)?;
            if as_json { println!("{}", serde_json::json!({"require_mtls": res})); } else { println!("require_mtls={res}"); }
        }
        _ => {
            let out = cero_core::cluster::cluster_ca_status();
            println!("{}", serde_json::to_string_pretty(&out).unwrap_or_else(|_| "{}".into()));
        }
    }
    Ok(())
}

async fn handle_cluster_kv(args: &[String], as_json: bool) -> Result<(), String> {
    match args.first().map(String::as_str).unwrap_or("list") {
        "get" => {
            let k = args.get(1).ok_or("Usage: cero cluster kv get <key>")?;
            let ent = cero_core::cluster::config_store_get(k).ok_or_else(|| format!("Key '{k}' not found"))?;
            if as_json { println!("{}", serde_json::to_string_pretty(&ent).unwrap_or_else(|_| "{}".into())); }
            else { println!("{} = {} (ts={} origin={})", ent.key, ent.value, ent.lamport_ts, ent.origin_node); }
        }
        "put" => {
            let k = args.get(1).ok_or("Usage: cero cluster kv put <key> <json_or_str>")?;
            let raw = args.get(2).ok_or("Missing value")?;
            let val: serde_json::Value = serde_json::from_str(raw).unwrap_or_else(|_| serde_json::Value::String(raw.clone()));
            let ent = cero_core::cluster::config_store_put(k, val)?;
            if as_json { println!("{}", serde_json::to_string_pretty(&ent).unwrap_or_else(|_| "{}".into())); }
            else { println!("Set {} (ts={} origin={})", ent.key, ent.lamport_ts, ent.origin_node); }
        }
        "delete" => {
            let k = args.get(1).ok_or("Usage: cero cluster kv delete <key>")?;
            let ent = cero_core::cluster::config_store_delete(k)?;
            if as_json { println!("{}", serde_json::to_string_pretty(&ent).unwrap_or_else(|_| "{}".into())); }
            else { println!("Deleted {} (tombstone ts={})", ent.key, ent.lamport_ts); }
        }
        "sync" => {
            let rep = cero_core::cluster::sync_config_store().await?;
            if as_json { println!("{}", serde_json::to_string_pretty(&rep).unwrap_or_else(|_| "{}".into())); }
            else { println!("{rep}"); }
        }
        _ => {
            let list = cero_core::cluster::config_store_list(false);
            if as_json { println!("{}", serde_json::to_string_pretty(&list).unwrap_or_else(|_| "[]".into())); }
            else if list.is_empty() { println!("Config store is empty"); }
            else {
                for e in list { println!("{} = {} (ts={} origin={})", e.key, e.value, e.lamport_ts, e.origin_node); }
            }
        }
    }
    Ok(())
}

fn validate_api_method_and_path(method: &str, path: &str) -> Result<String, String> {
    let m = method.trim().to_ascii_uppercase();
    if !matches!(m.as_str(), "GET" | "POST" | "PUT" | "DELETE") {
        return Err(format!("Unsupported HTTP method '{method}' (expected GET|POST|PUT|DELETE)"));
    }
    let p = path.trim();
    if !p.starts_with('/') || p.starts_with("//") || p.contains(char::is_whitespace) {
        return Err(format!("Invalid API path '{path}' (must start with single '/')"));
    }
    Ok(m)
}

async fn handle_api(args: &[String]) -> Result<(), String> {
    let method_raw = args.first().ok_or("Usage: cero api <GET|POST|PUT|DELETE> <path> [json_body]")?;
    let path = args.get(1).ok_or("Missing <path> (e.g. /api/v1/health)")?;
    let method = validate_api_method_and_path(method_raw, path)?;
    let url = format!("https://127.0.0.1:8006{path}");
    let mut cmd = tokio::process::Command::new("curl");
    cmd.args(["-sk", "--max-time", "30", "-X", &method]);
    let mut cfg = String::new();
    if let Ok(tok) = env::var("CERO_API_TOKEN") {
        if !tok.trim().is_empty() {
            let val = if tok.contains(' ') || tok.contains('=') { tok } else { format!("Bearer {tok}") };
            if let Some(h) = cero_core::cluster::curl_cfg_header("Authorization", &val) { cfg.push_str(&h); }
        }
    } else if let Ok(ck) = env::var("CERO_API_COOKIE") {
        if !ck.trim().is_empty() {
            if let Some(h) = cero_core::cluster::curl_cfg_header("Cookie", &ck) { cfg.push_str(&h); }
        }
    } else if std::path::Path::new(cero_core::cluster::CLUSTER_CLIENT_CERT).is_file()
        && std::path::Path::new(cero_core::cluster::CLUSTER_CLIENT_KEY).is_file()
    {
        cmd.args(["--cert", cero_core::cluster::CLUSTER_CLIENT_CERT, "--key", cero_core::cluster::CLUSTER_CLIENT_KEY]);
    } else if let Some(cl) = load_cluster() {
        if !cl.require_mtls && !cl.join_token.is_empty() {
            if let Some(h) = cero_core::cluster::curl_cfg_header("X-Cero-Cluster-Token", &cl.join_token) {
                cfg.push_str(&h);
            }
        }
    }
    if !cfg.is_empty() {
        cmd.args(["-K", "-"]).stdin(std::process::Stdio::piped());
    }
    if let Some(body) = args.get(2) {
        let _: serde_json::Value = serde_json::from_str(body).map_err(|e| format!("Invalid JSON body: {e}"))?;
        cmd.args(["-H", "Content-Type: application/json", "--data-binary", body]);
    }
    cmd.arg(&url).stdout(std::process::Stdio::piped()).stderr(std::process::Stdio::piped());
    let mut child = cmd.spawn().map_err(|e| format!("curl failed: {e}"))?;
    if !cfg.is_empty() {
        use tokio::io::AsyncWriteExt;
        if let Some(mut sin) = child.stdin.take() {
            let _ = sin.write_all(cfg.as_bytes()).await;
        }
    }
    let out = child.wait_with_output().await.map_err(|e| format!("curl wait failed: {e}"))?;
    if !out.stdout.is_empty() {
        print!("{}", String::from_utf8_lossy(&out.stdout));
        if !out.stdout.ends_with(b"\n") { println!(); }
    }
    if !out.status.success() {
        return Err(String::from_utf8_lossy(&out.stderr).trim().to_string());
    }
    Ok(())
}

fn completion_script(shell: &str) -> Result<String, String> {
    let subspecs: &[(&str, &str)] = &[
        ("status", ""),
        ("vm", "list create start stop shutdown pause resume reset hibernate move-disk delete snapshot clone migrate backup"),
        ("ct", "list create start stop reboot enter resize clone snapshot migrate backup delete"),
        ("storage", "list disks sync-mounts orphans luks zfs-encrypted add delete"),
        ("user", "list add delete"),
        ("backup", "list restore delete dedup"),
        ("services", "list start stop restart"),
        ("waf", "status bans"),
        ("tasks", ""),
        ("audit", ""),
        ("cluster", "status apply-synced kv repin-ssh ca"),
        ("node", "info disks updates repos seal-key"),
        ("network", "list diff apply confirm revert"),
        ("replication", "list add delete run"),
        ("smb", "status shares"),
        ("ha", "status enable disable groups affinity"),
        ("stonith", "list fence"),
        ("qdevice", "status"),
        ("firewall", "status list add delete apply"),
        ("sdn", "vnets list add delete apply"),
        ("report", ""),
        ("api", "GET POST PUT DELETE"),
        ("completion", "bash zsh"),
    ];
    let top = subspecs.iter().map(|(c, _)| *c).collect::<Vec<_>>().join(" ");
    match shell {
        "bash" => {
            let cases = subspecs
                .iter()
                .filter(|(_, s)| !s.is_empty())
                .map(|(c, s)| format!("      {c}) COMPREPLY=( $(compgen -W \"{s}\" -- \"$cur\") ) ;;"))
                .collect::<Vec<_>>()
                .join("\n");
            Ok(format!(
                "_cero() {{\n  local cur=${{COMP_WORDS[COMP_CWORD]}}\n  local prev=${{COMP_WORDS[1]}}\n  if [[ $COMP_CWORD -eq 1 ]]; then\n    COMPREPLY=( $(compgen -W \"{top}\" -- \"$cur\") )\n  elif [[ $COMP_CWORD -eq 2 ]]; then\n    case \"$prev\" in\n{cases}\n    esac\n  fi\n}}\ncomplete -F _cero cero"
            ))
        }
        "zsh" => {
            let cases = subspecs
                .iter()
                .filter(|(_, s)| !s.is_empty())
                .map(|(c, s)| format!("      {c}) sub=({s}); _describe 'subcommand' sub ;;"))
                .collect::<Vec<_>>()
                .join("\n");
            Ok(format!(
                "#compdef cero\n_cero() {{\n  local -a cmds=({top}) sub\n  if (( CURRENT == 2 )); then\n    _describe 'command' cmds\n  elif (( CURRENT == 3 )); then\n    case \"${{words[2]}}\" in\n{cases}\n    esac\n  fi\n}}\n_cero \"$@\""
            ))
        }
        _ => Err("Usage: cero completion <bash|zsh>".into()),
    }
}

fn handle_completion(args: &[String]) -> Result<(), String> {
    let shell = args.first().map(String::as_str).unwrap_or("bash");
    println!("{}", completion_script(shell)?);
    Ok(())
}

fn handle_tasks(args: &[String], as_json: bool) -> Result<(), String> {
    let limit: usize = args.first().and_then(|s| s.parse().ok()).unwrap_or(20).min(200);
    let raw = std::fs::read_to_string("/var/log/cero-ve/tasks/index.json").unwrap_or_else(|_| "[]".into());
    let items: Vec<serde_json::Value> = serde_json::from_str(&raw).unwrap_or_default();
    let slice: Vec<&serde_json::Value> = items.iter().take(limit).collect();
    if as_json {
        println!("{}", serde_json::to_string_pretty(&slice).map_err(|e| e.to_string())?);
    } else {
        println!("{:<10} {:<18} {:<18} {}", "STATUS", "ACTION", "TARGET", "USER");
        for t in slice {
            println!(
                "{:<10} {:<18} {:<18} {}",
                t.get("status").and_then(|v| v.as_str()).unwrap_or("-"),
                t.get("action").and_then(|v| v.as_str()).unwrap_or("-"),
                t.get("target").and_then(|v| v.as_str()).unwrap_or("-"),
                t.get("user").and_then(|v| v.as_str()).unwrap_or("-")
            );
        }
    }
    Ok(())
}

fn parse_kv_flags(args: &[String]) -> Result<std::collections::BTreeMap<String, String>, String> {
    let mut map = std::collections::BTreeMap::new();
    let mut i = 0;
    while i < args.len() {
        let a = &args[i];
        let Some(rest) = a.strip_prefix("--") else {
            return Err(format!("Unexpected positional argument '{a}' (expected --flag value)"));
        };
        if let Some((k, v)) = rest.split_once('=') {
            map.insert(k.to_string(), v.to_string());
            i += 1;
        } else if let Some(next) = args.get(i + 1) {
            if next.starts_with("--") {
                map.insert(rest.to_string(), "true".to_string());
                i += 1;
            } else {
                map.insert(rest.to_string(), next.clone());
                i += 2;
            }
        } else {
            map.insert(rest.to_string(), "true".to_string());
            i += 1;
        }
    }
    Ok(map)
}

fn parse_id(raw: Option<&String>) -> Result<u32, String> {
    raw.and_then(|s| s.parse::<u32>().ok())
        .ok_or_else(|| "Missing or invalid numeric VMID".into())
}

fn print_help() {
    println!(
        "cero v{} - Official Cero VE Administration CLI (replaces qm/pct/pvesm/pvecm)\n\n\
         Commands:\n\
         \x20 cero status [--json]\n\
         \x20 cero vm [list|create --name N ...|start|stop|shutdown|pause|resume|reset|hibernate|move-disk|delete|snapshot|clone|migrate|backup] ...\n\
         \x20 cero ct [list|create --name N ...|start|stop|reboot|enter|resize|clone|snapshot|migrate|backup|delete] ...\n\
         \x20 cero storage [list|disks|sync-mounts|orphans [--purge <uri>...]|luks <status|format|open|close>|zfs-encrypted [list|create|load-key|unload-key]|add <id> <kind> <target> [content]|delete <id>] [--json]\n\
         \x20 cero user [list|add <username> <role> <password|-> [comment]|delete <username>] [--json]\n\
         \x20 cero backup [list|restore <archive>|delete <archive>|dedup [list|put|restore|delete|gc|pull <peer> <snap_id>]] [--json]\n\
         \x20 cero services [list|start|stop|restart <unit>] [--json]\n\
         \x20 cero waf [status|bans] [--json]\n\
         \x20 cero tasks [limit] [--json]\n\
         \x20 cero audit [limit] [--json]\n\
         \x20 cero cluster [status|apply-synced|kv [list|get|put|delete|sync]|ca [status|init|issue <node>|revoke <target>|mode <on|off>]|repin-ssh <peer>] [--json]\n\
         \x20 cero node [info|disks|updates|repos|seal-key [status|seal]] [--json]\n\
         \x20 cero network [list|diff|apply [--rollback-secs N]|confirm|revert] [--json]\n\
         \x20 cero replication [list|add <dataset> <target_host> <target_dataset> [interval_mins]|delete <id>|run] [--json]\n\
         \x20 cero smb [status|shares] [--json]\n\
         \x20 cero ha [status|enable <vm|ct> <id> [group]|disable <id>|groups|affinity] [--json]\n\
         \x20 cero stonith [list|fence <node> <status|reset|off>] [--json]\n\
         \x20 cero qdevice [status] [--json]\n\
         \x20 cero firewall [status|list|add <in|out> <ACCEPT|DROP|REJECT> <proto> [port] [comment]|delete <id>|apply] [--json]\n\
         \x20 cero sdn [vnets|list|add <name> <vxlan|simple|vlan|qinq> <vni> [cidr]|delete <name>|apply] [--json]\n\
         \x20 cero report [--json]\n\
         \x20 cero api <GET|POST|PUT|DELETE> <path> [json_body]\n\
         \x20 cero completion <bash|zsh>",
        env!("CARGO_PKG_VERSION")
    );
}

#[cfg(test)]
mod tests {
    use super::{parse_kv_flags, strip_json_flag};

    #[test]
    fn strips_json_flag_anywhere() {
        let (args, is_json) = strip_json_flag(vec!["vm".into(), "--json".into(), "list".into()]);
        assert!(is_json);
        assert_eq!(args, vec!["vm", "list"]);
        let (args2, is_json2) = strip_json_flag(vec!["status".into()]);
        assert!(!is_json2);
        assert_eq!(args2, vec!["status"]);
    }

    #[test]
    fn parses_kv_flags_forms() {
        let f = parse_kv_flags(&[
            "--name".into(), "web1".into(),
            "--cores=4".into(),
            "--onboot".into(),
            "--password".into(), "-".into(),
        ]).unwrap();
        assert_eq!(f.get("name").map(String::as_str), Some("web1"));
        assert_eq!(f.get("cores").map(String::as_str), Some("4"));
        assert_eq!(f.get("onboot").map(String::as_str), Some("true"));
        assert_eq!(f.get("password").map(String::as_str), Some("-"));
        assert!(parse_kv_flags(&["bare".into()]).is_err());
    }

    #[test]
    fn generates_level2_completion_scripts() {
        let bash = super::completion_script("bash").unwrap();
        assert!(bash.contains("report"));
        assert!(bash.contains("repin-ssh"));
        assert!(bash.contains("COMP_CWORD -eq 2"));
        let zsh = super::completion_script("zsh").unwrap();
        assert!(zsh.contains("CURRENT == 3"));
        assert!(zsh.contains("dedup"));
        assert!(super::completion_script("fish").is_err());
    }

    #[test]
    fn validates_cero_api_method_and_path() {
        assert_eq!(super::validate_api_method_and_path("get", "/api/v1/health").unwrap(), "GET");
        assert_eq!(super::validate_api_method_and_path("POST", "/api/v1/vms").unwrap(), "POST");
        assert!(super::validate_api_method_and_path("TRACE", "/api/v1/health").is_err());
        assert!(super::validate_api_method_and_path("GET", "//evil.com").is_err());
        assert!(super::validate_api_method_and_path("GET", "http://127.0.0.1").is_err());
    }
}
