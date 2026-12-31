use std::time::Duration;

use cero_core::backup::{run_due_pbs_jobs, run_due_schedules};
use cero_core::cluster::{load_cluster, run_ha_watchdog, sync_cluster_configs};
use cero_core::enterprise::maybe_auto_renew_acme;
use cero_core::sdn::run_due_replications;

#[tokio::main]
async fn main() {
    println!(
        "cero-ha v{} started (isolated workers: HA 15s, Backup/PBS/Replication/Sync/ACME 60s)",
        env!("CARGO_PKG_VERSION")
    );
    // Isolate slow backup/PBS/replication jobs so they never stall cluster sync or HA.
    tokio::spawn(async {
        let mut interval = tokio::time::interval(Duration::from_secs(60));
        loop {
            interval.tick().await;
            run_due_schedules().await;
        }
    });
    tokio::spawn(async {
        let mut interval = tokio::time::interval(Duration::from_secs(60));
        loop {
            interval.tick().await;
            run_due_pbs_jobs().await;
        }
    });
    tokio::spawn(async {
        let mut interval = tokio::time::interval(Duration::from_secs(60));
        loop {
            interval.tick().await;
            run_due_replications().await;
        }
    });
    tokio::spawn(async {
        let mut interval = tokio::time::interval(Duration::from_secs(60));
        let mut ticks = 0u64;
        loop {
            interval.tick().await;
            if ticks % 1440 == 0 {
                match maybe_auto_renew_acme().await {
                    Ok(Some(msg)) => {
                        println!("cero-ha ACME: {msg}");
                        if cero_core::system::get_notification_config().notify_on_health {
                            let _ = cero_core::system::dispatch_notification("ACME Certificate Renewed", &msg).await;
                        }
                    }
                    Ok(None) => {}
                    Err(e) => {
                        eprintln!("cero-ha ACME error: {e}");
                        if cero_core::system::get_notification_config().notify_on_health {
                            let _ = cero_core::system::dispatch_notification("ACME Auto-Renew Failed", &e).await;
                        }
                    }
                }
            }
            ticks = ticks.wrapping_add(1);
            if let Some(cl) = load_cluster() {
                if cl.nodes.len() > 1 {
                    let _ = sync_cluster_configs().await;
                }
            }
        }
    });
    tokio::spawn(async {
        let mut interval = tokio::time::interval(Duration::from_secs(300));
        let mut active_alerts: std::collections::HashMap<String, String> = std::collections::HashMap::new();
        loop {
            interval.tick().await;
            let mut alerts: Vec<(String, String)> = Vec::new();
            let tel = cero_core::telemetry::collect_telemetry();
            if tel.mem_total_bytes > 0 {
                let mp = (tel.mem_used_bytes as f64 / tel.mem_total_bytes as f64) * 100.0;
                if mp >= 95.0 {
                    alerts.push(("host-mem-high".into(), format!("Host RAM usage critical: {mp:.1}% on {}", tel.hostname)));
                }
            }
            for p in cero_core::storage_pools::list_pools() {
                if p.total_bytes > 0 {
                    let sp = (p.used_bytes as f64 / p.total_bytes as f64) * 100.0;
                    if sp >= 85.0 {
                        alerts.push((format!("pool-full-{}", p.id), format!("Storage pool '{}' is {sp:.1}% full", p.id)));
                    }
                }
            }
            // Root filesystem usage >= 85%
            if let Ok(out) = std::process::Command::new("df").args(["-P", "/"]).output() {
                if out.status.success() {
                    if let Some(line) = String::from_utf8_lossy(&out.stdout).lines().nth(1) {
                        if let Some(pct_str) = line.split_whitespace().nth(4) {
                            if let Ok(pct) = pct_str.trim_end_matches('%').parse::<u32>() {
                                if pct >= 85 {
                                    alerts.push(("root-disk-high".into(), format!("Root filesystem '/' usage is {pct}% on {}", tel.hostname)));
                                }
                            }
                        }
                    }
                }
            }
            // Degraded mdadm RAID arrays
            if let Ok(mdstat) = std::fs::read_to_string("/proc/mdstat") {
                for line in mdstat.lines() {
                    let degraded = line.split('[').skip(1).any(|part| {
                        part.split_once(']')
                            .is_some_and(|(s, _)| !s.is_empty() && s.contains('_') && s.bytes().all(|b| b == b'U' || b == b'_'))
                    });
                    if degraded {
                        alerts.push(("mdadm-degraded".into(), format!("Degraded mdadm RAID detected on {}: {}", tel.hostname, line.trim())));
                        break;
                    }
                }
            }
            // TLS certificate expiry (<14 days)
            if let Ok(st) = std::process::Command::new("openssl")
                .args(["x509", "-checkend", "1209600", "-noout", "-in", "/etc/cero-ve/tls/cert.pem"])
                .stdout(std::process::Stdio::null())
                .stderr(std::process::Stdio::null())
                .status()
            {
                if st.code() == Some(1) {
                    alerts.push(("tls-expiring".into(), format!("TLS certificate on {} expires within 14 days", tel.hostname)));
                }
            }
            // ZFS pool health
            if let Ok(out) = std::process::Command::new("timeout").args(["-k", "2", "5", "zpool", "status", "-x"]).output() {
                if out.status.success() {
                    let txt = String::from_utf8_lossy(&out.stdout).trim().to_string();
                    if !txt.is_empty() && !txt.contains("all pools are healthy") && !txt.contains("no pools available") {
                        alerts.push(("zfs-unhealthy".into(), format!("ZFS alert on {}: {txt}", tel.hostname)));
                    }
                }
            }
            // Disk SMART health
            if let Ok(out) = std::process::Command::new("timeout").args(["-k", "2", "5", "lsblk", "-ndo", "NAME,TYPE"]).output() {
                if out.status.success() {
                    for line in String::from_utf8_lossy(&out.stdout).lines() {
                        let cols: Vec<&str> = line.split_whitespace().collect();
                        if cols.len() == 2 && cols[1] == "disk" {
                            let dev = format!("/dev/{}", cols[0]);
                            if let Ok(so) = std::process::Command::new("timeout").args(["-k", "2", "5", "smartctl", "-H", &dev]).output() {
                                let txt = String::from_utf8_lossy(&so.stdout);
                                if txt.contains("FAILED") {
                                    alerts.push((format!("smart-fail-{}", cols[0]), format!("SMART health FAILED for {dev} on {}", tel.hostname)));
                                }
                            }
                        }
                    }
                }
            }
            let ncfg = cero_core::system::get_notification_config();
            if !ncfg.notify_on_health {
                active_alerts.clear();
                continue;
            }
            let current_keys: std::collections::HashSet<&str> = alerts.iter().map(|(k, _)| k.as_str()).collect();
            active_alerts.retain(|k, _| current_keys.contains(k.as_str()));
            for (key, msg) in alerts {
                if cero_core::system::is_alert_muted(&ncfg, &key) {
                    active_alerts.remove(&key);
                    continue;
                }
                if active_alerts.get(&key).map(String::as_str) != Some(msg.as_str()) {
                    active_alerts.insert(key, msg.clone());
                    let _ = cero_core::system::dispatch_notification_filtered("Cero VE Health Alert", &msg, None, None).await;
                }
            }
        }
    });
    run_ha_watchdog().await;
}
