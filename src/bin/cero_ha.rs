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
                    Ok(Some(msg)) => println!("cero-ha ACME: {msg}"),
                    Ok(None) => {}
                    Err(e) => eprintln!("cero-ha ACME error: {e}"),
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
        let mut last_sent: std::collections::HashMap<String, u64> = std::collections::HashMap::new();
        loop {
            interval.tick().await;
            let now = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_secs())
                .unwrap_or(0);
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
                    if sp >= 90.0 {
                        alerts.push((format!("pool-full-{}", p.id), format!("Storage pool '{}' is {sp:.1}% full", p.id)));
                    }
                }
            }
            for (key, msg) in alerts {
                let prev = last_sent.get(&key).copied().unwrap_or(0);
                if now.saturating_sub(prev) >= 3600 {
                    last_sent.insert(key, now);
                    let _ = cero_core::system::dispatch_notification_filtered("Cero VE Health Alert", &msg, None, None).await;
                }
            }
        }
    });
    run_ha_watchdog().await;
}
