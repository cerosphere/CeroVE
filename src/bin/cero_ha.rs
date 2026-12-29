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
    run_ha_watchdog().await;
}
