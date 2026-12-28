#[tokio::main]
async fn main() {
    println!("cero-waf v{} starting (standalone WAF proxy)", env!("CARGO_PKG_VERSION"));
    cero_core::waf::run_waf_standalone().await;
}
