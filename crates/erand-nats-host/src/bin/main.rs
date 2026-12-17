//! Demo CLI: load `erand_nats.wasm`, initialize its PQC identity, and print
//! the resulting public identity JSON.
//!
//! Usage:
//!   erand-nats-host <path-to-erand_nats.wasm>

use erand_nats_host::ErandNatsInstance;

fn main() -> anyhow::Result<()> {
    let wasm_path = std::env::args()
        .nth(1)
        .unwrap_or_else(|| "target/wasm32-wasip2/debug/erand_nats.wasm".to_string());

    println!("Loading erand-nats component from: {wasm_path}");
    let mut instance = ErandNatsInstance::load(&wasm_path)?;

    let config_json = r#"{"network":"demo","epoch":"0","key_epoch":"demo-epoch"}"#;
    instance
        .init_bridge(config_json)?
        .map_err(anyhow::Error::msg)?;

    let identity = instance.get_identity()?.map_err(anyhow::Error::msg)?;
    println!("erand-nats identity: {identity}");

    let health = instance.nats_health_check()?;
    println!("health: {health}");

    Ok(())
}
