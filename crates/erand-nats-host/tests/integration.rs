//! End-to-end integration test: the real, compiled `erand_nats.wasm`
//! Component Model artifact, loaded via `wasmtime`, connecting over a
//! genuine TCP socket to `erand-nats-testkit`'s mock NATS server, and
//! completing a publish/subscribe round trip — proving the whole stack
//! (WIT interfaces, wasi:sockets networking inside the component, the
//! hand-rolled NATS wire codec, and the host's wasmtime wiring) works
//! together, not just in isolation.
//!
//! Run with: `cargo test -p erand-nats-host --test integration`
//!
//! The component these tests load is built on demand — a plain
//! `cargo test` from a fresh clone works, with no separate build step to
//! remember. `wasm32-wasip2` must be installed (`rustup target add
//! wasm32-wasip2`); if it isn't, these tests fail with that instruction
//! rather than quietly skipping. A test that can silently not run is a
//! test that eventually doesn't.
//!
//! Set `ERAND_NATS_WASM` to test a specific artifact (a release build, or
//! the output of the `cargo component` path) instead.

use erand_nats::identity::Identity;
use erand_nats_host::ErandNatsInstance;
use erand_nats_testkit::MockNatsServer;

/// Locate the component, building it if it isn't there yet.
///
/// The nested `cargo build` deliberately uses its own target directory:
/// the outer `cargo test` holds a lock on the workspace target dir for the
/// duration of the run, so building into it from inside a test deadlocks.
fn wasm_path() -> String {
    use std::sync::OnceLock;
    static PATH: OnceLock<String> = OnceLock::new();

    PATH.get_or_init(|| {
        if let Ok(explicit) = std::env::var("ERAND_NATS_WASM") {
            return explicit;
        }

        let workspace_built = "../../target/wasm32-wasip2/debug/erand_nats.wasm";
        if std::path::Path::new(workspace_built).exists() {
            return workspace_built.to_string();
        }

        let bootstrap_dir = "../../target/test-component";
        let output = std::process::Command::new(
            std::env::var("CARGO").unwrap_or_else(|_| "cargo".to_string()),
        )
        .args(["build", "-p", "erand-nats", "--target", "wasm32-wasip2"])
        .env("CARGO_TARGET_DIR", bootstrap_dir)
        .output()
        .expect("failed to run cargo to build the erand-nats component");

        assert!(
            output.status.success(),
            "could not build the erand-nats component the integration tests load.
             If the target is missing, run: rustup target add wasm32-wasip2
             Or point ERAND_NATS_WASM at an already-built artifact.

             cargo said:
{}",
            String::from_utf8_lossy(&output.stderr)
        );

        format!("{bootstrap_dir}/wasm32-wasip2/debug/erand_nats.wasm")
    })
    .clone()
}

fn load_instance() -> ErandNatsInstance {
    let path = wasm_path();
    ErandNatsInstance::load(&path).unwrap_or_else(|e| panic!("failed to load {path}: {e:#}"))
}

#[test]
fn bridge_init_and_identity() {
    let mut instance = load_instance();
    let config_json = r#"{"network":"testnet","epoch":"0","key_epoch":"test-epoch"}"#;
    instance
        .init_bridge(config_json)
        .unwrap()
        .expect("init should succeed");

    let identity_json = instance
        .get_identity()
        .unwrap()
        .expect("identity should be available");
    assert!(identity_json.contains("\"node_id\""));
    assert!(identity_json.contains("\"sig_public_key\""));
    assert!(identity_json.contains("test-epoch"));
}

#[test]
fn issue_and_verify_credential_roundtrip() {
    let mut instance = load_instance();
    instance
        .init_bridge(r#"{"network":"testnet","epoch":"0","key_epoch":"e1"}"#)
        .unwrap()
        .expect("init");
    instance
        .mark_revocation_synced()
        .unwrap()
        .expect("mark_revocation_synced");

    let identity_json = instance.get_identity().unwrap().unwrap();
    let identity: serde_json::Value = serde_json::from_str(&identity_json).unwrap();
    let node_id = identity["node_id"].as_str().unwrap().to_string();
    let sig_pk: Vec<u8> = identity["sig_public_key"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| v.as_u64().unwrap() as u8)
        .collect();

    let permissions_json = r#"{"publish_allow":["erend.testnet.>"],"publish_deny":[],"subscribe_allow":["erend.testnet.>"],"subscribe_deny":[],"max_response_count":null}"#;

    let credential_bytes = instance
        .issue_credential(&node_id, &sig_pk, permissions_json, 900)
        .unwrap()
        .expect("issue_credential should succeed");
    assert!(!credential_bytes.is_empty());

    let trusted = vec![(node_id.clone(), sig_pk.clone())];
    let verified = instance
        .verify_credential(&credential_bytes, &trusted)
        .unwrap()
        .expect("verify_credential should not error");
    assert!(
        verified,
        "self-issued credential with itself as trusted issuer should verify"
    );

    // The right node id paired with the wrong key is not a trusted issuer.
    // Without this, an issuer list of bare node ids would accept a credential
    // minted by anyone who names a trusted node as its issuer.
    let mut wrong_key = sig_pk.clone();
    wrong_key[0] ^= 0xff;
    let mismatched = vec![(node_id.clone(), wrong_key)];
    let verified = instance
        .verify_credential(&credential_bytes, &mismatched)
        .unwrap()
        .expect("verify_credential should not error");
    assert!(
        !verified,
        "issuer node id matching but key not matching must not verify"
    );
}

/// Plaintext-transport (dev/loopback) path: `require_pqc_tunnel` is
/// explicitly disabled in the init config. This proves the pre-existing
/// pub/sub round trip still works when a deployment deliberately opts out
/// of the PQC AEAD Tunnel Mode for local/dev testing against a plaintext
/// mock broker (architecture doc §5.3 Mode 2 is the *default*, not the
/// *only*, mode this component supports — see `docs/ARCHITECTURE.md`
/// "IDR-ERN-8"). The tunnel-*required* path is proven separately by
/// [`nats_connect_with_pqc_tunnel_encrypts_wire_end_to_end`] below.
#[test]
fn nats_connect_publish_subscribe_roundtrip_through_real_component() {
    // Start a mock NATS server on an OS-assigned loopback port.
    let server = MockNatsServer::start("127.0.0.1:0").expect("mock server should start");
    let addr = server.addr_string();

    // --- Subscriber instance: a second, independent component instance ---
    let mut subscriber = load_instance();
    subscriber
        .init_bridge(r#"{"network":"testnet","epoch":"0","key_epoch":"sub-epoch","require_pqc_tunnel":false}"#)
        .unwrap()
        .expect("subscriber init");
    subscriber
        .mark_revocation_synced()
        .unwrap()
        .expect("mark_revocation_synced");

    let sub_identity_json = subscriber.get_identity().unwrap().unwrap();
    let sub_identity: serde_json::Value = serde_json::from_str(&sub_identity_json).unwrap();
    let sub_node_id = sub_identity["node_id"].as_str().unwrap().to_string();
    let sub_sig_pk: Vec<u8> = sub_identity["sig_public_key"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| v.as_u64().unwrap() as u8)
        .collect();

    let permissions_json = r#"{"publish_allow":["erend.testnet.>"],"publish_deny":[],"subscribe_allow":["erend.testnet.>"],"subscribe_deny":[],"max_response_count":null}"#;
    let sub_credential = subscriber
        .issue_credential(&sub_node_id, &sub_sig_pk, permissions_json, 900)
        .unwrap()
        .expect("issue credential for subscriber");

    let cluster_urls = vec![format!("nats://{addr}")];
    subscriber
        .nats_connect(&sub_credential, &cluster_urls)
        .unwrap()
        .expect("subscriber nats-connect should succeed");
    assert_eq!(subscriber.nats_connection_state().unwrap(), "connected");

    let sid = subscriber
        .nats_subscribe("erend.testnet.0.gossip.tx")
        .unwrap()
        .expect("subscribe should succeed");

    // --- Publisher instance: its own independent component instance ---
    let mut publisher = load_instance();
    publisher
        .init_bridge(r#"{"network":"testnet","epoch":"0","key_epoch":"pub-epoch","require_pqc_tunnel":false}"#)
        .unwrap()
        .expect("publisher init");
    publisher
        .mark_revocation_synced()
        .unwrap()
        .expect("mark_revocation_synced");
    let pub_identity_json = publisher.get_identity().unwrap().unwrap();
    let pub_identity: serde_json::Value = serde_json::from_str(&pub_identity_json).unwrap();
    let pub_node_id = pub_identity["node_id"].as_str().unwrap().to_string();
    let pub_sig_pk: Vec<u8> = pub_identity["sig_public_key"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| v.as_u64().unwrap() as u8)
        .collect();
    let pub_credential = publisher
        .issue_credential(&pub_node_id, &pub_sig_pk, permissions_json, 900)
        .unwrap()
        .expect("issue credential for publisher");

    publisher
        .nats_connect(&pub_credential, &cluster_urls)
        .unwrap()
        .expect("publisher nats-connect should succeed");

    publisher
        .nats_publish("erend.testnet.0.gossip.tx", b"hello from erand-nats", &[])
        .unwrap()
        .expect("publish should succeed");

    // Poll the subscriber until the message arrives (or time out).
    let mut received = None;
    for _ in 0..50 {
        if let Some(msg) = subscriber.nats_poll(sid).unwrap() {
            received = Some(msg);
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(20));
    }

    let msg = received.expect("subscriber should have received the published message");
    assert_eq!(msg.subject, "erend.testnet.0.gossip.tx");
    assert_eq!(msg.payload, b"hello from erand-nats");

    assert!(server.published_count() >= 1);
}

/// Proves the PQC AEAD Tunnel Mode (architecture doc §5.3 Mode 2) is
/// actually wired into the live socket path of the **real, compiled**
/// component — not merely unit-tested in isolation. Two independent
/// component instances (publisher + subscriber) both tunnel-connect to a
/// `MockNatsServer::start_with_tunnel` instance standing in for the
/// Sentinel/NATS-cluster-facing endpoint (architecture doc §4.4), and
/// complete a publish/subscribe round trip whose every wire byte —
/// `INFO`, `CONNECT`, `SUB`, `PUB`, `MSG` — is ChaCha20-Poly1305-sealed.
///
/// `nats-health-check`'s `pqc_tunnel_active` field is also asserted on
/// both instances as a second, independent confirmation that the tunnel
/// path (not the plaintext fallback) was actually taken.
#[test]
fn nats_connect_with_pqc_tunnel_encrypts_wire_end_to_end() {
    // The mock server plays the "Sentinel" role: it holds its own PQC
    // identity and requires every connecting client to complete the
    // tunnel bootstrap before any NATS protocol byte is exchanged.
    let sentinel = Identity::generate("sentinel-epoch").expect("sentinel identity");
    let sentinel_kem_pub_json = sentinel
        .public()
        .expect("sentinel public")
        .kem_public_key_json;

    let server = MockNatsServer::start_with_tunnel("127.0.0.1:0", sentinel)
        .expect("tunnel-required mock server should start");
    let addr = server.addr_string();

    let init_config = |key_epoch: &str| {
        serde_json::json!({
            "network": "testnet",
            "epoch": "0",
            "key_epoch": key_epoch,
            "require_pqc_tunnel": true,
            "tunnel_peer_kem_public_key_json": sentinel_kem_pub_json,
        })
        .to_string()
    };

    let permissions_json = r#"{"publish_allow":["erend.testnet.>"],"publish_deny":[],"subscribe_allow":["erend.testnet.>"],"subscribe_deny":[],"max_response_count":null}"#;
    let cluster_urls = vec![format!("nats://{addr}")];

    // --- Subscriber ---
    let mut subscriber = load_instance();
    subscriber
        .init_bridge(&init_config("sub-tunnel-epoch"))
        .unwrap()
        .expect("subscriber init");
    subscriber
        .mark_revocation_synced()
        .unwrap()
        .expect("mark_revocation_synced");

    let sub_identity: serde_json::Value =
        serde_json::from_str(&subscriber.get_identity().unwrap().unwrap()).unwrap();
    let sub_node_id = sub_identity["node_id"].as_str().unwrap().to_string();
    let sub_sig_pk: Vec<u8> = sub_identity["sig_public_key"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| v.as_u64().unwrap() as u8)
        .collect();
    let sub_credential = subscriber
        .issue_credential(&sub_node_id, &sub_sig_pk, permissions_json, 900)
        .unwrap()
        .expect("issue credential for subscriber");

    subscriber
        .nats_connect(&sub_credential, &cluster_urls)
        .unwrap()
        .expect("subscriber tunnel nats-connect should succeed");
    assert_eq!(subscriber.nats_connection_state().unwrap(), "connected");

    let sub_health: serde_json::Value =
        serde_json::from_str(&subscriber.nats_health_check().unwrap()).unwrap();
    assert_eq!(
        sub_health["pqc_tunnel_active"], true,
        "subscriber should report an active PQC tunnel"
    );

    let sid = subscriber
        .nats_subscribe("erend.testnet.0.gossip.tx")
        .unwrap()
        .expect("subscribe should succeed");

    // --- Publisher ---
    let mut publisher = load_instance();
    publisher
        .init_bridge(&init_config("pub-tunnel-epoch"))
        .unwrap()
        .expect("publisher init");
    publisher
        .mark_revocation_synced()
        .unwrap()
        .expect("mark_revocation_synced");

    let pub_identity: serde_json::Value =
        serde_json::from_str(&publisher.get_identity().unwrap().unwrap()).unwrap();
    let pub_node_id = pub_identity["node_id"].as_str().unwrap().to_string();
    let pub_sig_pk: Vec<u8> = pub_identity["sig_public_key"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| v.as_u64().unwrap() as u8)
        .collect();
    let pub_credential = publisher
        .issue_credential(&pub_node_id, &pub_sig_pk, permissions_json, 900)
        .unwrap()
        .expect("issue credential for publisher");

    publisher
        .nats_connect(&pub_credential, &cluster_urls)
        .unwrap()
        .expect("publisher tunnel nats-connect should succeed");

    let pub_health: serde_json::Value =
        serde_json::from_str(&publisher.nats_health_check().unwrap()).unwrap();
    assert_eq!(
        pub_health["pqc_tunnel_active"], true,
        "publisher should report an active PQC tunnel"
    );

    publisher
        .nats_publish(
            "erend.testnet.0.gossip.tx",
            b"hello over the pqc tunnel",
            &[],
        )
        .unwrap()
        .expect("tunneled publish should succeed");

    let mut received = None;
    for _ in 0..50 {
        if let Some(msg) = subscriber.nats_poll(sid).unwrap() {
            received = Some(msg);
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(20));
    }

    let msg = received.expect("subscriber should have received the tunneled published message");
    assert_eq!(msg.subject, "erend.testnet.0.gossip.tx");
    assert_eq!(msg.payload, b"hello over the pqc tunnel");

    assert!(server.published_count() >= 1);
}

/// `require_pqc_tunnel=true` (the default) with no
/// `tunnel_peer_kem_public_key_json` configured MUST fail closed — the
/// component must never silently fall back to sending a `CONNECT` frame
/// (which carries the credential bytes) in cleartext.
#[test]
fn nats_connect_fails_closed_when_tunnel_required_but_unconfigured() {
    let server = MockNatsServer::start("127.0.0.1:0").expect("mock server should start");
    let addr = server.addr_string();

    let mut instance = load_instance();
    // require_pqc_tunnel defaults to true; no peer key configured.
    instance
        .init_bridge(r#"{"network":"testnet","epoch":"0","key_epoch":"e1"}"#)
        .unwrap()
        .expect("init");
    instance
        .mark_revocation_synced()
        .unwrap()
        .expect("mark_revocation_synced");

    let identity: serde_json::Value =
        serde_json::from_str(&instance.get_identity().unwrap().unwrap()).unwrap();
    let node_id = identity["node_id"].as_str().unwrap().to_string();
    let sig_pk: Vec<u8> = identity["sig_public_key"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| v.as_u64().unwrap() as u8)
        .collect();
    let permissions_json = r#"{"publish_allow":["erend.testnet.>"],"publish_deny":[],"subscribe_allow":["erend.testnet.>"],"subscribe_deny":[],"max_response_count":null}"#;
    let credential = instance
        .issue_credential(&node_id, &sig_pk, permissions_json, 900)
        .unwrap()
        .expect("issue credential");

    let cluster_urls = vec![format!("nats://{addr}")];
    let result = instance.nats_connect(&credential, &cluster_urls).unwrap();
    assert!(
        result.is_err(),
        "nats-connect must refuse to proceed in cleartext when require_pqc_tunnel=true and no peer key is configured"
    );
}
