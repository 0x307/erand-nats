# Integration Guide

This guide walks through the practical patterns for embedding `erand-nats` in a host application.
For the full function-by-function API reference, WIT interfaces, wire framing, and build
instructions, see the [crate README](../../README.md) and [`docs/ARCHITECTURE.md`](../ARCHITECTURE.md).
For *why* the integration boundary looks the way it does, see [`architecture.md`](architecture.md).

---

## 1. Choose your embedding mode

| Mode | When to use it | How |
|---|---|---|
| **Native Rust `wasmtime` host** | Your host is Rust (or any language with a `wasmtime`/Component-Model binding) | Load `erand_nats.wasm` via `wasmtime::component`, drive it through generated bindings |
| **`erand-nats-host` as a reference implementation** | You want a proven, tested starting point rather than wiring `wasmtime` from scratch | Depend on/vendor `erand-nats-host`'s `ErandNatsInstance` type directly |
| **A non-Rust Component-Model host** | Your host is Go/Python/JS/etc. with a `wasmtime` binding | Instantiate the same compiled `.wasm` through that language's Component Model tooling; the WIT interface is language-agnostic |

There is no non-WASM (plain native) embedding mode for the *client* itself — the whole point of
`erand-nats` is that the NATS wire protocol and socket I/O run *inside* the sandbox. If you
specifically need the pure logic (the codec, PQC identity/credential types, subject taxonomy)
without the sandboxed I/O, depend on this same crate with `default-features = false`:

```toml
erand-nats = { version = "0.1", default-features = false }
```

That drops the `component` feature — the WASM Component Model export and its `wit-bindgen`
dependency — leaving a plain native `rlib` of the [`config`], [`credential`], [`error`],
[`identity`], [`protocol`], [`revocation`], [`subjects`], and [`tunnel`] modules. It has no I/O
and compiles natively; `erand-nats-testkit` and `erand-nats-host` both depend on it exactly this
way.

---

## 2. Building the component

```powershell
rustup target add wasm32-wasip2
cargo build -p erand-nats --target wasm32-wasip2 --release
```

Output: `target/wasm32-wasip2/release/erand_nats.wasm`. This is the artifact you load with
`wasmtime`.

`wasm32-wasip2` emits a Component Model artifact directly, so `cargo-component` is not
required. It works as an alternative, but writes to `target/wasm32-wasip1/` and produces an
adapted artifact with a wider WASI import surface — see `docs/BUILD.md` before using its
output where the capability set matters.

---

## 3. Loading and driving the component (native Rust host)

```rust,ignore
use wasmtime::component::{Component, Linker, ResourceTable};
use wasmtime::{Config, Engine, Store};
use wasmtime_wasi::p2::{IoView, WasiCtx, WasiCtxBuilder, WasiView};

wasmtime::component::bindgen!({ path: "wit", world: "root" });

struct HostState { table: ResourceTable, wasi: WasiCtx }
impl IoView for HostState { fn table(&mut self) -> &mut ResourceTable { &mut self.table } }
impl WasiView for HostState { fn ctx(&mut self) -> &mut WasiCtx { &mut self.wasi } }

let mut config = Config::new();
config.wasm_component_model(true);
let engine = Engine::new(&config)?;

let component = Component::from_file(&engine, "erand_nats.wasm")?;
let mut linker = Linker::<HostState>::new(&engine);
wasmtime_wasi::p2::add_to_linker_sync(&mut linker)?;

// Least-privilege capability grant: network yes, filesystem no.
let mut wasi_builder = WasiCtxBuilder::new();
wasi_builder.inherit_network().allow_tcp(true).allow_ip_name_lookup(true).allow_udp(false);
let wasi = wasi_builder.build();

let mut store = Store::new(&engine, HostState { table: ResourceTable::new(), wasi });
let world = Root::instantiate(&mut store, &component, &linker)?;
```

**This is exactly the pattern `erand-nats-host::ErandNatsInstance::load` already implements** — in
most cases, the fastest path is to depend on that crate directly rather than re-deriving this
wiring:

```rust,ignore
use erand_nats_host::ErandNatsInstance;

let mut node = ErandNatsInstance::load("erand_nats.wasm")?;
```

---

## 4. Initializing PQC identity and issuing a credential

```rust,ignore
node.init_bridge(r#"{
    "network": "mainnet",
    "epoch": "0",
    "key_epoch": "validator-1",
    "cluster_urls": ["nats://10.0.0.5:4222"],
    "role": "full_validator",
    "require_pqc_tunnel": true,
    "tunnel_peer_kem_public_key_json": "<tunnel peer's MlKem768PublicKey::to_json() output>"
}"#)?.expect("init should succeed");

// Fail-closed revocation requires at least one sync pass, even if it finds nothing revoked yet.
node.mark_revocation_synced()?.expect("mark-revocation-synced");

let identity_json = node.get_identity()?.expect("identity available after init");
let identity: serde_json::Value = serde_json::from_str(&identity_json)?;
let node_id = identity["node_id"].as_str().unwrap().to_string();
let sig_pk: Vec<u8> = identity["sig_public_key"].as_array().unwrap()
    .iter().map(|v| v.as_u64().unwrap() as u8).collect();

// Self-issued credential, scoped to this node's own subject tree.
let permissions = serde_json::json!({
    "publish_allow": ["erend.mainnet.>"],
    "publish_deny": [],
    "subscribe_allow": ["erend.mainnet.>"],
    "subscribe_deny": [],
    "max_response_count": null
}).to_string();
let credential = node.issue_credential(&node_id, &sig_pk, &permissions, 900)?
    .expect("issue-credential should succeed");
```

In a permissioned deployment, a real governance/Sentinel instance of `erand-nats` issues this
credential for you (`issuer_node_id != subject_node_id`) rather than the node self-issuing it —
`issue-credential` supports both by construction.

---

## 5. Connecting, with and without the PQC AEAD Tunnel

**With the tunnel required (the default, and the recommended production posture):**

```rust,ignore
// tunnel_peer_kem_public_key_json must already be set in the init config above.
match node.nats_connect(&credential, &["nats://10.0.0.5:4222".to_string()]) {
    Ok(Ok(())) => { /* connected, wire-encrypted */ }
    Ok(Err(e)) => panic!("connect failed: {e:?}"),
    Err(trap) => panic!("wasm trap: {trap:?}"),
}

// Confirm the tunnel is actually active, not silently skipped:
let health: serde_json::Value = serde_json::from_str(&node.nats_health_check()?)?;
assert_eq!(health["pqc_tunnel_active"], true);
```

If `require_pqc_tunnel` is `true` and no `tunnel_peer_kem_public_key_json` was configured,
`nats-connect` **fails closed** — it returns `nats-error::connect-failed` before opening any socket,
rather than silently falling back to a cleartext connection. This is enforced, not advisory.

**With the tunnel explicitly disabled (development/loopback only):**

```rust,ignore
node.init_bridge(r#"{"network":"devnet","epoch":"0","key_epoch":"dev","require_pqc_tunnel":false}"#)?;
// ... issue_credential as above ...
node.nats_connect(&credential, &["nats://127.0.0.1:4222".to_string()])?;
```

Only do this against a mock/dev broker on a trusted loopback interface — never in production.

---

## 6. Publish / subscribe / request-reply

```rust,ignore
node.nats_publish("erend.mainnet.0.gossip.tx", b"my-transaction-bytes", &[])?
    .expect("publish should succeed");

let sub_id = node.nats_subscribe("erend.mainnet.0.gossip.>")?.expect("subscribe should succeed");
loop {
    if let Some(msg) = node.nats_poll(sub_id)? {
        // msg.subject, msg.payload, msg.headers, msg.reply_to
        handle_message(msg);
    }
    // nats-poll is non-blocking by design — pace your own polling loop as needed.
}
```

`nats-poll` never blocks the caller for long — it is designed to be called in a tight host-side
loop. There is no callback/subscription-handler model; the host owns the poll cadence entirely,
consistent with the "component never runs a background task" design in
[`architecture.md`](architecture.md).

---

## 7. Pairing with a message-signing / gossip layer

```rust,ignore
// Outbound: gossip layer signs, erand-nats transports.
let envelope_bytes = gossip.encode_envelope(payload_type, payload)?;
let subject = subject_for(payload_type, network, epoch);
nats_node.nats_publish(&subject, &envelope_bytes, &[("Nats-Msg-Id", &hex::encode(message_id))])?;

// Inbound: erand-nats transports, gossip layer verifies.
if let Some(msg) = nats_node.nats_poll(sub_id)? {
    if gossip.verify_envelope(&msg.payload)? {
        let decoded = gossip.decode_envelope(&msg.payload)?;
        // hand off to your application — this is the only trust decision that matters
    }
    // if verification fails, drop it — a NATS hop is never a trusted intermediary
}
```

`erand-nats` gets the bytes there, with a quantum-resistant transport identity and (by default)
full wire encryption. The gossip/message-signing layer decides whether to trust what's inside them.
Neither call site changes if you later swap `erand-nats` for a different transport, or vice versa —
see [`architecture.md` §5](architecture.md#5-relationship-to-a-message-signing--gossip-layer-eg-witan-gossip).

---

## 8. Testing your integration without a real `nats-server`

`erand-nats-testkit` provides an in-process mock NATS server — no external `nats-server` binary, no
real network:

```rust,ignore
use erand_nats_testkit::MockNatsServer;

// Plaintext mock, accepts any auth token:
let server = MockNatsServer::start("127.0.0.1:0")?;

// Mock that requires the PQC AEAD tunnel, standing in for a "Sentinel" endpoint:
let sentinel_identity = erand_nats::identity::Identity::generate("sentinel-epoch")?;
let sentinel_pub_json = sentinel_identity.kem_public_key().to_json()?;
let tunnel_server = MockNatsServer::start_with_tunnel("127.0.0.1:0", sentinel_identity)?;
// Configure your client node's `tunnel_peer_kem_public_key_json` to `sentinel_pub_json`.
```

The crate's own [integration test suite](../../crates/erand-nats-host/tests/integration.rs) is the
authoritative reference for exercising the **real, compiled** `.wasm` component end-to-end,
including a test that captures the raw socket bytes to independently confirm the PQC tunnel is
actually encrypting the wire, not merely that decryption round-trips in isolation. Use it as a
template for your own integration tests.

---

## 9. Configuration checklist

Before going to production, review these `erand-nats-bridge::init` config fields against your
deployment (full schema: `erand_nats::config::NatsRuntimeConfig`):

| Field | Consideration |
|---|---|
| `network` / `epoch` | Determine your NATS subject prefixes (`erend.{network}.{epoch}.gossip.*`) |
| `cluster_urls` | Literal `host:port` — no hostname resolution inside the sandbox; resolve on the host first |
| `role` | Selects the default subscription pattern set (`full_validator`/`light_client`/`archive_node`/`sentinel`) |
| `credential_ttl_ms` | Shorter TTLs reduce the window a stolen credential remains usable, at the cost of more frequent re-issuance |
| `require_pqc_tunnel` | Leave `true` in any deployment that isn't a local dev/loopback test |
| `tunnel_peer_kem_public_key_json` | Must be populated from your own peer-registry/bootstrap mechanism if `require_pqc_tunnel` is `true` |
| `max_payload_bytes` | Defense against a misconfigured/malicious server sending oversized frames |
| `sig_seed_hex` / `kem_mlkem_seed_hex` | **MUST NOT be used in production** — deterministic seeds are for reproducible test/staging only |

---

## 10. Error handling

Every fallible `nats-transport` function returns `nats-error`. Treat these as first-class signals:

```rust,ignore
match node.nats_connect(&credential, &cluster_urls)? {
    Ok(()) => { /* connected */ }
    Err(NatsError::ConnectFailed(reason)) => {
        // Could be: TCP failure, timed-out INFO greeting, or (if require_pqc_tunnel is true and
        // no peer key is configured) a deliberate fail-closed refusal — inspect `reason`.
    }
    Err(NatsError::NotImplemented(reason)) => {
        // JetStream/KV — signature-complete, body-stubbed pending a future phase.
    }
    Err(e) => { /* other variant — see nats-transport.wit's full nats-error taxonomy */ }
}
```

The outer `Result` from a `wasmtime` typed-function call is a *trap* channel (host/guest boundary
failures); the inner `Result<T, NatsError>` is the protocol-level error channel your integration
logic should actually branch on.
