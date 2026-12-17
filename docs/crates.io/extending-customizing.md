# Extending & Customizing `erand-nats`

`erand-nats` is deliberately a small, sandboxed core. Rather than growing a large plugin-trait
surface inside the WASM component that holds PQC key material, extensibility is designed around
**stable, versioned interfaces at the edges** — the WIT world, the config schema, and the wire
framing — so you can build richer behavior in the host without ever needing to fork or patch the
component itself.

This document walks through every extension point that exists today, and the intended patterns for
building on top of them.

---

## 1. Configuration-driven tuning (no recompilation needed)

Everything below is a runtime knob passed as JSON to `erand-nats-bridge::init`, not a compile-time
feature:

```json
{
  "network": "mainnet",
  "epoch": "42",
  "key_epoch": "validator-7",
  "cluster_urls": ["nats://10.0.0.5:4222", "nats://10.0.0.6:4222"],
  "role": "full_validator",
  "credential_ttl_ms": 900000,
  "connect_timeout_ms": 5000,
  "ping_interval_ms": 30000,
  "max_payload_bytes": 4194304,
  "require_pqc_tunnel": true,
  "tunnel_peer_kem_public_key_json": "…"
}
```

Different validator sets, different network sizes, and different credential-rotation cadences can
all be accommodated without a single line of Rust changing.

---

## 2. Non-invasive trust delegation to another PQC identity

`verify-credential`'s `trusted-issuers: list<tuple<string, list<u8>>>` parameter is the sanctioned hook for
recognizing credentials issued by an *external* authority — a governance node, a delegated
Sentinel, or (see [`architecture.md` §5.1](architecture.md#51-why-erand-nats-uses-its-own-decoupled-pqc-identity))
a paired gossip-layer node's own identity — **without merging signing keys**:

```rust,ignore
let trusted = vec![
    (governance_node_id.clone(), governance_sig_public_key.clone()),
    (sentinel_node_id.clone(), sentinel_sig_public_key.clone()),
];
let verified = node.verify_credential(&presented_credential_bytes, &trusted)?;
```

Each entry pairs a node id with that issuer's ML-DSA-65 public key, and both halves are checked.
A credential carries the public key its own signature is verified against, so it is
self-certifying: anyone can mint one naming a trusted node as its issuer. Comparing the key is
what rejects that.

This is the extension point to reach for whenever you need "accept credentials issued by a specific
set of known authorities" without redesigning the credential system itself.

---

## 3. Bring your own key management (deterministic identity)

Rather than always generating ephemeral keys, supply `sig_seed_hex` /
`kem_mlkem_seed_hex` in the init config to derive a deterministic identity from seed material you
control:

```json
{
  "sig_seed_hex": "…64 hex chars, from your KMS/HSM…",
  "kem_mlkem_seed_hex": "…128 hex chars…",
  "key_epoch": "validator-epoch-7"
}
```

**This path MUST NOT be used in production** — it exists for reproducible test/staging
environments only, exactly mirroring the equivalent, identically-worded constraint in
`witan-gossip`'s own `kem_seed_hex`/`sig_seed_hex` fields. In production, let the component generate
fresh keys from the host's CSPRNG (`wasi:random/random`, backed by a genuine OS random source).

---

## 4. Custom permission scoping (`NatsPermissions`)

`issue-credential`'s `permissions-json` parameter accepts any `NatsPermissions`-shaped JSON — this
is where you encode your own role model on top of the built-in deny-by-default precedence rule:

```json
{
  "publish_allow": ["erend.mainnet.42.gossip.tx", "erend.mainnet.42.gossip.block-proposal"],
  "publish_deny": ["erend.mainnet.control.>"],
  "subscribe_allow": ["erend.mainnet.42.gossip.>"],
  "subscribe_deny": [],
  "max_response_count": 100
}
```

`_deny` always wins over `_allow`, and an unmatched subject is denied by default — this precedence
is fixed by design (see §7 below), but the *patterns themselves* are entirely yours to define. Use
this to implement fine-grained roles beyond the four built-in defaults
(`full_validator`/`light_client`/`archive_node`/`sentinel`).

---

## 5. `PayloadType` and the subject taxonomy — carrying your own data

`payload-type-to-subject`/`subject-to-payload-type` map a small discriminant
(`0`=Transaction … `4`=PeerDiscovery) onto concrete NATS subjects
(`erend.{network}.{epoch}.gossip.{type}`, `erend.{network}.peers.{node-id}.discovery`). The
`payload: list<u8>` you actually publish is entirely opaque to `erand-nats` — put whatever your
application needs inside it. Most integrations get everything they need from the five built-in
discriminants:

- Use `state-sync` for large, infrequent blobs.
- Use `peer-discovery` to carry your own peer-registry-shaped announcements.
- Use `transaction`/`block-proposal`/`finality-vote` for anything that maps naturally to those
  semantics in your chain.

If you need entirely custom subjects outside this taxonomy, you don't need `payload-type-to-subject`
at all — call `nats-publish`/`nats-subscribe` directly with any subject string you construct
yourself. The taxonomy is a convenience for the common validator-mesh case, not a constraint on what
`nats-transport` will let you publish to.

---

## 6. The revocation registry as a pluggable trust boundary

`record-revocation`/`mark-revocation-synced`/`check-revocation` currently back an in-memory
registry local to this component instance. The **fail-closed contract** — an unsynced or
unreachable registry must return `Err`, never `Ok(false)` — is the part that's load-bearing and
guaranteed by this crate's WIT surface. *How* your host keeps that registry populated (polling a
durable KV store, subscribing to a revocation-broadcast subject, or a static admin API) is entirely
up to your integration:

```rust,ignore
// On startup, or on a periodic sync interval:
for (node_id, sig_pk) in fetch_current_revocations_from_your_registry() {
    node.record_revocation(&node_id, &sig_pk)?;
}
node.mark_revocation_synced()?; // required before check-revocation stops fail-closing
```

---

## 7. What is intentionally *not* customizable

A few things are fixed by design, because they are safety properties, not limitations:

- **Deny-by-default permission precedence** (`_deny` wins, unmatched subjects are denied) is not
  configurable. Making it configurable would reopen exactly the "implicit allow" class of
  authorization bug the precedence rule exists to close.
- **Domain-separation labels** (the tunnel KDF labels and the ML-DSA-65 signing contexts for
  credentials/revocations/auth-nonces) are protocol constants, not config. They exist specifically
  to prevent a signature or key produced for one purpose from being replayed as if valid for
  another purpose — the same reasoning `witan-gossip`'s own context-separation constants follow.
- **The tunnel's rekey-refusal behavior** (`Tunnel::seal` errors past the message-count threshold
  rather than silently reusing key material) is not configurable — it is the load-bearing safety
  property of the nonce/rekey discipline.
- **ML-DSA-65 / ML-KEM-768 for identity and the tunnel** — there is no configuration flag
  to fall back to a classical NKey/JWT credential type. If you need classical NATS auth, use a
  different client; that is not a gap in this crate, it is the entire point of it.

---

## 8. Testing extension points

Whatever you build on top of `erand-nats`, `erand-nats-testkit`'s `MockNatsServer` (including
`start_with_tunnel` for exercising the PQC AEAD tunnel bootstrap) and the
[`erand-nats-host` integration test suite](../../crates/erand-nats-host/tests/integration.rs) are
good templates for validating your own extensions — both demonstrate driving the **real, compiled**
`.wasm` component end-to-end without a live `nats-server` binary, which is the fastest way to get
deterministic coverage of your integration code.
