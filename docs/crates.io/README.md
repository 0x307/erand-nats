# erand-nats

**A PQC-native NATS client, running inside a WASM Component, for blockchain and mesh validator networks.**

[![Crates.io](https://img.shields.io/crates/v/erand-nats.svg)](https://crates.io/crates/erand-nats)
[![License: MIT OR Apache-2.0](https://img.shields.io/badge/license-MIT%20OR%20Apache--2.0-blue.svg)](../../LICENSE-APACHE)
[![WASM Component](https://img.shields.io/badge/target-wasm32--wasip2-orange.svg)](https://webassembly.org/)
[![FIPS 203](https://img.shields.io/badge/FIPS-203%20ML--KEM--768-green.svg)](https://csrc.nist.gov/pubs/fips/203/final)
[![FIPS 204](https://img.shields.io/badge/FIPS-204%20ML--DSA--65-green.svg)](https://csrc.nist.gov/pubs/fips/204/final)

> This document is the extended, narrative companion to the crate's published
> [`README`](../../README.md). Read this first for the *why*; read the crate README for the
> *exact API*.

---

## The one-sentence pitch

`erand-nats` is a **from-scratch NATS client, compiled to a `wasm32-wasip2` WASM Component**, that
speaks the NATS wire protocol directly over `wasi:sockets/tcp` — no `async-nats`, no `tokio`, no
async runtime of any kind — and authenticates, authorizes, and (by default) fully encrypts every
connection using **post-quantum cryptography** (ML-KEM-768 key encapsulation, ML-DSA-65
signatures) instead of NATS's classical NKey/JWT model, so that a quantum-capable adversary
recording your validator mesh's traffic today gains nothing by decrypting it years from now.

---

## Why this is different from every other NATS client

Every NATS client in the ecosystem — `nats.rs`/`async-nats`, `nats.go`, `nats.py` — authenticates
with **Ed25519 NKeys** and, optionally, **classical-signed JWTs**. That is fine for the threat model
most NATS deployments actually have. It is not fine for a blockchain validator mesh whose gossip
traffic needs to remain confidential for years or decades after it is sent, against an adversary who
is *recording ciphertext today and will have a cryptographically relevant quantum computer later*
("harvest now, decrypt later"). `erand-nats` replaces the entire classical trust chain:

```
Classical NATS:  NKey (Ed25519) ─── auth ───► JWT (Ed25519/ECDSA) ─── permissions
erand-nats:      ErandNatsIdentity (ML-DSA-65 + ML-KEM-768) ─── auth ───► ErandNatsCredential
                 (ML-DSA-65-signed, carries NatsPermissions) ─── permissions
                 + optional ChaCha20-Poly1305 AEAD tunnel, keyed by an ML-KEM-768 exchange,
                   wrapping 100% of the wire bytes independently of whatever TLS negotiates
```

Combine that with:

- **A WASM Component Model client, not a native binary.** `erand-nats` runs inside a `wasmtime`
  sandbox with an explicit, minimal WASI capability grant (network only — no filesystem). The host
  process cannot accidentally give it more than it needs, and a supply-chain-compromised dependency
  inside the component still can't read your filesystem or exfiltrate anything the sandbox doesn't
  expose.
- **No `async-nats`/`tokio` inside the sandbox.** `async-nats`'s `tokio` dependency does not compile
  cleanly to `wasm32-wasip2` today. Rather than fighting that, `erand-nats` implements the (small)
  subset of the NATS text protocol it needs directly over `wasi:sockets/tcp`, using purely
  synchronous, blocking WASI I/O — no async executor anywhere in the component.
- **Post-quantum by default, not bolted on.** There is no code path that generates or accepts an
  Ed25519 NKey or a classically-signed JWT. If you want classical NATS auth, this is not your crate;
  if you want a credential model with *zero* classical-crypto identity trust roots, this is exactly
  the crate.
- **A defense-in-depth AEAD tunnel independent of your outer transport's TLS.** The PQC AEAD Tunnel
  Mode wraps every NATS wire byte in ChaCha20-Poly1305, keyed by an ML-KEM-768 exchange
  distinct from whatever the outer transport negotiates — so even a hypothetical future break of the
  outer transport's key exchange leaves your NATS payloads opaque.
- **Free and permissively licensed** (Apache-2.0 OR MIT). No token, no vendor lock-in.

---

## What `erand-nats` is — and is not

| It IS | It is NOT |
|---|---|
| A NATS wire-protocol client (`CONNECT`/`PUB`/`SUB`/`PING`/request-reply) | A NATS *server* — it never listens, never brokers |
| A PQC-native identity/credential/revocation system replacing NKey/JWT | A message-signing/gossip-envelope engine (pair it with [`witan-gossip`] for that) |
| A WASM Component (`wasm32-wasip2`) with a versioned WIT interface | A native, `tokio`-based client — no `async-nats` inside the sandbox |
| An optional, wire-level ChaCha20-Poly1305 AEAD tunnel independent of TLS | A TLS/QUIC replacement — it complements, not replaces, your outer transport security |
| A subject-taxonomy/permission model for blockchain-style validator meshes | A general-purpose pub/sub abstraction unrelated to NATS's own subject semantics |

---

## The layered model, in one picture

```
┌──────────────────────────────────────────────────────────────────────────┐
│                       YOUR HOST PROCESS (wasmtime)                       │
│                                                                          │
│  ┌──────────────────────────────────────────────────────────────────┐    │
│  │              erand-nats (wasm32-wasip2 Component)                │    │
│  │                                                                  │    │
│  │  erand-nats-bridge:  PQC identity, credentials, revocation,      │    │
│  │                       subject taxonomy, tunnel key exchange      │    │
│  │  nats-transport:      connect · publish · subscribe · request    │    │
│  │                       (over wasi:sockets/tcp, PQC-tunnel-wrapped)│    │
│  └───────────────────────────────┬──────────────────────────────────┘    │
│                                   │ wasi:sockets/tcp                     │
└───────────────────────────────────┼──────────────────────────────────────┘
                                     ▼
                        ┌─────────────────────────┐
                        │   nats-server / cluster  │
                        └─────────────────────────┘
```

The host owns **loading and driving the component** (via `wasmtime`, per the WIT interface). The
component owns **the wire protocol, the PQC identity, and (by default) the wire encryption**.
Neither layer needs to know the other's internals — see [`architecture.md`](architecture.md) for the
full rationale and an honest account of the risks this abstraction introduces.

---

## `erand-nats` alone vs. pairing with a gossip/message-signing layer (e.g. `witan-gossip`)

| Capability | `erand-nats` provides | A gossip/envelope-signing layer provides |
|---|---|---|
| NATS wire protocol (CONNECT/PUB/SUB/request-reply) | ✅ | — |
| PQC transport identity & credentials (replaces NKey/JWT) | ✅ | — |
| Wire-level PQC AEAD tunnel (ChaCha20-Poly1305) | ✅ | — |
| Subject/topic taxonomy for validator roles | ✅ | — |
| Message-level signing that survives relaying/rebroadcast | — | ✅ (e.g. `witan-gossip`'s `GossipEnvelope`) |
| Deduplication, replay-window, TTL hop-limiting | — | ✅ |
| BFT quorum ack tracking | — | ✅ |
| JetStream durable persistence/replay | ⚠️ WIT-complete, body-stubbed (Phase 5) | — |

Neither layer replaces the other. `erand-nats` gets your bytes onto a NATS subject with a
quantum-resistant transport identity and (by default) full wire encryption; a message-signing layer
gives every individual envelope its own cryptographic identity that survives however many NATS hops
it takes. Pair them and you get PQC-secured transport *and* PQC-secured message content — which is
exactly the "three-runtime" architecture (Blockchain Runtime + Gossip Runtime + NATS Runtime) this
crate is designed to be the third leg of.

---

## Quick start

```rust,ignore
use erand_nats_host::ErandNatsInstance;

let mut node = ErandNatsInstance::load("erand_nats.wasm")?;
node.init_bridge(r#"{"network":"mainnet","epoch":"0","key_epoch":"validator-1"}"#)?;
node.mark_revocation_synced()?;

let identity: serde_json::Value = serde_json::from_str(&node.get_identity()?.unwrap())?;
let node_id = identity["node_id"].as_str().unwrap();
let sig_pk = /* extract sig_public_key bytes from `identity` */;

let credential = node.issue_credential(node_id, &sig_pk, r#"{"publish_allow":["erend.mainnet.>"],"publish_deny":[],"subscribe_allow":["erend.mainnet.>"],"subscribe_deny":[],"max_response_count":null}"#, 900)?.unwrap();

node.nats_connect(&credential, &["nats://127.0.0.1:4222".to_string()])?;
node.nats_publish("erend.mainnet.0.gossip.tx", b"my-transaction-bytes", &[])?;
```

For the complete API reference, WIT interface, wire framing, PQC AEAD Tunnel design, and build
instructions, see the [crate README](../../README.md) and [`docs/ARCHITECTURE.md`](../ARCHITECTURE.md).

---

## Documentation map

| Document | What's in it |
|---|---|
| [`README.md`](README.md) (this file) | The pitch, the layering model, quick start |
| [`architecture.md`](architecture.md) | Why the WASM sandbox + no-async-runtime design, the boundary with `witan-gossip`, honest risks |
| [`integration-guide.md`](integration-guide.md) | Worked integration patterns: native `wasmtime` host, PQC tunnel setup, pairing with a gossip layer, test harness |
| [`extending-customizing.md`](extending-customizing.md) | Extension points that exist today, and how to build on them |
| [`comparison.md`](comparison.md) | How `erand-nats` stacks up against `async-nats`/`nats.rs`, raw classical NATS auth, and rolling your own |
| [`roadmap.md`](roadmap.md) | What's coming next |
| [`about.md`](about.md) | Where the names "erand-nats" and "erend:nats" come from, and why the two spellings coexist |

---

## License

Licensed under either of [Apache License, Version 2.0](../../LICENSE-APACHE) or
[MIT license](../../LICENSE-MIT) at your option.

[`witan-gossip`]: https://crates.io/crates/witan-gossip
