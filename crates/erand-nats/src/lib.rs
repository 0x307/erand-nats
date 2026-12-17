//! # erand-nats
//!
//! A PQC-native NATS client, running inside a WASM Component, for blockchain
//! and mesh validator networks.
//!
//! This crate is consumed in two ways:
//!
//! - As a **WASM Component Model component** (`wasm32-wasip2`), exporting the
//!   `erend:nats@0.2.0` WIT package's two interfaces — `nats-transport`
//!   (connect/publish/subscribe/poll/request-reply over `wasi:sockets/tcp`,
//!   no `async-nats`/`tokio`, no async executor of any kind — see
//!   `docs/ARCHITECTURE.md` IDR-ERN-2) and `erand-nats-bridge` (PQC-native
//!   identity, credential issuance/verification, subject taxonomy, and PQC
//!   AEAD tunnel key exchange). This is the default and the shipping path.
//! - As a **native Rust library** (`rlib`), for the pure-logic modules below
//!   — the NATS wire protocol codec, PQC identity/credential/revocation
//!   types, subject taxonomy, and tunnel AEAD framing. These perform no I/O
//!   and depend on no async runtime, so they compile identically for native
//!   targets and `wasm32-wasip2`; `erand-nats-testkit`'s mock NATS server and
//!   `erand-nats-host`'s test harness both depend on this crate as a plain
//!   library for exactly that reason.
//!
//! ## Module structure
//!
//! - [`config`] — `NatsRuntimeConfig` deserialization
//! - [`credential`] — `ErandNatsCredential` issue/verify, `NatsPermissions`,
//!   NATS subject wildcard matching
//! - [`error`] — `CoreError`, the unified error type for the logic modules
//! - [`identity`] — PQC node identity (ML-DSA-65 signing, hybrid KEM),
//!   domain-separated signing contexts, tunnel key derivation
//! - [`protocol`] — the NATS wire codec (encode/decode)
//! - [`revocation`] — signed `RevocationRecord`s and the fail-closed
//!   `RevocationRegistry`
//! - [`subjects`] — `PayloadType` ↔ NATS subject taxonomy
//! - [`tunnel`] — PQC AEAD Tunnel Mode framing (ChaCha20-Poly1305)
//!
//! Everything else (`bridge`, `sock`, `state`, `transport`, and the WIT guest
//! bindings in `bindings`) implements the WASM Component itself and has no
//! native-target equivalent: this crate owns the socket layer directly via
//! `wasi:sockets`, unlike a paired gossip-protocol runtime whose host owns
//! transport. Those modules are compiled only on `wasm32`, behind the
//! default-on `component` feature.
//!
//! See `docs/ARCHITECTURE.md` at the workspace root for the full set of
//! implementation decisions this crate encodes, including this crate's own
//! single-crate restructuring (IDR-ERN-13) and the explicitly flagged
//! departures from (and extensions of) the witan-gossip-docs
//! architecture/security/plan references it is built against.

#![cfg_attr(
    not(all(target_arch = "wasm32", feature = "component")),
    forbid(unsafe_code)
)]

pub mod acl;
pub mod callout;
pub mod config;
pub mod credential;
pub mod error;
pub mod identity;
pub mod kv;
pub mod offer;
pub mod pin;
pub mod protocol;
pub mod revocation;
pub mod subjects;
pub mod tunnel;

pub use config::{NatsRuntimeConfig, NodeRole};
pub use credential::{
    issue_credential, subject_matches, verify_credential, CredentialError, ErandNatsCredential,
    NatsPermissions, CREDENTIAL_VERSION, DEFAULT_TTL_MS,
};
pub use error::{CoreError, CoreResult};
pub use identity::{
    ctx as sig_context, derive_tunnel_key, Identity, IdentityPublic, HKDF_INFO_TUNNEL_KEY,
    SHAKE256_DOMAIN_TUNNEL_KEY,
};
pub use kv::{KvBucket, KvEntry};
pub use protocol::{ConnectInfo, Decoder, Encoder, NatsMessage, ServerEvent, ServerInfo};
pub use revocation::{issue_revocation, verify_revocation, RevocationRecord, RevocationRegistry};
pub use subjects::{
    control, payload_type_to_subject, subject_to_payload_type, subscriptions, PayloadType,
};
pub use tunnel::{
    client_connect_bootstrap, client_connect_bootstrap_with_profile, frame as tunnel_frame,
    sentinel_dual_node_id_pqc, sentinel_node_id_for, sentinel_node_id_pqc, FrameReader,
    ParsedBootstrap, SentinelKey, Tunnel, TunnelError, TunnelLimits, TunnelOpener, TunnelSealer,
    TunnelSession, REKEY_THRESHOLD_MESSAGES, TUNNEL_MAGIC, TUNNEL_MAGIC_HYBRID, TUNNEL_MAGIC_PQC,
};
#[cfg(feature = "hybrid")]
pub use tunnel::{sentinel_node_id, sentinel_node_id_v2};
pub use witan::{CryptoDigest, CryptoProfile};

/// Crate version string.
pub const VERSION: &str = env!("CARGO_PKG_VERSION");

/// erand-nats wire-format / WIT package version this crate implements
/// (architecture doc §11.2 versioning strategy — aligned with `erend:nats@0.2.0`).
pub const PROTOCOL_VERSION: &str = "0.2.0";

// ── The WASM Component (default-on `component` feature, `wasm32` only) ──────
//
// The crate's `[lib]` is `crate-type = ["cdylib", "rlib"]`. Building the
// cdylib output for a *host* target used to emit these WIT exports as native
// dynamic symbols, and their names contain `:` and `#` (for example
// `cabi_post_erend:nats/erand-nats-bridge@0.2.0#begin-tunnel-key-exchange`),
// which GNU ld and lld reject while parsing the version script. The result
// was a crate that linked on Windows and failed on Linux, and, more
// importantly, one whose `cargo publish` verification step — a host-target
// build — could not pass at all. Gating every module below to `wasm32` is
// what keeps a host build of this crate to just its native-testable logic
// (see the module list above), which is the only thing a host build ever
// needed to prove. See `docs/ARCHITECTURE.md` IDR-ERN-12.

/// Guest bindings for the `erend:nats@0.2.0` world, generated at compile time
/// by the `wit-bindgen` crate's `generate!` macro — no `cargo-component`
/// build step, and no committed generated file to go stale against the WIT
/// source of truth. See `docs/BUILD.md`.
#[cfg(all(target_arch = "wasm32", feature = "component"))]
#[allow(warnings)]
mod bindings;

#[cfg(all(target_arch = "wasm32", feature = "component"))]
mod bridge;
#[cfg(all(target_arch = "wasm32", feature = "component"))]
mod sock;
#[cfg(all(target_arch = "wasm32", feature = "component"))]
mod state;
#[cfg(all(target_arch = "wasm32", feature = "component"))]
mod transport;

// `net_util` is pure string/RNG helpers with no WIT bindings behind it, so it
// stays compiled everywhere and its tests keep running on a host target.
mod net_util;

/// The component's single implementing type. Both `Guest` impls
/// (`nats_transport::Guest`, `erand_nats_bridge::Guest`) are defined for
/// this type in `transport.rs`/`bridge.rs` respectively; all actual state
/// lives behind `state::with_state`, not on this struct itself (WIT
/// exported functions are free functions, not methods on a resource, so
/// `Component` only ever exists as a zero-sized marker type).
#[cfg(all(target_arch = "wasm32", feature = "component"))]
pub struct Component;

#[cfg(all(target_arch = "wasm32", feature = "component"))]
bindings::export!(Component with_types_in bindings);
