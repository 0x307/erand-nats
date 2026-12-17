//! Pure Post-Quantum NATS Auth Callout decision engine (`callout` feature) and optional native
//! `$SYS.REQ.USER.AUTH` loopback wire service (`callout-live`). Hardware signers plug in through
//! [`IssuerSigner`].
//!
//! Zero classical cryptography (`Ed25519`, `NKeys`, `rcgen`, `rustls` completely absent).
//! The core decision engine (`Callout`, `jwt`, `request`, `limiter`, `cidr`, `audit`, `obs`,
//! `signer`) is 100% synchronous and runtime-free, compiling unchanged on both native server
//! targets and `wasm32-wasip2`.

pub mod audit;
pub mod cidr;
pub mod engine;
#[cfg(all(not(target_arch = "wasm32"), feature = "callout-live"))]
pub mod http;
pub mod jwt;
pub mod limiter;
pub mod obs;
pub mod request;
#[cfg(all(not(target_arch = "wasm32"), feature = "callout-live"))]
pub mod service;
pub mod signer;

/// Pure-PQC Sentinel source-address assertion codec (`vsa2|`, `ML-DSA-65`).
pub use crate::acl::source;

pub use audit::{AuditEvent, AuditSink, JsonLineSink, MemorySink, NullSink, Reason};
pub use engine::{Callout, CalloutConfig};
pub use limiter::{Limiter, RateLimitConfig};
pub use signer::{
    FileIssuerSigner, HsmIssuerSigner, InMemoryIssuerSigner, IssuerSigner, SignerError,
};
