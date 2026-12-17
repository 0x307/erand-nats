# Changelog

All notable changes to this project are documented here.

The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project
adheres to the breaking-change and deprecation rules in
[`STABILITY.md`](./STABILITY.md) rather than strict SemVer prior to `1.0.0` — see that
document for what counts as breaking inside `0.x`.

## [0.2.0] - 2026-12-09

### Changed (Breaking Wire & Seed Migration — Pure Post-Quantum)
- **Zero Classical Cryptography:** Purged `pqc-kem 0.2` (`X25519` hybrid KEM, `x25519-dalek`, `curve25519-dalek`). `Identity`, `NatsRuntimeConfig` (`kem_x25519_seed_hex` removed), `nats-transport`, and `erand-nats-bridge` now use **pure FIPS 203 `ML-KEM-768`** (`64`-byte seed, `1184`-byte public key, `1088`-byte ciphertext) and **`pqc-sig 0.5.3` (`ML-DSA-65` + `SLH-DSA-SHA2-192f`)**.

### Added
- **Unified `erand_nats::acl` Governance, ACL & Connect-Proof Suite** (integrates with `witan 0.3.0`): split governance trust anchors (`SignerRole`: credential issuer vs. revocation signer), 300s `key_epoch` rotation & `PeerRecord` announcements, role templates (`Role`), JetStream destructive-API deny rules, `VAT1` compact `ML-DSA-65` Proof-of-Possession connect tokens (`acl::pop`), `SLH-DSA-SHA2-192f` stateless hash-based control proofs (`acl::control_proof`), and `vsa2|` `ML-DSA-65` Sentinel source-IP assertions (`acl::source`, feature `source-assertion`).
- **Unified `erand_nats::callout` Pure-PQC NATS Auth Callout Engine & Service**: runtime-free `ML-DSA-65` JWS/JWT callout decision engine (`callout` feature, compiles on both native targets and `wasm32-wasip2`), shared-NAT `LockoutScope::IpAndCredential` CIDR rate-limiting, optional pure-`tokio` `$SYS.REQ.USER.AUTH` loopback wire service & `/metrics` `/healthz` `/readyz` HTTP endpoints (`callout-live` feature). The `hsm` and `callout-pkcs11` features were removed before release.

## [0.1.0] - 2026-09-04

First release. One crate, `erand-nats`, gated by a default-on `component`
feature (IDR-ERN-13).

### Added

- `erand-nats`: NATS wire protocol codec, PQC-native identity, credential
  and revocation types, subject taxonomy, and ChaCha20-Poly1305 PQC AEAD tunnel
  key derivation and framing, in modules that compile for native and
  `wasm32-wasip2` unchanged with no I/O of their own — usable as a plain
  library with `default-features = false`. By default, additionally the WASM
  Component Model artifact exporting `erend:nats/nats-transport@0.2.0` and
  `erend:nats/erand-nats-bridge@0.2.0`, speaking NATS directly over
  `wasi:sockets/tcp` with no async runtime.
- PQC AEAD Tunnel Mode required and active by default. `nats-connect` fails
  closed rather than falling back to cleartext when no tunnel peer key is
  configured.
- CI covering the native build and tests, the component build, both exported
  interfaces, the `component` feature gate itself (on and off), the
  least-privilege capability set of the shipped artifact, a publish dry run,
  and a packaged-crate-consumer job that builds the exact bytes destined for
  crates.io outside the workspace.

### Security

- `verify-credential` now takes trusted issuers as `(node-id, ml-dsa-65
  public key)` pairs rather than node ids alone, and checks both halves. A
  credential carries the public key its own signature is verified against, so
  it is self-certifying: the previous id-only check accepted a credential
  minted by anyone who named a trusted node as its issuer, with whatever
  permissions they chose. This changes the `erend:nats` WIT interface. See
  `docs/ARCHITECTURE.md` IDR-ERN-11.
- `wasmtime` and `wasmtime-wasi` moved from 34 to the 36 LTS line, clearing 21
  RustSec advisories in the test harness. See
  [`docs/DEPENDENCY-REVIEW.md`](docs/DEPENDENCY-REVIEW.md).

### Fixed

- `subject_matches` treated NATS `>` as matching zero or more trailing tokens,
  so `erend.net.>` matched `erend.net`. It is one or more, per both NATS and
  this function's own documentation. Because the matcher backs credential
  permissions, the effect was that every trailing-wildcard allow entry also
  granted the subtree root.
- The component crate no longer emits its WIT exports on a host target. Their
  symbol names contain `:` and `#`, which GNU `ld` and `lld` reject, so the
  crate failed to link on Linux and could not have passed `cargo publish`'s
  host-target verification step. See `docs/ARCHITECTURE.md` IDR-ERN-12.
- `world.wit` and `Cargo.toml` declared the imported WASI packages
  (`wasi:clocks`/`wasi:io`/`wasi:random`/`wasi:sockets`) at `@0.2.12`, a
  version that has never existed upstream (the real tags top out at
  `v0.2.8`). `cargo-component` tolerated this silently; it surfaced only once
  the crate started resolving these packages itself. See
  `docs/DEPENDENCY-REVIEW.md`.

### Known limitations

JetStream and KV bodies are stubbed and return `not-implemented`; their WIT
signatures are authoritative. Live in-place PQC tunnel rekey is
detect-and-refuse. The tunnel peer key is pre-provisioned rather than obtained
through a live handshake. See the README's "What runs today vs. what is
designed" section for the full list.
