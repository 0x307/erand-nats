# erand-nats

Part of the [Hx4 Open-Source Primitives](https://0x307.com/crates), memory-safe Rust and WebAssembly cryptography built by 0x307.

**A PQC-native NATS client, running inside a WASM Component, for blockchain and mesh validator networks.**

[![License: MIT OR Apache-2.0](https://img.shields.io/badge/license-MIT%20OR%20Apache--2.0-blue.svg)](LICENSE-APACHE)
[![WASM Component](https://img.shields.io/badge/target-wasm32--wasip2-orange.svg)](https://webassembly.org/)
[![FIPS 203](https://img.shields.io/badge/FIPS-203%20ML--KEM--768-green.svg)](https://csrc.nist.gov/pubs/fips/203/final)
[![FIPS 204](https://img.shields.io/badge/FIPS-204%20ML--DSA--65-green.svg)](https://csrc.nist.gov/pubs/fips/204/final)

The NATS Runtime of a three-WASM-runtime blockchain transport architecture: a
WASM Component Model artifact (`erand_nats.wasm`, target `wasm32-wasip2`)
implementing PQC-native NATS transport and identity, alongside a Blockchain
Runtime and the `witan-gossip` Gossip Protocol Runtime.

A from-scratch NATS client speaking the wire protocol directly over
`wasi:sockets/tcp` inside a WASM Component. No `async-nats`, no `tokio`, no
async executor of any kind (see [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md)
"IDR-ERN-2" for why an async approach was tried first and found incompatible
with the Component Model's per-call synchronous boundary). Identity, credential
issuance/verification, and message signing are entirely PQC-native (ML-DSA-65 /
FIPS 204, ML-KEM-768 / FIPS 203). No classical NKey or JWT
material is ever produced or accepted.

## What runs today vs. what is designed

**Runs today.** Every item below is exercised end-to-end by `cargo test`,
against the real compiled `.wasm` component, not by unit tests alone:

- The `erend:nats@0.2.0` WIT package, exported by a real Component Model
  artifact: `nats-transport` (connect / publish / subscribe / poll /
  request-reply) and `erand-nats-bridge` (PQC identity lifecycle, credential
  issue and verify, subject taxonomy, tunnel key exchange).
- PQC identity generation inside the component's own linear memory, via
  `wasi:random`.
- `ErandNatsCredential` issue and verify over the full ML-DSA-65 sign/verify
  path, including expiry, untrusted-issuer rejection, key-epoch mismatch, and a
  fail-closed revocation check.
- Two independent instances of the compiled component connecting over genuine
  TCP sockets to a mock NATS server and completing a publish/subscribe round
  trip carrying a real payload.
- **PQC AEAD Tunnel Mode** (ChaCha20-Poly1305 over 100% of the NATS wire byte
  stream) required and active by default, with the raw socket bytes asserted to
  contain no plaintext NATS protocol tokens. `nats-connect` fails closed rather
  than falling back to cleartext when no tunnel peer key is configured.

**Tunnel and digest profiles (0.2.0).** The component and
[`erand-sentinel`](https://github.com/0x307/erand-sentinel) now share one tunnel module. The default
`pure-pqc` profile sends `VST3` frames and uses SHA3-512 and SHAKE-256. A `hybrid` profile keeps the
earlier SHA-256 / HKDF construction (`VST2`) for migration; it changes the hash functions only, not
the key exchange. With a pinned Sentinel signing key configured, the component first asks for a signed
single-use key offer. The end-to-end test against a real Sentinel lives in that repository.

**Added in 0.2.0, outside the component:** the `acl` governance modules and a NATS Auth Callout
engine and service (`callout` and `callout-live` features; hardware signers plug in through the `IssuerSigner` and `CredentialSigner` traits), with tests in
`crates/erand-nats/tests/`.

**Designed, not yet implemented.** Stated rather than implied;
[`docs/ARCHITECTURE.md` §4](docs/ARCHITECTURE.md) carries the full list:

- JetStream and KV persistence. The WIT signatures are authoritative and
  present; the bodies return `nats-error::not-implemented`.
- Live, connection-preserving PQC tunnel rekey. Rekey today is
  detect-and-refuse, not detect-and-transparently-continue (IDR-ERN-8).
- Discovering the tunnel peer's keys over the network. They are pre-provisioned config
  values today, mirroring how `cluster_urls` is already configured.
- Cryptographic linkage to a `witan-gossip` node's identity. The hook exists
  (`verify-credential`'s `trusted-issuers`) and needs no code change to
  use, but nothing wires it yet.
- Hostname resolution and NATS clustering/Gateway topology.
- A full three-runtime `RuntimeDispatcher`. This project demonstrates the Host
  Dispatcher pattern for the NATS runtime in isolation only.

## Quickstart

To build from a checkout, clone `pqc-sig`, `pqc-kem`, `pqc-certs`, `witan-gossip`, `aethel-core`
and `aethel-runtime` beside this repository (`.github/scripts/siblings.sh` does it).

```bash
rustup target add wasm32-wasip2

git clone https://github.com/0x307/erand-nats
cd erand-nats

# Builds the component on demand and runs everything, including the five
# end-to-end tests against the real .wasm.
cargo test --workspace
```

To build the component on its own:

```bash
cargo build -p erand-nats --target wasm32-wasip2 --release
# -> target/wasm32-wasip2/release/erand_nats.wasm
```

`wasm32-wasip2` emits a Component Model artifact directly, so no external tool
is needed for the shipping path — the guest bindings come from the
`wit-bindgen` crate's `generate!` macro at compile time (see
[`docs/BUILD.md`](docs/BUILD.md)), not from a `cargo-component` build step.

To build and test only the pure-logic modules, without anything WASM-specific:

```bash
cargo test -p erand-nats --no-default-features
```

## Workspace

| Crate | Role | Published |
|---|---|:-:|
| [`erand-nats`](crates/erand-nats) | The WASM component, and — with `default-features = false` — a plain native library for its pure-logic modules (codec, PQC identity/credential/revocation, subject taxonomy, tunnel AEAD) | yes |
| [`erand-nats-testkit`](crates/erand-nats-testkit) | In-process mock NATS server for tests; no external `nats-server` binary needed | no |
| [`erand-nats-host`](crates/erand-nats-host) | Native `wasmtime` host, integration tests, demo binary | no |

One published crate. It used to be split into `erand-nats` (the component) and
`erand-nats-core` (the pure logic) as separate crates; they're merged, gated by
the default-on `component` feature, mirroring how `witan-gossip` structures the
same native-library-vs-component split within a single crate. See
`docs/ARCHITECTURE.md` IDR-ERN-13.

## Provenance

0x307 Inc. owns this code. Kenneth Harper is the original author; the IP
reaches 0x307 by transfer from Aytch4k, and downstream client customizations
are built on this repository rather than the other way around. Ed Johnson is
the named maintainer, which is a maintenance role and not an authorship claim.

## Naming

The architecture documents and the WIT package use the spelling `erend`
(`erend:nats@0.2.0`); the workspace directory and all Rust crate names use
`erand`. That is the project's pre-existing name, not a typo introduced later.
[`docs/ARCHITECTURE.md` §5](docs/ARCHITECTURE.md) has the full breakdown of
where each spelling is used and why.

## Documentation

| Document | What's in it |
|---|---|
| [`docs/crates.io/README.md`](docs/crates.io/README.md) | The extended pitch, the layering model, why PQC and why WASM |
| [`docs/crates.io/architecture.md`](docs/crates.io/architecture.md) | Why no async runtime, the boundary with a gossip layer, honest risks |
| [`docs/crates.io/integration-guide.md`](docs/crates.io/integration-guide.md) | Worked integration patterns: native `wasmtime` host, PQC tunnel setup, pairing with `witan-gossip`, test harness |
| [`docs/crates.io/extending-customizing.md`](docs/crates.io/extending-customizing.md) | Extension points that exist today |
| [`docs/crates.io/comparison.md`](docs/crates.io/comparison.md) | How this compares to `async-nats`/`nats.rs` and classical NATS auth |
| [`docs/crates.io/roadmap.md`](docs/crates.io/roadmap.md) | What's coming next |
| [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md) | The `IDR-ERN-*` implementation-decision register and the compliance table |
| [`docs/BUILD.md`](docs/BUILD.md) | Complete build/test/run instructions |
| [`docs/DEPENDENCY-REVIEW.md`](docs/DEPENDENCY-REVIEW.md) | What `cargo deny` reports, and the decision behind anything accepted |

The upstream architecture and gap-analysis documents this implementation was
built against (`witan-gossip-docs`) are not public and are not part of this
repository. `docs/ARCHITECTURE.md` records every decision made relative to them
in terms that stand on their own.

## Stability and support

This project ships `0.x`. See [`STABILITY.md`](./STABILITY.md) for what counts
as a breaking change, deprecation notice, release cadence, and support posture.

## Security

See [`SECURITY.md`](./SECURITY.md) to report a vulnerability.

## Contributing

See [`CONTRIBUTING.md`](./CONTRIBUTING.md), including the current
external-contribution posture.

## License

MIT OR Apache-2.0, at your option. See [`LICENSE-MIT`](LICENSE-MIT) and
[`LICENSE-APACHE`](LICENSE-APACHE).

## Maintainer

Ed Johnson
