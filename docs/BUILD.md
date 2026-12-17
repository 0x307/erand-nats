# Build, Test, and Run Instructions

## Prerequisites

```powershell
# Rust toolchain (edition 2021, rust-version 1.85+)
rustup update stable
rustup target add wasm32-wasip2

# wasm-tools (validate/inspect the built component; also used to
# regenerate the host's WIT snapshot — see "Updating the host WIT
# snapshot" below)
cargo install wasm-tools --locked
```

No other tool install is required. The component's guest bindings come from
the `wit-bindgen` crate's `generate!` macro, invoked at compile time by
`crates/erand-nats/src/bindings.rs` — plain `cargo build` is the entire
shipping build path, with no separate codegen step and no `cargo-component`
dependency.

Verify:

```powershell
wasm-tools --version
rustup target list --installed   # should include wasm32-wasip2
```

## Workspace Layout

```
erand-nats/
├── Cargo.toml                  # workspace root
├── crates/
│   ├── erand-nats/             # the crate: builds erand_nats.wasm, or a plain
│   │   │                       # native library with --no-default-features
│   │   ├── wit/                # nats-transport.wit, erand-nats-bridge.wit, world.wit
│   │   │   └── deps/           # vendored WASI 0.2.8 packages the WIT world imports
│   │   └── src/                # config.rs, credential.rs, error.rs, identity.rs,
│   │                           # protocol.rs, revocation.rs, subjects.rs, tunnel.rs
│   │                           # (native + wasm32) — bindings.rs, bridge.rs, sock.rs,
│   │                           # state.rs, transport.rs (wasm32 + `component` feature only)
│   ├── erand-nats-testkit/     # in-process mock NATS server (native, no external nats-server needed)
│   └── erand-nats-host/        # native wasmtime host + integration tests + demo bin
└── docs/
    ├── ARCHITECTURE.md         # implementation decisions (IDR-ERN register)
    └── BUILD.md                # this file
```

`erand-nats` is one crate serving two roles (see `docs/ARCHITECTURE.md`
IDR-ERN-13 for why, and how this mirrors `witan-gossip`'s own single-crate
structure): the WASM component by default, or — with `default-features =
false` — a plain native library exposing just the pure-logic modules.
`erand-nats-testkit` and `erand-nats-host` both depend on it that second way.

## Building

### The pure-logic modules, natively

```powershell
cargo build -p erand-nats --no-default-features
cargo test -p erand-nats --no-default-features
```

This builds and tests the codec, PQC identity/credential/revocation, subject
taxonomy, and tunnel AEAD modules fully natively — no WASM toolchain required.
`cargo test --workspace` also runs these (via the default-features-on build,
since the `component` feature only adds code, never removes any) alongside
`erand-nats-testkit`'s own native tests.

### The WASM component

`wasm32-wasip2` emits a Component Model artifact directly:

```powershell
cargo build -p erand-nats --target wasm32-wasip2
```

Output: `target/wasm32-wasip2/debug/erand_nats.wasm`.

Release build (smaller, optimized):

```powershell
cargo build -p erand-nats --target wasm32-wasip2 --release
```

Output: `target/wasm32-wasip2/release/erand_nats.wasm`.

### Validate the component

```powershell
wasm-tools validate target/wasm32-wasip2/debug/erand_nats.wasm --features component-model

# Inspect its exported/imported WIT interfaces
wasm-tools component wit target/wasm32-wasip2/debug/erand_nats.wasm
```

Expected exports:

```
export erend:nats/nats-transport@0.2.0;
export erend:nats/erand-nats-bridge@0.2.0;
```

### Vendored WASI WIT packages (`wit/deps/`)

`world.wit` imports `wasi:clocks`, `wasi:io`, `wasi:random`, and `wasi:sockets`
directly (`sock.rs` needs concrete Rust bindings for socket and poll access
that `std` doesn't expose) — unlike a crate whose host owns transport, whose
`generate!` invocation never has to resolve a `wasi:*` package at all. The
`wit-bindgen` macro resolves these against `wit/deps/{clocks,io,random,sockets}`,
vendored from the upstream `WebAssembly/wasi-*` repos at their latest stable
tag (`v0.2.8` as of this writing — see `docs/DEPENDENCY-REVIEW.md`). If a WIT
change needs a WASI interface not already vendored there, add its package
under `wit/deps/<package>/` the same way, and make sure `world.wit`'s import
version matches what's on disk exactly — `wit-bindgen` doesn't tolerate a
version that isn't there (see IDR-ERN-13 for what happened when it silently
wasn't checked at all).

## Running the Integration Tests (host + real `.wasm` + mock NATS server)

No separate build step is needed. The tests load the compiled artifact from
disk, and build it themselves if it isn't there:

```powershell
cargo test -p erand-nats-host --test integration -- --nocapture
```

They look first at `ERAND_NATS_WASM`, then at
`target/wasm32-wasip2/debug/erand_nats.wasm` (relative to the `erand-nats-host`
crate directory, i.e. `../../target/wasm32-wasip2/debug/erand_nats.wasm`), and
only then run `cargo build -p erand-nats --target wasm32-wasip2` into a separate
`target/test-component/` directory. The separate directory is deliberate: the
outer `cargo test` holds a lock on the workspace target dir, so a nested build
into it would deadlock.

If `wasm32-wasip2` isn't installed the tests **fail** with that instruction
rather than skipping. A test that can silently not run is a test that eventually
doesn't.

Override with the `ERAND_NATS_WASM` environment variable to point at a release
build or a different path:

```powershell
$env:ERAND_NATS_WASM = "target/wasm32-wasip2/release/erand_nats.wasm"
cargo test -p erand-nats-host --test integration
```

What the integration tests prove:

1. `bridge_init_and_identity` — the component generates a real PQC
   identity (ML-DSA-65 + ML-KEM-768) inside its own WASM
   linear memory via WASI random, and returns the public identity JSON.
2. `issue_and_verify_credential_roundtrip` — the component self-issues
   an `ErendNatsCredential` and verifies it against itself as a trusted
   issuer, exercising the full ML-DSA-65 sign/verify path plus the
   fail-closed revocation check (after `mark-revocation-synced`).
3. `nats_connect_publish_subscribe_roundtrip_through_real_component` —
   **two independent instances** of the real compiled component connect
   over genuine TCP sockets to an `erand-nats-testkit` mock NATS server
   with the PQC AEAD tunnel explicitly disabled (`"require_pqc_tunnel":
   false`, a dev/loopback-only opt-out), and complete a publish→subscribe
   round trip carrying an actual message payload — proving the
   hand-rolled NATS wire codec, the `wasi:sockets`-based transport
   (`src/sock.rs`), and the wasmtime host wiring all work together
   end-to-end.
4. `nats_connect_with_pqc_tunnel_encrypts_wire_end_to_end` — the same
   two-instance pub/sub round trip, but with the PQC AEAD Tunnel Mode
   (architecture doc §5.3 Mode 2) **required and active** against an
   `erand-nats-testkit::MockNatsServer::start_with_tunnel` endpoint;
   asserts `nats-health-check`'s `pqc_tunnel_active` field is `true` on
   both instances. See `docs/ARCHITECTURE.md` "IDR-ERN-8".
5. `nats_connect_fails_closed_when_tunnel_required_but_unconfigured` —
   proves `nats-connect` refuses to proceed in cleartext when
   `require_pqc_tunnel` is `true` (the default) and no tunnel peer key is
   configured, rather than silently falling back to plaintext.

Note: `ErandNatsInstance::load` inherits the host process's stdout/stderr
into the WASM component's WASI context (`WasiCtxBuilder::inherit_stdout`/
`inherit_stderr`) — this is a debugging convenience (any `eprintln!`/
`println!` inside the component becomes visible with `--nocapture`), not
a production posture recommendation; a real deployment should route
component output through structured logging per security doc §9.3
instead of raw stdio inheritance.

## Running the Demo Binary

```powershell
cargo build -p erand-nats --target wasm32-wasip2
cargo run -p erand-nats-host --bin erand-nats-host -- target/wasm32-wasip2/debug/erand_nats.wasm
```

This loads the component, initializes its PQC identity, and prints the
identity JSON and a health-check JSON string — a minimal demonstration of
the "broader transport solution" integration point.

## Updating the Host's WIT Snapshot

`crates/erand-nats-host/src/lib.rs` uses `wasmtime::component::bindgen!`
against `crates/erand-nats-host/wit/world.wit` — a **self-contained
export-only snapshot** (see that file's header comment and
`docs/ARCHITECTURE.md` for why it deliberately omits the WASI imports the
real `.wasm` needs; those are satisfied by
`wasmtime_wasi::p2::add_to_linker_sync` at instantiation time,
independent of this file).

CI compares this snapshot against the `erend:nats` package block extracted from
the freshly compiled component on every run, so a stale snapshot fails the build
rather than producing a host that binds against an interface the component does
not have.

If you change `crates/erand-nats/wit/nats-transport.wit` or
`erand-nats-bridge.wit` (i.e. the actual `erend:nats` interface
surface), regenerate this file's package block:

```powershell
# 1. Rebuild the guest component with your WIT changes
cargo build -p erand-nats --target wasm32-wasip2

# 2. Extract the full WIT (imports + exports) from the compiled artifact
wasm-tools component wit target/wasm32-wasip2/debug/erand_nats.wasm -o crates/erand-nats-host/wit/world.wit

# 3. Edit crates/erand-nats-host/wit/world.wit:
#    - Delete every `import wasi:...;` line from the `world root { ... }` block
#      (keep only the two `export erend:nats/...` lines)
#    - Delete the large `package wasi:io@...`, `wasi:clocks@...`,
#      `wasi:random@...`, `wasi:sockets@...`, `wasi:cli@...` blocks entirely
#    - Keep the `package erend:nats@0.2.0 { ... }` block as-is

# 4. Rebuild the host and re-run tests
cargo build -p erand-nats-host
cargo test -p erand-nats-host --test integration
```

## Running Everything (CI-equivalent local check)

```powershell
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
cargo build -p erand-nats --target wasm32-wasip2 --release
wasm-tools validate target/wasm32-wasip2/release/erand_nats.wasm --features component-model
cargo deny --config deny.toml check
```

The authoritative version of this is [`.github/workflows/ci.yml`](../.github/workflows/ci.yml),
which additionally builds the **packaged** crate — the exact bytes that go to
crates.io — for `wasm32-wasip2` outside the workspace, and asserts the resulting
artifact really is a component exporting both interfaces. Checking the crate we
built is not the same as checking the crate we ship.
