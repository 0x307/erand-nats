# Dependency review

`cargo deny --config deny.toml check` runs on every push, on every pull request,
and weekly on a schedule. This document records the decisions behind anything
that check does not resolve on its own. An entry in `deny.toml`'s
`advisories.ignore` without a decision recorded here is a bug, not a
housekeeping shortcut.

Last full review: 2026-09-04, against `advisories`, `bans`, `licenses`, and
`sources`. Result after the decisions below: all four clean.

## Resolved rather than accepted

**wasmtime / wasmtime-wasi 34 → 36.** The 34.x line carried 21 open RustSec
advisories, including sandbox escapes on Cranelift aarch64 and x86-64, several
WASI filesystem-permission bypasses, and a data leak between pooling-allocator
instances. These reached the tree only through `erand-nats-host`, which is
`publish = false`, so no published crate was ever exposed. Bumping was still the
right answer rather than an accept: the harness is what proves the component
works, and a compromised harness proves nothing.

The bump is not free of API drift. `wasmtime-wasi` 36 removed `IoView` and
changed `WasiView::ctx` to return a `WasiCtxView` borrowing both the context and
the resource table. `crates/erand-nats-host/src/lib.rs` is adapted accordingly.
36.x is the long-term-support line, which is why it was chosen over 48.

## Accepted, with reasons

**RUSTSEC-2025-0141 — bincode 1.x is unmaintained.**
Reaches: `erand-nats`, the published crate.

`bincode::serialize` produces the canonical byte encoding that every
`ErandNatsCredential` and `RevocationRecord` ML-DSA-65 signature is computed
over. bincode 2 is a different encoding, so adopting it changes the bytes under
signatures that already exist. That is a wire-format change with a migration
attached, and it belongs to whoever owns the credential format, not to a
release-prep pass.

No known vulnerability is attached to this advisory; it is a maintenance-status
signal. Revisit when the credential format next changes for any other reason, so
the two migrations land together.

**RUSTSEC-2025-0057 — fxhash is unmaintained.**
Reaches: `erand-nats-host` only, transitively through wasmtime.

`erand-nats-host` is `publish = false`. `fxhash` is absent from the dependency
graph of the published crate, and is not reachable by any consumer of it.
It leaves the tree whenever wasmtime drops it upstream; nothing here needs to
act.

## WASI WIT package versions (not a `cargo deny` finding, but a related correction)

`wit/world.wit` and `Cargo.toml` declared `wasi:clocks`/`wasi:random`/`wasi:io`/
`wasi:sockets` at `@0.2.12` — a version that does not exist upstream (the
[`WebAssembly/wasi-*`](https://github.com/WebAssembly) repos top out at
`v0.2.8` as of this writing). `cargo-component` tolerated it silently, resolving
against its own bundled snapshot regardless of the version string in the WIT
source. The switch to the `wit-bindgen` macro (IDR-ERN-13) needs to resolve
these packages itself from vendored `.wit` files, and it does not tolerate a
version that isn't there — which is how this surfaced. `wit/deps/` now vendors
the real `v0.2.8` definitions, fetched directly from each upstream repo, and
every reference is corrected to match.

## Licenses

The allow-list in `deny.toml` is the shared one across the 0x307 crate repos.
No dependency in this tree required an addition to it, and `licenses` has never
had a finding to accept.

## Duplicate versions

`bans` is configured `multiple-versions = "warn"`. The current duplicates are
the usual `rand`/`getrandom`/`digest` 0.x-vs-1.x split between the PQC crates
and the wasmtime tree, plus two `syn` majors from proc-macro dependencies. None
of them cross into the published component's build, and none are worth pinning
around today.
