# erand-nats — Architecture & Implementation Decisions

**Status:** Implementation of Phase 3/4 scope from
`witan-gossip-docs/plan/00-index.md`,
built against the authoritative architecture and security references:

- `witan-gossip-docs/architecture/07-nats-gossip-full-integration.md` — **what** is built
- `witan-gossip-docs/architecture/08-nats-gossip-security-architecture.md` — **why/how** it must be secured
- `witan-gossip-docs/analysis/07-nats-integration-gap-analysis.md` — original gap analysis
- `witan-gossip-docs/plan/03-phase-2-pqc-nats-identity.md` — Phase 2 (PQC identity/credential/revocation)
- `witan-gossip-docs/plan/04-phase-3-nats-client-integration.md` — Phase 3 (NATS client, PQC AEAD Tunnel Mode 2, envelope v2, subjects)
- `witan-gossip-docs/plan/05-phase-4-nats-runtime-extraction.md` — Phase 4 (WIT finalization, Host Dispatcher, capability CI gate)

> **The `witan-gossip-docs` reference set is not public and is not part of this
> repository.** Every decision below is written to stand on its own without it:
> where a section cites `architecture doc §5.3` or similar, the surrounding text
> states what that section required, so the record is readable by someone who
> will never see the source document.

This document records every place this implementation **extends, departs
from, or resolves an open question in** those references — in the spirit
those documents themselves establish ("flagged, not silently resolved").
Items are numbered `IDR-ERN-*` (Implementation Decision Required — Erand
Nats) to sit alongside the plan's own `IDR-*` register
(`plan/00-index.md` §6).

**§0 below was added during a subsequent, independent verification/audit
pass** (this codebase's second working session) — it is the single place
to check "does this actually conform to the source documents," and it is
the origin of the changes recorded in IDR-ERN-8/9/10.

---

## 0. Compliance / Gap Closure Table (Verification Pass)

This section mirrors architecture doc §8.1's own "Gap-by-Gap Closure
Table" style, mapping each of the 8 gaps from
`analysis/07-nats-integration-gap-analysis.md`
§6 to what `erand-nats` **actually implements today**, as verified
against the real source files (not the prior session's own summary of
itself).

| # | Gap (from gap analysis §6) | Status | Evidence / Reasoning |
|---|---|---|---|
| 1 | No NATS client/server in codebase | **Done** | `crates/erand-nats/src/transport.rs` — a from-scratch NATS wire-protocol client speaking directly over `wasi:sockets/tcp` (`CONNECT`/`PUB`/`HPUB`/`SUB`/`UNSUB`/`PING`/`PONG`, request-reply). `crates/erand-nats-testkit` provides an in-process mock server for tests. |
| 2 | Transport abstraction (`GossipTransportBackend`) not pluggable | **N/A to this runtime** | That trait is a *consumer-side* (witan-gossip host) abstraction over which transport backend to use; this project does not modify or extend `witan-gossip`'s host code (out of scope, task constraint). `erand-nats` is itself one possible backend implementation target — it does not need to *implement* that trait itself. |
| 3 | No subject/topic routing abstraction | **Done** | `erand_nats::subjects` implements `payload_type_to_subject`/`subject_to_payload_type` exactly per architecture doc §6.1, exported via `erand-nats-bridge::payload-type-to-subject`/`subject-to-payload-type`. Unit-tested against the architecture doc's exact subject strings. |
| 4 | No JetStream persistence layer for message replay | **Deferred (disclosed)** | `nats-transport.wit`'s `jetstream-*`/`kv-*` function *signatures* are complete and match architecture doc §9.3 exactly; bodies return `nats-error::not-implemented(...)`. This is explicitly sanctioned by plan doc `05-phase-4-nats-runtime-extraction.md` §4.1 (IDR-ERN-5) — Phase 5's responsibility, not silently skipped. |
| 5 | PQC identity not bridged to NATS NKey/JWT auth | **Done, differently (disclosed)** | Architecture doc §4 is **fully implemented** — `ErandNatsCredential`, `NatsPermissions` (deny-by-default), `RevocationRegistry` (fail-closed), ML-DSA-65-only signing, zero NKey/JWT anywhere. The one disclosed deviation: this credential system is signed by `erand-nats`'s **own** decoupled PQC identity, not literally bridged to a live `witan-gossip` node's identity — see IDR-ERN-1. |
| 6 | No WASM Component Model boundaries | **Done** | `erand-nats` is a real `wasm32-wasip2` Component Model artifact (`erend:nats@0.2.0`), built by plain `cargo` (via the `wit-bindgen` crate's `generate!` macro, IDR-ERN-13) and validated by `wasm-tools`. |
| 7 | WIT interfaces lack NATS-specific operations | **Done** | `nats-transport.wit` matches architecture doc §9.3's authoritative WIT **exactly**, function-for-function, record-for-record, variant-for-variant, with one additive, disclosed variant (`not-implemented`, IDR-ERN-6). See §0.1 below for the full line-by-line audit. |
| 8 | No inter-runtime IPC mechanism defined | **Partially Done (disclosed)** | `erand-nats-host` demonstrates the Host Dispatcher pattern for *this* runtime in isolation (load, wire WASI capabilities per the security doc §7.2 least-privilege table, drive via generated component bindings) and is proven end-to-end via `tests/integration.rs`. A full `RuntimeDispatcher` wiring the Blockchain + Gossip + NATS runtimes *together* does not exist — the other two runtimes are separate projects this task does not touch. |

### 0.1 Line-by-Line WIT Signature Audit

**`crates/erand-nats/wit/nats-transport.wit` vs. architecture doc §9.3's
authoritative `nats-transport.wit` block:** every function name,
parameter, record field, and variant matches **exactly**. The only
difference is one additive variant on `nats-error`:

| Item | Architecture doc §9.3 | This implementation | Verdict |
|---|---|---|---|
| `nats-error` variants | 8 variants (`not-connected` … `invalid-input`) | Same 8, **plus** `not-implemented(string)` | **Additive deviation**, disclosed as IDR-ERN-6, required because the WIT signatures for `jetstream-*`/`kv-*` are authoritative *now* per plan doc `05-phase-4...` §4.1 but their bodies are legitimately stubbed until Phase 5 — the architecture doc's original variant set has no way to say "not implemented yet" distinctly from "attempted and failed." |
| All 18 other functions/records | — | Byte-identical signatures | **No deviation.** Confirmed via `wasm-tools component wit` against the compiled artifact (see §0.3). |

**`crates/erand-nats/wit/erand-nats-bridge.wit` vs. architecture doc
§9.3's `gossip-nats-bridge.wit`:** this is a **deliberate, disclosed,
significant deviation**, not a drift:

| Aspect | Architecture doc §9.3 `gossip-nats-bridge.wit` | This implementation's `erand-nats-bridge.wit` |
|---|---|---|
| Package | `witan:gossip-erend-nats@0.2.0` | `erend:nats@0.2.0` (same package as `nats-transport`) |
| Exported by | The **Gossip Runtime** (extends `gossip-protocol.wit`) | The **NATS Runtime** itself |
| Functions | 4: `payload-type-to-subject`, `subject-to-payload-type`, `issue-nats-credential`, `verify-nats-credential`, `sign-auth-nonce`, `derive-tunnel-key` | 13: adds `init`, `get-identity`, `verify-auth-nonce`, splits `derive-tunnel-key` into `begin-`/`complete-tunnel-key-exchange`, adds `record-/mark-/check-revocation` |

This is **exactly and only** IDR-ERN-1's decoupled-identity decision made
concrete at the WIT level — see IDR-ERN-1 below for the full rationale
and the non-invasive future-integration point this design already
provides.

### 0.2 PQC AEAD Tunnel Mode 2 — Now Wired (Resolves the Verification Pass's Top-Priority Finding)

**Finding at the start of this verification pass:** the primitives
(`Tunnel::seal`/`open`, `derive_tunnel_key`, the bridge's
`begin-`/`complete-tunnel-key-exchange`) existed and were unit-tested,
but `transport.rs`'s `nats-connect` sent plaintext NATS framing over the
raw socket — Mode 2 was **not** wired into the live byte stream, despite
architecture doc §5.3 stating it is "the recommended target, **default
from Phase 3 onward**," wrapping "100% of the NATS wire byte stream."
`NatsRuntimeConfig.require_pqc_tunnel` existed but was **not read
anywhere** — a dead field.

**Resolution (this pass):** Mode 2 is now wired into the live socket
path. See IDR-ERN-8 for the full design and the two additional bugs this
work uncovered and fixed (IDR-ERN-9, IDR-ERN-10). Summary:

- `NatsRuntimeConfig.require_pqc_tunnel` (default `true`) is now
  **enforced**: `nats-connect` fails closed
  (`nats-error::connect-failed`) rather than falling back to cleartext
  if it's `true` and no peer key is configured.
- When a tunnel is established, **100% of the NATS wire byte stream**
  after the one-time bootstrap frame — the server's `INFO` greeting, the
  client's `CONNECT`, every subsequent `PUB`/`SUB`/`MSG`/`PING`/`PONG` —
  is ChaCha20-Poly1305-sealed via `erand_nats::tunnel::Tunnel`,
  length-framed via `erand_nats::tunnel::frame`/`FrameReader`.
- `erand-nats-testkit::MockNatsServer::start_with_tunnel` was added so
  integration tests can prove this against the **real, compiled**
  `.wasm` component, not just the core crate's unit tests — see
  `crates/erand-nats-host/tests/integration.rs`'s
  `nats_connect_with_pqc_tunnel_encrypts_wire_end_to_end` and
  `crates/erand-nats-testkit/src/lib.rs`'s
  `tunnel_bootstrap_encrypts_wire_bytes_end_to_end`, both of which
  assert the **raw bytes on the wire never contain plaintext NATS
  tokens** (`INFO`, `PONG`), not merely that decryption succeeds.
- Rekey-threshold handling: `Tunnel::seal` refuses to seal further
  messages once `REKEY_THRESHOLD_MESSAGES` (2^28) is reached, surfaced
  via `nats-health-check`'s new `pqc_tunnel_needs_rekey` field. A live,
  connection-preserving in-place rekey sub-protocol is **not**
  implemented (disclosed, not claimed) — see IDR-ERN-8's "what is not
  claimed" note.

### 0.3 Re-Run Verification Results (This Pass)

All commands re-run from a clean state after the changes in this pass:

```
cargo test -p erand-nats --no-default-features          → 50 passed; 0 failed
cargo test -p erand-nats-testkit       → 4 passed; 0 failed (incl. new tunnel wire-encryption proof)
cargo build -p erand-nats --target wasm32-wasip2             → succeeds
wasm-tools validate ... --features component-model            → valid
wasm-tools component wit ...                                  → surface unchanged except documented additive variant
cargo build -p erand-nats-host          → succeeds
cargo test -p erand-nats-host --test integration → 5 passed; 0 failed (incl. new tunnel end-to-end test
                                                     and new fail-closed-without-tunnel-key test)
```

---

## 1. What Was Built

A **real, buildable, testable** `erend:nats@0.2.0` WASM Component
(`erand-nats.wasm`, `wasm32-wasip2` target) implementing:

- **`nats-transport`** — a from-scratch NATS wire-protocol client speaking
  directly over `wasi:sockets/tcp`. No `async-nats`, no `tokio`. As of
  this verification pass, optionally (and by default) wraps 100% of its
  wire bytes in a PQC AEAD tunnel (§0.2, IDR-ERN-8).
- **`erand-nats-bridge`** — PQC-native (ML-DSA-65 + ML-KEM-768)
  identity, credential issuance/verification, subject taxonomy, and PQC
  AEAD tunnel key exchange, decoupled from `witan-gossip` (see IDR-ERN-1).

Plus the supporting workspace:

| Crate | Role |
|---|---|
| `erand-nats` | One crate, two roles (IDR-ERN-13): the WASM component itself (`erend:nats@0.2.0`) by default, or — with `default-features = false` — a plain native library exposing just its pure-logic modules (wire codec, PQC identity/credential/revocation, subject taxonomy, tunnel AEAD incl. wire framing, §0.2). Those modules compile native + `wasm32-wasip2` unchanged; the component-only modules are `wasm32`-gated, since this runtime owns the socket layer directly, with no native equivalent. |
| `erand-nats-testkit` | An in-process mock NATS server (native, `std::net`) for tests — no real `nats-server` binary required. As of this pass, can also act as a PQC-tunnel-requiring "Sentinel" endpoint (`start_with_tunnel`). |
| `erand-nats-host` | Native `wasmtime` host: loads `erand-nats.wasm`, wires WASI 0.2 capabilities, drives it via generated component bindings. Doubles as the integration-test harness. |

**Proven end-to-end** (see `crates/erand-nats-host/tests/integration.rs`):
two independent instances of the *real, compiled* `.wasm` component,
each with its own PQC identity, self-issue and verify `ErendNatsCredential`s,
`nats-connect` to a mock NATS server over a genuine TCP socket, and complete
a `nats-publish` → `nats-subscribe`/`nats-poll` round trip carrying an
actual message payload — proven **both** with the PQC AEAD tunnel disabled
(explicit dev/loopback opt-out) and **with it required and active**,
wire-encryption verified directly against the raw socket bytes.

---

## 2. Implementation Decisions (IDR-ERN Register)

### IDR-ERN-1 — erand-nats owns its own PQC identity, decoupled from `witan-gossip`

**Context:** Architecture doc §9.3 specifies `gossip-nats-bridge` as an
interface **exported by the Gossip Runtime** (extending its existing,
unmodified `gossip-protocol.wit`), consumed by the NATS Runtime — i.e. the
NATS Runtime's credential-signing operations should ultimately be backed
by the *same* ML-DSA-65 key as the gossip node's `NodeIdentity`.

**Decision:** This task's explicit constraint is to avoid modifying
`witan-gossip` if at all possible. `erand-nats-bridge.wit` (this crate's
own WIT interface, **not** an extension of `gossip-protocol.wit`) provides
the equivalent capability set — `init`, `get-identity`,
`issue-credential`, `verify-credential`, `sign-auth-nonce`,
`begin-/complete-tunnel-key-exchange`, `payload-type-to-subject`,
`subject-to-payload-type`, `record-/mark-/check-revocation` — using
erand-nats's **own** ML-DSA-65 + ML-KEM-768 identity
(`erand_nats::identity::Identity`), generated/managed entirely inside
this component. This makes the runtime fully self-contained and
independently testable today, at the cost of the credential's signing key
not (yet) being cryptographically the *same* key as the gossip node's.

**Re-examined during this verification pass:** confirmed via `git status
--porcelain` in the `witan-gossip` repository (clean — zero modifications)
that `witan-gossip/pqc-gossip/wit/gossip-protocol.wit` and every other
file in that project remain byte-for-byte untouched. The decoupled-identity
design remains the correct, minimal-invasiveness reading of the task's
constraint.

**Is a tighter integration point warranted?** Assessed and **not
implemented in this pass** — a tighter integration point **already
exists and requires no further code**: `verify-credential`'s
`trusted-issuers: list<tuple<string, list<u8>>>` parameter is exactly the
non-invasive hook the original design anticipated. A host wiring this
runtime to a real `witan-gossip` node can, **today, with zero code
changes to either component**:

1. Call `witan-gossip`'s existing, unmodified `gossip-get-node-identity`
   to obtain that node's public `node_id`.
2. Pass that `node_id`, paired with that node's ML-DSA-65 public key,
   into this component's `verify-credential` calls as a member of
   `trusted-issuers`. Both halves are required: see IDR-ERN-11.
3. Have `witan-gossip`'s node separately obtain an `erand-nats`-issued
   credential for itself (via `issue-credential`, self-issued or
   issued by a designated governance instance of this component) and
   present it as the NATS `auth_token`.

This achieves governance-level trust delegation between the two
identities **without cryptographically merging them** — which is a
reasonable interim state, not a gap, given that literally sharing a
signing key across two independently-compiled WASM components would
itself require a WIT-level change to `witan-gossip` (exporting a raw
signing oracle) that the task explicitly asks to avoid. A future
`adopt-external-identity`-style function (letting `erand-nats` be
*issued by* rather than merely *trust* an external key) remains a
legitimate future increment, but is not required to satisfy today's
constraint.

**Status:** Implemented; re-confirmed as the correct interim design in
this verification pass. Not yet reviewed by the architecture doc's
authors — flagged per that document's own process, not silently decided.

---

### IDR-ERN-2 — `wstd` is unsuitable for a persistent, cross-call socket; replaced with raw `wasi:sockets`/`wasi:io` bindings

**Context:** Neither the architecture nor security nor plan documents
anticipate this specific failure mode — it is a genuine implementation
discovery, a more concrete instance of the general concern the plan
already flags as **IDR-1** ("concurrency/IPC bridging model between the
synchronous `wasmtime` host loop... and the `tokio`-based `async-nats`
client", `plan/00-index.md` §6).

**What happened:** The first working version of this component used
[`wstd`](https://crates.io/crates/wstd) (`bytecodealliance/wstd`) —
"an async standard library for Wasm Components and WASI 0.2" — via
`wstd::net::TcpStream` and `wstd::runtime::block_on`. This compiles and
*appears* to work for a single request/response exchange, but **traps**
(`wasm trap: wasm 'unreachable' instruction executed`, inside
`Reactor::ready`'s `.expect("only live EventKey can be checked for
readiness")`) the moment a *persistent* connection object, opened in one
`block_on` call, is read from again in a **later, separate** `block_on`
call.

**Root cause:** `wstd`'s `AsyncInputStream`/`AsyncOutputStream` lazily
register their WASI `pollable` against whichever `Reactor` is current
*the first time they're polled* (`OnceLock<AsyncPollable>` — see
`wstd::io::streams`). Every `wstd::runtime::block_on` call constructs a
**brand-new** `Reactor` with an empty pollable table. This component's
exported WIT functions (`nats-connect`, `nats-publish`, `nats-poll`, ...)
are each **independent host→guest calls** — control returns to the host
between them — so a connection meant to stay open across many calls
necessarily crosses many separate `block_on` invocations. The second
`block_on`'s empty `Reactor` has no record of the first `block_on`'s
pollable registration, and the lookup traps.

This was caught by this project's own integration test
(`nats_connect_publish_subscribe_roundtrip_through_real_component`)
attempting a `nats-publish` immediately after a successful `nats-connect`
— i.e. it is *not* a corner case; it is the **normal** usage pattern for
any component that wants a connection to outlive a single exported call.

**Decision:** Replace `wstd` entirely with a small, from-scratch
synchronous wrapper (`crates/erand-nats/src/sock.rs`) built directly on
this component's own `wit-bindgen`-generated `wasi:sockets`/`wasi:io`
bindings (see `src/bindings.rs`, and IDR-ERN-13 for how those are generated):

- Connection setup uses `tcp-socket.start-connect` +
  `pollable.block()` (a genuinely synchronous host call, no executor
  needed) + `tcp-socket.finish-connect`.
- Writes use `output-stream.blocking-write-and-flush` (see IDR-ERN-3).
- Reads use `input-stream.subscribe()` + the top-level `wasi:io/poll`
  `poll()` function with a `wasi:clocks/monotonic-clock` timer pollable
  to implement a bounded-wait, followed by `input-stream.read`.

None of this state is reactor-affine or executor-affine — it is plain
WASI resource handles, safe to hold across as many separate exported
calls as needed.

**Consequences:** This component depends on **no async runtime at all**.
This is arguably a *better* fit for the WASM Component Model's
synchronous-call-boundary design than an async executor would have been,
and sidesteps `async-nats`/`tokio`'s WASM-incompatibility problem (gap
analysis Risk 1, security doc Open Risk #3) at the lowest possible level
rather than working around it.

**Status:** Implemented and covered by the passing integration test.
Flagged here because it directly informs how any *future* WASM component
in this architecture (e.g. a from-scratch WASI-sockets Gossip Runtime,
per architecture doc §12 Q8) should be built: **prefer WASI's native
synchronous/blocking operations over an async executor for
persistent-across-calls resources**, unless and until a WASI async
story that is itself call-boundary-aware exists.

---

### IDR-ERN-3 — `blocking-write-and-flush` has an undocumented 4096-byte cap in `wasmtime-wasi`

**Context:** Not mentioned in the `wasi:io/streams` WIT interface's own
documentation, nor in any witan-gossip-docs reference.

**What happened:** `wasmtime-wasi` 34.0.2's host implementation of
`output-stream.blocking-write-and-flush` traps with `"Buffer too large
for blocking-write-and-flush (expected at most 4096)"` for any single
call exceeding 4096 bytes. This component's `CONNECT` frame — which
embeds a hex-encoded `ErendNatsCredential` containing a 1952-byte
ML-DSA-65 public key and a 3309-byte signature — routinely exceeds that
in its hex-encoded form (~2x the raw byte count).

**Decision:** `TcpConn::write_all` (in `sock.rs`) chunks all writes at
4096 bytes, looping over `blocking-write-and-flush` calls rather than
issuing one call per logical frame. This is transparent to every caller
in `transport.rs` — including, as of this pass, the tunnel-sealed
frames written by `conn_write` (§0.2/IDR-ERN-8), which is unaware of the
chunking and simply calls `write_all`.

**Status:** Implemented and covered by the passing integration test
(which specifically exercises a real, full-size credential in its
`CONNECT` frame). Flagged as a `wasmtime-wasi`-version-specific
implementation detail — future `wasmtime-wasi` releases may change or
document this limit; the chunking behavior in `sock.rs` is unconditional
and therefore safe regardless.

---

### IDR-ERN-4 — Config schema (resolves plan doc IDR-3)

**Context:** Plan doc IDR-3: *"`nats-runtime` process configuration
surface (env vars vs. TOML vs. CLI flags) for cluster URLs, credential
refresh cadence, capability paths... Neither doc specifies a config
schema equivalent to the existing `GossipConfig` JSON schema."*

**Decision:** `erand_nats::config::NatsRuntimeConfig`, deserialized
from a JSON string via `erand-nats-bridge::init(config-json: string)` —
deliberately mirroring witan-gossip's own `gossip-init(config-json:
string)` convention (see that module's doc comment for the full field
list: `network`, `epoch`, `key_epoch`, optional deterministic seeds,
`cluster_urls`, `role`, `credential_ttl_ms`, `connect_timeout_ms`,
`ping_interval_ms`, `max_payload_bytes`, `require_pqc_tunnel`, and — new
in this verification pass — `tunnel_peer_kem_public_key_json`, see
IDR-ERN-8).

**Status:** Implemented, unit-tested (`erand-nats::config::tests`).

---

### IDR-ERN-5 — JetStream/KV are WIT-complete but body-stubbed, per Phase 4's own scope

**Context:** Plan doc `05-phase-4-nats-runtime-extraction.md`
§4.1 explicitly permits this: *"JetStream/KV function bodies may
`unimplemented!()` in this phase (they are Phase 5's responsibility) —
the WIT *signatures* must be complete and authoritative now."*

**Decision:** `nats-transport.wit`'s `jetstream-*`/`kv-*` functions are
fully specified (matching architecture doc §9.3 exactly, plus one
addition — see IDR-ERN-6). Their Rust bodies in `transport.rs` all return
`nats-error::not-implemented(...)` with a message pointing at this
document and the relevant plan phase.

**Status:** Implemented exactly per the plan's own permission — not a
deviation. Re-confirmed unchanged during this verification pass.

---

### IDR-ERN-6 — Added `nats-error::not-implemented` variant

**Context:** Architecture doc §9.3's `nats-error` variant set
(`not-connected`, `connect-failed`, `publish-failed`, `subscribe-failed`,
`jetstream-error`, `auth-rejected`, `kv-error`, `invalid-input`) has no
dedicated way to say "this operation is not implemented **yet**", as
distinct from "this operation was attempted and failed".

**Decision:** Added `not-implemented(string)` as an explicit ninth
variant, used exclusively by the JetStream/KV stubs (IDR-ERN-5). This is
an **additive** change to the WIT surface — no existing variant's meaning
changed — consistent with the "minor" version-bump semantics architecture
doc §11.2 defines for `erend:nats`.

**Status:** Implemented. Flagged as a proposed addition for the
architecture doc's own `nats-error` definition, should this crate's WIT
become the authoritative source in a later phase. Re-confirmed via the
line-by-line audit in §0.1.

---

### IDR-ERN-7 — WASI 0.2 has no DNS resolution interface available to this component's chosen world

**Context:** `cluster-urls: list<string>` in `nats-connect` implies
hostnames are expected in general NATS deployments.

**Decision:** This component's `TcpConn::connect` requires a **literal
IPv4 `host:port`** string (see `sock::parse_ipv4_host_port`) — this
world does not import `wasi:sockets/ip-name-lookup`. A future phase that
needs hostname resolution should add that import explicitly (it is a
distinct, security-relevant capability grant — see security doc §7.2's
least-privilege table — and should not be added implicitly).

**Status:** Implemented as a documented limitation, not silently assumed
away. Integration tests use `127.0.0.1` literals, consistent with this
constraint.

---

### IDR-ERN-8 — PQC AEAD Tunnel Mode 2 wired into the live socket path (this verification pass)

**Context:** Architecture doc §5.3 states Mode 2 is "the recommended
target, **default from Phase 3 onward**," wrapping "100% of the NATS
wire byte stream." Prior to this pass, the primitives existed
(`Tunnel::seal`/`open`, `derive_tunnel_key`, the bridge's
`begin-`/`complete-tunnel-key-exchange`) but were **not** applied to
`sock::TcpConn`'s actual byte stream, and `require_pqc_tunnel` was a
dead config field. This was identified as the single highest-priority
compliance gap by this verification pass.

**Design decision — in-band bootstrap, no new `nats-transport.wit`
function:** rather than adding a new exported function to carry a
pre-established tunnel key into `nats-connect` (which would be a WIT
surface deviation), the tunnel is established **entirely within
`nats-connect` itself**, immediately after the raw TCP connect and
before any NATS protocol byte is sent or read:

> **Update for 0.2.0.** The wire format below has been replaced. The component now uses the shared
> `tunnel` module also used by `aethel-sentinel`: a `VST3` bootstrap frame with SHAKE-256 key
> derivation by default (`VST2` / HKDF under the `hybrid` profile), and a signed single-use key offer
> when `tunnel_sentinel_sig_public_key_hex` is configured. Steps 3 and 5 describe the 0.1.x design.

1. `NatsRuntimeConfig` gains `tunnel_peer_kem_public_key_json: Option<String>`
   — the pre-provisioned ML-KEM-768 public key of the NATS-cluster-facing
   endpoint ("Sentinel", architecture doc §4.4) this node will tunnel
   with. **Disclosed simplification:** the architecture doc describes
   this key material as obtained via a live, Sentinel-mediated 4-message
   PQC handshake run through `witan-gossip`'s own `handshake.rs` —
   reusing that protocol here would require depending on or
   re-implementing `witan-gossip` internals, both out of scope per the
   task's constraint. This field instead carries the peer's public key
   as a pre-provisioned trust input, exactly like `cluster_urls` already
   is — a host wiring this into a real deployment is expected to
   populate it from the same bootstrap/registry mechanism (e.g. a real
   `ERENDNATS_PEER_REGISTRY`) that supplies `cluster_urls`.
2. If `require_pqc_tunnel` is `true` (the default) and this field is
   unset, `nats-connect` returns `nats-error::connect-failed` **before
   opening any socket** — fail-closed, never a silent cleartext fallback.
3. If set: after TCP connect, the client encapsulates to the peer's KEM
   public key (`Identity::kem_encapsulate_to`), derives the tunnel key
   via the existing `derive_tunnel_key`, and sends the resulting KEM
   ciphertext as a single length-prefixed, **deliberately unsealed**
   bootstrap frame (`erand_nats::tunnel::frame`) — a KEM ciphertext
   is safe to transmit in the clear; only decapsulation with the peer's
   secret key recovers the shared secret.
4. From that point on, **every** byte this connection sends/receives —
   including the server's `INFO` greeting and the client's `CONNECT` —
   is sealed/opened through `Tunnel`/`FrameReader` (new: `conn_write`/
   `conn_try_read_once` helpers in `transport.rs`, and new `tunnel`/
   `tunnel_read_buf` fields on `ConnState`).
5. `erand-nats-testkit::MockNatsServer::start_with_tunnel(addr, identity)`
   implements the same bootstrap as the *responder*, standing in for the
   Sentinel/cluster endpoint in tests — this required threading an
   `Option<Arc<Identity>>` through the mock server's accept loop and
   wrapping its writer-thread output/reader-loop input in the same
   `Tunnel`/`FrameReader` framing.

**Proof, not just claim:** two new tests assert the **raw bytes on the
wire** never contain plaintext NATS protocol tokens once tunneled — not
merely that the AEAD open/seal round-trips:

- `erand-nats-testkit::tests::tunnel_bootstrap_encrypts_wire_bytes_end_to_end`
  (native client + native mock server).
- `erand-nats-host::tests::integration::nats_connect_with_pqc_tunnel_encrypts_wire_end_to_end`
  (the **real, compiled** `.wasm` component as both publisher and
  subscriber, against the tunnel-requiring mock server) — also asserts
  `nats-health-check`'s new `pqc_tunnel_active` field is `true`.
- `erand-nats-host::tests::integration::nats_connect_fails_closed_when_tunnel_required_but_unconfigured`
  proves the fail-closed behavior in step 2 above.

**What is still not claimed:** a live, connection-preserving in-place
rekey sub-protocol. `Tunnel::seal` refuses to seal past
`REKEY_THRESHOLD_MESSAGES` (2^28) — surfaced via `nats-health-check`'s
new `pqc_tunnel_needs_rekey` field — but the *response* to that
condition today is "the connection can no longer send," not "the
connection transparently re-keys and continues." At 2^28 messages per
connection this is not reachable in any test or realistic near-term
deployment, but it is disclosed rather than silently assumed away. A
future increment would re-invoke the bootstrap (a fresh KEM exchange)
over the same or a new connection and swap in a new `Tunnel`.

**Status:** Implemented and proven end-to-end in this pass.

---

### IDR-ERN-9 — `TcpConn` field declaration order caused a "resource has children" trap on early drop

**Context:** Discovered while implementing IDR-ERN-8, not anticipated by
any reference document — a second, distinct instance of the general
"WASI resource lifetime is stricter than it looks" class of bug already
seen once in IDR-ERN-2.

**What happened:** `sock::TcpConn` originally declared its fields as
`_socket: TcpSocket, input: InputStream, output: OutputStream`. Rust
drops struct fields in declaration order, so `_socket` was dropped
*before* `input`/`output`. `input`/`output` are WASI resources created
from (and tracked by `wasmtime`'s resource table as children of)
`_socket`; `wasmtime` traps with `Caused by: resource has children` if a
resource is dropped while it still has live children. This had never
manifested before this pass because every prior test's successful `nats-
connect` path constructed `ConnState`/`TcpConn` and moved it into
`state.conn` in a single, uninterrupted sequence with no possibility of
an early return dropping a partially-constructed `ConnState` — IDR-ERN-8's
tunnel-bootstrap work restructured `nats-connect` to build `ConnState`
*before* the INFO-wait loop (needed so the INFO wait itself can go
through the tunnel), which is the first code path in this codebase where
a guest-side early `return Err(...)` can drop a live `TcpConn`.

**Decision:** Reordered `TcpConn`'s fields so `input`/`output` are
declared (and therefore dropped) **before** `_socket`. Documented
directly in the struct's doc comment so a future field addition doesn't
silently reintroduce the bug.

**Status:** Fixed and covered by the passing tunnel integration test
(which specifically exercises this drop path).

---

### IDR-ERN-10 — `erand-nats-testkit`'s bootstrap-frame read loop assumed a fixed iteration count ≈ a fixed wall-clock budget; not true on at least one platform

**Context:** Discovered while implementing/debugging IDR-ERN-8's
integration test — a platform-specific (observed on Windows)
`std::net`/socket-timeout quirk, not something any reference document
could have anticipated.

**What happened:** `read_tunnel_bootstrap_frame`'s original
implementation looped a **fixed number of times** (200, later 1200),
assuming each iteration would cost close to the configured
`set_read_timeout` (50ms) when no data was available, giving an implicit
~10–60s wall-clock budget. On the platform this was tested on, a
`TcpStream` accepted from a `TcpListener` that had `set_nonblocking(true)`
called on it came back effectively non-blocking regardless of the
subsequent `set_read_timeout` call — every `read()` returned `WouldBlock`
**instantly** rather than after actually waiting. The entire fixed
iteration budget was consumed in a small fraction of a second (observed:
the whole test — including a real WASM component connecting — finished
in ~1 second while the "10s"/"60s" budget's error message was still what
printed), long before the client (doing real PQC KEM work) could
possibly have written its bootstrap frame.

**Decision:** Rewrote the loop to use an explicit `std::time::Instant`-
based wall-clock deadline (30s) instead of an iteration count, with an
explicit `std::thread::sleep(10ms)` between retries (since the socket's
own timeout can no longer be trusted to provide the wait). This is
correct regardless of the underlying platform's `read()`/timeout
behavior.

**Status:** Fixed. This is specific to `erand-nats-testkit` (test-only
code) — the production `erand-nats` component's own timing (in
`transport.rs`, using `wasi:io/poll`'s genuine blocking `poll()` with an
explicit `monotonic-clock` timer pollable, see IDR-ERN-2) does not share
this class of bug, since it never relies on a socket-level timeout
setting being honored — it always uses an explicit timer pollable
alongside the data pollable in the same `poll()` call.

### IDR-ERN-11 — `verify-credential` takes trusted issuers as (node-id, key) pairs, not node-ids alone

**Decision:** the `erand-nats-bridge` WIT signature changed from
`verify-credential(credential-bytes, trusted-issuer-node-ids: list<string>)`
to `verify-credential(credential-bytes, trusted-issuers: list<tuple<string, list<u8>>>)`,
and the bridge implementation compares both halves.

**Why.** An `ErandNatsCredential` carries `issuer_sig_public_key`, and
verification step (a) checks the credential's signature against that key.
The credential is therefore self-certifying: anyone can construct one,
put their own public key in it, sign it with their own key, and set
`issuer_node_id` to a node they want to impersonate. Step (b), the
trusted-issuer check, is the only thing that stands between that and
acceptance.

`erand_nats::credential::verify_credential`'s `is_trusted_issuer`
callback has always received both the node id and the public key, and its
doc comment describes the check as closing the "self-issued credential
claiming arbitrary permissions" gap. The bridge's implementation of that
callback ignored the key, and the WIT signature made a correct
implementation impossible for any caller, since only ids crossed the
boundary. The result: `verify-credential` returned `ok(true)` for a
credential forged by anyone naming a trusted node as issuer, with
whatever permissions they chose.

This is recorded as a decision rather than a silent fix because it
changes an interface the architecture doc specifies. The `erend:nats`
package version is deliberately left at `0.2.0`: nothing has been
published under it, so there is no consumer to whom two different
`0.2.0` definitions could be served, and the alternative — bumping to
`0.3.0` before a first release — would imply a shipped `0.2.0` that never
existed.

Regression coverage sits at both levels:
`erand_nats::credential`'s
`trusted_issuer_check_must_bind_the_key_not_just_the_node_id` constructs
the forgery and asserts an id-only check accepts it while a bound check
rejects it, and the host integration test asserts the component itself
rejects a credential whose issuer node id matches a trusted entry but
whose key does not.

### IDR-ERN-12 — the component crate compiles to nothing on a host target

**Decision:** `bindings`, `bridge`, `sock`, `state`, `transport` and the
`export!` invocation in `crates/erand-nats/src/lib.rs` are all gated behind
`#[cfg(target_arch = "wasm32")]` (as of IDR-ERN-13, `all(target_arch =
"wasm32", feature = "component")`). `net_util` is pure string/RNG helpers
with no WIT bindings behind it, so it stays compiled everywhere and its
tests run on a host target too.

**Why.** The crate is a `cdylib` whose entire content is the
`erend:nats@0.2.0` exports. Building it for a host target emitted those
exports as native dynamic symbols, and their names contain `:` and `#`
(for example
`cabi_post_erend:nats/erand-nats-bridge@0.2.0#begin-tunnel-key-exchange`).
GNU `ld` and `lld` reject that while parsing the linker version script,
so `cargo build --workspace` failed on Linux while succeeding on Windows
MSVC, which links differently.

The consequence that mattered is not CI. `cargo publish` verifies a crate
by building it for the **host** target, so the crate could not have been
published from a Linux machine at all. It was found by CI on the first
run, having passed every local build on the author's machine — the same
"verify the shipped artifact, on the consumer's path" pattern the
packaged-crate-consumer CI job exists for.

The cost of the gate is that a host build proves nothing about this
crate, which is why the wasm32 build, its exports, its capability set,
and the packaged-crate consumer build are all separately asserted in CI.

### IDR-ERN-13 — merged into a single crate, mirroring `witan-gossip`'s structure

**Decision:** `erand-nats-core` is absorbed into `erand-nats` as ordinary
modules. There is one published crate, gated by a default-on `component`
feature: on by default it's the WASM component; with `default-features =
false` it's a plain native library exposing the pure-logic modules
(`config`, `credential`, `error`, `identity`, `protocol`, `revocation`,
`subjects`, `tunnel`). `erand-nats-testkit` and `erand-nats-host` both
depend on it that second way. The generated guest bindings in
`bindings.rs` also changed shape as part of this: the ~10,000-line file
`cargo component build` used to write and this crate committed to git is
replaced by a 20-line file that invokes the `wit-bindgen` crate's
`generate!` macro directly, at compile time, from `wit/` — so there's
nothing generated to regenerate, and nothing committed that can drift
from the WIT it's supposed to reflect.

**Why.** Ed asked for this crate to work like `witan-gossip`'s own single
`witan` crate, which uses exactly this pattern: one crate, a
default-on `component` feature gating the WASM Component Model export,
usable as a plain library with it off. Two real differences from `witan`
turned out to matter in getting there:

1. **`witan` never needs concrete Rust bindings for any `wasi:*`
   interface** — its host owns transport, so its own code only ever calls
   `std::time::SystemTime`/`getrandom`, which route through WASI
   internally without needing typed bindings the crate's own code calls
   directly. `erand-nats` owns the socket layer itself (`sock.rs` calls
   `wasi:sockets`/`wasi:io` directly, for the synchronous,
   persists-across-calls socket this component needs — see IDR-ERN-2), so
   its `wit_bindgen::generate!` invocation has to actually *resolve*
   `wasi:clocks`, `wasi:io`, `wasi:random`, and `wasi:sockets` as real WIT
   packages, not just link against whatever `std` already provides. Plain
   `wit-bindgen` doesn't auto-fetch these the way `cargo-component` did;
   they're now vendored under `wit/deps/{clocks,io,random,sockets}`,
   fetched directly from each upstream `WebAssembly/wasi-*` repo at its
   latest stable tag. Doing this surfaced a real, unrelated defect:
   `world.wit` and `Cargo.toml` had declared these packages at `@0.2.12`,
   a version that has never existed upstream (the real tags top out at
   `v0.2.8`). `cargo-component` silently tolerated this — it resolves
   against its own bundled snapshot regardless of the version string the
   WIT source declares — which is exactly how a made-up version number
   survived a functioning CI pipeline. Plain `wit-bindgen` does not
   tolerate it, which is how this surfaced: as a hard, immediate build
   failure rather than a silent one. Every reference is now corrected to
   the real `0.2.8`. See `docs/DEPENDENCY-REVIEW.md`.
2. **`generate_all` is required.** Several WASI packages share types
   across their own package boundaries (`wasi:sockets` and `wasi:clocks`
   both reach into `wasi:io/poll`'s `pollable` resource), and this crate
   needs concrete bindings for each of them directly, so there's no
   shared-bindings module to point a narrower `with:` mapping at instead.

**cargo-component is no longer a supported alternative build path for
this crate** (it was for `erand-nats-core`+`erand-nats` before this
pass, and still is for `witan-gossip`). Its own bundled WASI package
snapshot is versioned `0.2.12` — internal to cargo-component's tooling,
unrelated to the real upstream tags — which is incompatible with the
real `0.2.8` packages this crate now vendors and resolves against
directly. Carrying two different WASI version schemes to keep a
redundant build tool working, when the primary path already needs
nothing but `cargo` and `wasm32-wasip2`, wasn't worth it. The
`.github/workflows/ci.yml` `cargo-component` job, and the "how its output
differs" section it existed to keep honest, are both removed with it.

Verified before landing: `cargo test --workspace` (63 passing, unchanged),
`cargo build -p erand-nats --target wasm32-wasip2 --release` produces a
valid component exporting both interfaces with `wasi:filesystem` still
absent, `--no-default-features` on that same build genuinely drops the
export (not just "the build succeeds" — the artifact was inspected),
`cargo publish -p erand-nats --dry-run` passes standalone (it used to need
a sibling crate resolvable on crates.io first), and the packaged crate
builds for `wasm32-wasip2` outside the workspace with no
`[patch.crates-io]` needed at all, since there's no longer a sibling
crate to patch around.

---

## 3. Security Posture Notes (relative to `08-nats-gossip-security-architecture.md`)

- **PQC-first mandate honored within this component's scope:** all
  signing (`issue-credential`, `sign-auth-nonce`, revocation) uses
  ML-DSA-65 exclusively via `erand_nats::identity::Identity`. No
  Ed25519/NKey material is ever generated or accepted.
- **Fail-closed revocation (security doc §5.4):**
  `erand_nats::revocation::RevocationRegistry::check` returns `Err`
  (not `Ok(false)`) until `mark-revocation-synced` has been called at
  least once — an unsynced registry is never mistaken for "definitely not
  revoked". `verify-credential` propagates this as a hard rejection.
- **KDF domain separation (security doc §3.2.3):** by default the PQC AEAD tunnel
  derives its keys with SHAKE-256 under the label
  `AETHEL_SENTINEL_PQC_TUNNEL_SHAKE256_V3`, distinct from witan-gossip's session-id
  derivation label. The `hybrid` profile uses HKDF-SHA256 with its own labels. See the
  `erand_nats::tunnel` module.
- **Nonce/rekey discipline (security doc §3.2.3):**
  `erand_nats::tunnel::Tunnel` tracks a per-key message counter and
  refuses to seal further messages past `REKEY_THRESHOLD_MESSAGES` (2^28),
  well below the 2^32 ChaCha20-Poly1305 nonce-space limit.
- **Deny-by-default permissions (security doc §4.3):**
  `NatsPermissions::is_publish_allowed`/`is_subscribe_allowed` check
  `_deny` before `_allow`, and an unmatched subject is denied by default
  — enforced in `erand_nats::credential`, unit-tested.
- **PQC AEAD Tunnel Mode (architecture doc §5.3 Mode 2) is now wired into
  the live socket path** (this verification pass, IDR-ERN-8) — see §0.2
  above for the full design, disclosed simplification (pre-provisioned
  peer public key rather than a live Sentinel-mediated handshake), and
  the tests proving actual wire-byte encryption. `require_pqc_tunnel`
  is enforced fail-closed. The one remaining, disclosed gap relative to
  the architecture doc's full target state is live in-place rekey
  (IDR-ERN-8's "what is still not claimed").

---

## 4. What This Implementation Does Not Claim

- **JetStream/KV persistence** — stubbed per IDR-ERN-5, Phase 5 scope.
- **Live, connection-preserving PQC AEAD tunnel rekey** — the tunnel
  itself is wired into the live socket (IDR-ERN-8); rekey is
  detect-and-refuse, not detect-and-transparently-continue. See
  IDR-ERN-8's "what is still not claimed" note.
- **Cryptographic linkage to a `witan-gossip` node's identity** — see
  IDR-ERN-1; `witan-gossip` itself is completely untouched by this
  project (re-confirmed via clean `git status` in this verification
  pass), per the task's constraint. A non-invasive trust-delegation
  integration point (`trusted-issuers`) already exists and
  requires no further code.
- **A live, Sentinel-mediated 4-message PQC handshake establishing the
  tunnel peer's public key** — the tunnel bootstrap (IDR-ERN-8) uses a
  pre-provisioned peer public key (config-supplied), not a live handshake
  reusing `witan-gossip`'s `handshake.rs` (out of scope; would require
  depending on/duplicating `witan-gossip` internals).
- **NATS Auth Callout Service** — this component issues/verifies
  `ErendNatsCredential`s itself; it does not implement or replace a real
  `nats-server`'s Auth Callout mechanism (architecture doc §4.2/§5.2).
  `erand-nats-testkit`'s mock server implements a simplified
  connect-time auth-token check sufficient for this project's own tests.
- **Hostname resolution / IPv6** — see IDR-ERN-7.
- **NATS Gateway / clustering / supercluster topology** — out of scope
  for a single-runtime implementation; the client-side subject taxonomy
  and permission model are architecture-compatible with it.
- **A full three-runtime (`Blockchain` + `Gossip` + `NATS`) `RuntimeDispatcher`**
  — `erand-nats-host` demonstrates the Host Dispatcher pattern for this
  runtime in isolation only (gap analysis §6 Gap 8 — see §0's compliance
  table, "Partially Done").

---

## 5. Naming Note (Read This If "erend-nats" vs. "erand-nats" Looks Like a Typo)

The user-facing task description and the witan-gossip-docs source
documents consistently write the *prose* name as **"erend-nats"** (and
the WIT *package* is, correctly, `erend:nats@0.2.0` — matching
architecture doc §9.3 exactly). The **workspace directory, Rust crate
names, and Cargo package names in this project are "erand-nats"** (note
the `a`) — e.g. `d:/Github/0x307/__blockchains__/erand-nats`,
`erand-nats`, `erand-nats-host`.

**This is not a typo introduced by this implementation.** The workspace
directory and crate names were already established as "erand-nats"
before either implementation session began — this document records that
fact plainly so nobody mistakes the `erend`/`erand` distinction for an
error. The two spellings coexist by design in this codebase:

| Context | Spelling used | Why |
|---|---|---|
| WIT package (`erend:nats@0.2.0`) | `erend` | Matches architecture doc §9.3's authoritative WIT verbatim — this is the one place spelling fidelity to the source document matters for interoperability/tooling. |
| Rust crate/workspace names (`erand-nats*`) | `erand` | Pre-existing project naming, unrelated to and predating this implementation work. |
| NATS subject prefix (`erend.{network}...`) | `erend` | Matches architecture doc §6.1's subject taxonomy verbatim. |

If a future contributor wants to reconcile the two spellings, that is a
renaming exercise orthogonal to this document's scope — flagged here,
not silently "fixed" by guessing which one was "intended."

---

*See also:*
- [`BUILD.md`](BUILD.md) — build, test, and run instructions
- [`../README.md`](../README.md) — project overview and quick start
- [`crates.io/README.md`](crates.io/README.md) and the rest of the
  [`crates.io/`](crates.io/) documentation set — the extended pitch,
  architecture rationale, worked integration patterns, extension points,
  and honest comparison against `async-nats`/`nats.rs` and classical
  NATS auth, written for crates.io publication
