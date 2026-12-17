# Architecture: Why This Is a WASM Component With No Async Runtime

This document explains the design boundary between `erand-nats` (the NATS wire-protocol client +
PQC identity/credential engine) and the host process that loads and drives it, why the component
has *no* async executor of any kind, how it relates to a message-signing/gossip layer such as
`witan-gossip`, and an honest account of the risks and simplifications this design introduces —
because no architectural choice, especially one made under a hard "don't modify the sibling
project" constraint, is free.

---

## 1. The boundary

```
┌───────────────────────────────────────────────────────────────────────────┐
│                       HOST PROCESS (wasmtime, any embedder)               │
│                                                                           │
│  ┌────────────────────────────────────────────────────────────────────┐   │
│  │                erand-nats (wasm32-wasip2 WASM Component)           │   │
│  │                                                                    │   │
│  │   erand-nats-bridge         nats-transport                         │   │
│  │   (PQC identity, creds,     (CONNECT/PUB/SUB/request-reply,        │   │
│  │    revocation, subjects,     over wasi:sockets/tcp, PQC-tunnel-    │   │
│  │    tunnel key exchange)      wrapped by default)                   │   │
│  └────────────────────────────┬───────────────────────────────────────┘   │
│                                │ wasi:sockets/tcp, wasi:clocks,           │
│                                │ wasi:random (no wasi:filesystem)         │
└────────────────────────────────┼──────────────────────────────────────────┘
                                  ▼
                    ┌──────────────────────────┐
                    │  nats-server / cluster    │
                    └──────────────────────────┘
```

The component exports two WIT interfaces — `erand-nats-bridge` (identity/credential/subject/tunnel
operations) and `nats-transport` (the actual connect/publish/subscribe surface). The host is
responsible for instantiating the component with exactly the WASI capabilities it needs (network:
yes; filesystem: no — see [`docs/ARCHITECTURE.md`](../ARCHITECTURE.md) for the least-privilege
capability table this is built against) and for calling those exported functions. The component
never spawns a thread, never runs a background task, and returns control to the host after every
single exported call — there is no persistent "event loop" living inside the sandbox.

---

## 2. What `erand-nats` provides, alone

- **A NATS wire-protocol client**, hand-written against the subset of the protocol a validator node
  actually needs: `INFO`/`CONNECT`/`PUB`/`HPUB`/`SUB`/`UNSUB`/`PING`/`PONG`, plus a request-reply
  helper built on ephemeral `_INBOX.*` subjects. It does **not** implement a NATS server.
- **A PQC-native identity and credential system** replacing NKey/JWT entirely: `Identity` (ML-DSA-65
  + ML-KEM-768 keypairs), `ErandNatsCredential` (the JWT-equivalent, ML-DSA-65-signed,
  carrying scoped `NatsPermissions`), and a fail-closed `RevocationRegistry`.
- **A deny-by-default permission model** (`NatsPermissions::is_publish_allowed`/
  `is_subscribe_allowed`) — an unmatched subject is denied, and an explicit `_deny` entry always
  wins over a matching `_allow` entry, even if that precedence isn't stated by the pattern itself.
- **An optional (default-on) PQC AEAD wire tunnel** — every byte after a one-time, in-band KEM-based
  bootstrap is ChaCha20-Poly1305-sealed and length-framed, independent of whatever the outer
  transport's TLS/QUIC layer negotiates.
- **A subject taxonomy** mapping a small `PayloadType` discriminant (`Transaction`,
  `BlockProposal`, `FinalityVote`, `StateSync`, `PeerDiscovery`) to concrete NATS subjects, plus
  role-based default subscription patterns (full validator / light client / archive / sentinel).

Every one of these is deliberately synchronous and blocking from the WASM guest's point of view:
`nats-connect` blocks (with a bounded timeout) until the server's `INFO` greeting arrives or the
attempt fails; `nats-publish` writes then opportunistically drains any already-buffered inbound
bytes; `nats-poll` is the one genuinely non-blocking operation, by design, since a caller polling in
a loop should never be made to wait longer than a short, bounded slice.

---

## 3. Why no async runtime inside the sandbox?

This is the single most consequential architecture decision in this crate, and it was **not** the
first approach tried.

### 3.1 The `async-nats`/`tokio` problem

The obvious starting point — reuse the mature, well-tested `async-nats` crate — does not work inside
a `wasm32-wasip2` component today: `async-nats`'s `tokio` dependency does not compile cleanly to
that target. This is a known, industry-wide gap (WASI's async I/O story is still maturing), not a
bug in either project.

### 3.2 The first fix that *looked* right, and wasn't

The next approach tried was [`wstd`](https://crates.io/crates/wstd), a WASI-0.2-native async
standard library. It compiles, and a single request/response exchange inside one `wstd::runtime::
block_on` call works correctly. It **traps** the moment a persistent connection object — opened in
one exported WIT function call — is read from again in a **later, separate** exported call, which
is exactly the normal usage pattern for a NATS client (connect once, publish/subscribe/poll many
times after). The root cause: `wstd`'s async I/O streams lazily register their WASI `pollable`
against whichever `Reactor` is current the first time they're polled, and every `block_on` call
constructs a brand-new `Reactor` with an empty pollable table — so a stream's registration from one
`block_on` is meaningless (and fatal to look up) in the next. See
[`docs/ARCHITECTURE.md` "IDR-ERN-2"](../ARCHITECTURE.md) for the full write-up, including the exact
trap message.

### 3.3 The actual fix: no executor at all

`wasi:io/poll`'s `pollable.block()` and the top-level `poll()` function, plus `wasi:io/streams`'
`blocking-write-and-flush`, are already synchronous, host-blocking primitives by design. A
component that wants a connection object to survive across many separate exported calls needs
exactly this: plain WASI resource handles with no reactor-affine or executor-affine state, safe to
hold in a `std::sync::Mutex`-guarded global for as long as the component instance lives. `erand-nats`
depends on **no async runtime whatsoever** — every wait (connect, INFO greeting, request-reply
timeout) is implemented as an explicit `wasi:clocks/monotonic-clock` timer pollable raced against
the data pollable in a single `poll()` call, with a caller-visible bounded timeout.

This turned out to be a better fit for the Component Model's synchronous-call-boundary design than
an async executor would have been in the first place — not merely a workaround.

---

## 4. What a host must provide

- **Instantiation with the right WASI capabilities.** Network (`wasi:sockets/tcp`) — yes. Clocks and
  random — yes (nonce generation, ephemeral connection-attempt timing). Filesystem — **no**, by
  design: this component has no legitimate reason to touch a filesystem, and a host that grants it
  one anyway has widened the sandbox's blast radius for no benefit.
- **The literal `host:port` of a running NATS server or cluster leaf endpoint.** WASI 0.2's
  networking world used by this component does not import a DNS-resolution interface — see
  [`docs/ARCHITECTURE.md` "IDR-ERN-7"](../ARCHITECTURE.md) — so hostnames must be resolved by the
  host before being handed to `nats-connect`.
- **A pre-provisioned tunnel peer public key**, if the PQC AEAD Tunnel Mode is required (the
  default). See §6 below and [`docs/ARCHITECTURE.md` "IDR-ERN-8"](../ARCHITECTURE.md) for exactly
  why this is a config-supplied value rather than a live handshake.
- **Driving the exported WIT functions in the right order** — `erand-nats-bridge::init` before
  anything else, then credential issuance, then `nats-transport::nats-connect`. The component itself
  enforces the "not initialized" precondition where it matters (e.g. attempting a KEM operation
  before `init` returns a clear error, not a panic), but it does not stop a host from, say, calling
  `nats-publish` before `nats-connect` — that returns `nats-error::not-connected`, a normal error
  value, not a trap.

---

## 5. Relationship to a message-signing / gossip layer (e.g. `witan-gossip`)

`erand-nats` deliberately does **not** sign or verify individual message payloads the way a gossip
protocol engine does — that is a different, complementary trust boundary:

```
Blockchain Runtime ──publish──► Gossip Runtime (signs GossipEnvelope, ML-DSA-65)
                                        │
                                        ▼ envelope bytes
                                 NATS Runtime (erand-nats) — nats-publish(subject, envelope_bytes)
                                        │
                                   NATS server/cluster
                                        │
                                 NATS Runtime (erand-nats) — nats-poll → envelope bytes
                                        │
                                        ▼
                                 Gossip Runtime (verifies GossipEnvelope)
                                        │
                                        ▼
Blockchain Runtime ◄──deliver── verified payload
```

`erand-nats` is the "how do these bytes get from validator A to validator B" layer; a gossip/
message-signing layer like `witan-gossip` is the "can I trust what's inside these bytes" layer. A
compromised or buggy NATS cluster node can drop, delay, or duplicate messages, but **cannot forge** a
validly-signed envelope it never actually received from the real sender — that property comes
entirely from the message-signing layer, independent of whatever NATS hops the bytes took. See
`witan-gossip`'s own `architecture.md` for
the symmetric view of this boundary from the other side.

### 5.1 Why `erand-nats` uses its own, decoupled PQC identity

The strictest reading of "pair these two projects" would have `erand-nats`'s credential-signing key
be the *literal same* ML-DSA-65 key as a `witan-gossip` node's identity. This crate deliberately does
**not** do that, because the projects are developed and versioned independently, and merging their
signing keys would require either crate to export a raw signing-oracle capability across a WIT
boundary it doesn't otherwise need — a bigger, riskier surface than the problem justifies.

Instead, `erand-nats` generates and owns its own ML-DSA-65 + ML-KEM-768 identity, and provides a
**non-invasive trust-delegation hook**: `verify-credential`'s `trusted-issuers` parameter, which
pairs each trusted node id with that issuer's ML-DSA-65 public key.
A host that wants governance-level trust between a `witan-gossip` node's identity and an
`erand-nats` credential can pass that gossip node's public `node_id` into this parameter — achieving
delegated trust *without* cryptographically merging the two keys, and without any code change to
either crate. See [`docs/ARCHITECTURE.md` "IDR-ERN-1"](../ARCHITECTURE.md) for the full rationale
and the future extension point this design already anticipates.

---

## 6. The PQC AEAD Tunnel: what it is, and its one disclosed simplification

Independent of whatever your outer transport's TLS/QUIC layer negotiates, `erand-nats` can (and by
default *must*) wrap **100% of the NATS wire byte stream** in ChaCha20-Poly1305, keyed by an
ML-KEM-768 exchange:

1. The connecting node encapsulates to a **pre-provisioned** peer public key (config field
   `tunnel_peer_kem_public_key_json`) and sends the KEM ciphertext in an unsealed `VST3` bootstrap
   frame. A KEM ciphertext is safe to send in the clear; only decapsulation with the peer's secret key
   recovers the shared secret. If `tunnel_sentinel_sig_public_key_hex` is also set, the node first
   asks the peer for a signed single-use key offer, verifies it against the pin, and encapsulates to
   that key instead.
2. From that point on, **every** byte — including the server's own `INFO` greeting — is
   sealed/opened through the resulting tunnel key. Nothing about the plaintext NATS protocol is
   ever visible on the wire once the tunnel is active.
3. The tunnel tracks a per-key message counter and refuses to seal further traffic once a
   conservative rekey threshold is reached, rather than silently reusing key material past a safe
   usage bound.

**The one disclosed simplification:** a fully faithful implementation of the underlying reference
architecture would have this peer public key obtained via a *live*, mutually-authenticated PQC
handshake against a dedicated "Sentinel" endpoint, reusing the same handshake protocol a paired
gossip layer already implements. Reusing that protocol here would mean depending on or
re-implementing that project's internals — both explicitly out of scope for this crate. Instead, the
peer's public key is a **pre-provisioned, config-supplied trust input**, exactly like the NATS
cluster URL itself already is. A production deployment is expected to source this value from the
same bootstrap/registry mechanism (an operator-maintained peer registry) that already supplies
cluster URLs — this is a legitimate interim design, not a silently-assumed-away gap; see
[`docs/ARCHITECTURE.md` "IDR-ERN-8"](../ARCHITECTURE.md) for the full disclosure.

---

## 7. Challenges and risks of this design

| Risk | Why it happens | What to do about it |
|---|---|---|
| **No hostname resolution** | WASI 0.2's networking world imported by this component has no DNS-resolution interface | Resolve hostnames to literal IPv4 addresses on the host side before calling `nats-connect` |
| **The tunnel's peer public key is config-supplied, not live-handshaked** | Reusing a sibling project's live handshake protocol was out of scope (§6 above) | Source the peer key from the same operator-maintained registry that already supplies cluster URLs; treat it with the same trust care as any other bootstrap secret |
| **No live, in-place tunnel rekey** | `Tunnel::seal` refuses to continue past its message-count threshold rather than transparently renegotiating | At the connection volumes this threshold represents (2^28 messages per connection), this is not reachable in realistic deployments today; a future connection-preserving rekey sub-protocol is a disclosed, tracked increment, not a silent gap |
| **JetStream/KV are signature-complete but body-stubbed** | Durable persistence was explicitly scoped to a later phase | The WIT surface will not need to change when JetStream lands — only the function bodies will |
| **The host must not silently skip the network capability check** | A misconfigured `wasmtime` embedder could grant `wasi:filesystem` it doesn't need | Follow the least-privilege capability table in [`docs/ARCHITECTURE.md`](../ARCHITECTURE.md) exactly — network yes, filesystem no |
| **Independent identity from a paired gossip layer** | Deliberate decoupling (§5.1) | Use `trusted-issuers` for governance-level delegation rather than assuming key identity |

The short version: `erand-nats` guarantees that **if you configured the tunnel, every wire byte is
opaque to anyone without the derived key, and every credential it accepts or issues is ML-DSA-65
signed with no classical fallback**. It cannot guarantee that a host correctly resolved a hostname
it was never given the tooling to resolve itself, or that an operator correctly provisioned the
tunnel peer's public key out of band — those remain, deliberately, host responsibilities.

See [`integration-guide.md`](integration-guide.md) for worked examples of wiring all of this up.
