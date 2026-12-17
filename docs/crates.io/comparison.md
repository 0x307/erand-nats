# How `erand-nats` Compares

This page is an honest look at the landscape. If you're evaluating how to connect a blockchain
validator (or any PQC-sensitive service) to NATS, here is where the existing tools stand — and
where the gap is that `erand-nats` fills.

---

## The short version

There is currently no other **free, WASM-sandboxed NATS client with post-quantum transport
identity and an optional full-wire AEAD tunnel**. The closest alternatives fall into three buckets:
mature, production-grade NATS clients with **no PQC story at all**; PQC primitives with **no NATS
protocol implementation wrapped around them**; or hand-rolled sockets code with **no WASM Component
Model sandboxing and no credential system at all**. `erand-nats` is built at the intersection of
all three.

---

## Feature comparison

| Capability | `erand-nats` | `async-nats`/`nats.rs` | `nats.go` | Raw TCP + hand-rolled framing |
|---|---|---|---|---|
| Post-quantum transport identity (ML-KEM-768 + ML-DSA-65) | ✅ Built in, mandatory | ❌ Classical NKey (Ed25519) only | ❌ Classical NKey (Ed25519) only | ❌ None (you build your own) |
| Classical NKey/JWT auth | ❌ Never (by design) | ✅ Native | ✅ Native | ❌ N/A |
| Full-wire AEAD tunnel independent of TLS | ✅ ChaCha20-Poly1305, PQC-KEM-keyed | ❌ TLS only | ❌ TLS only | ❌ Whatever you build |
| WASM Component Model sandboxing | ✅ `wasm32-wasip2`, no filesystem capability | ❌ Native binary only | ❌ Native binary only | ❌ Native binary only |
| No `tokio`/async runtime dependency | ✅ Purely synchronous WASI I/O | ❌ Requires `tokio` | ❌ Requires a Go runtime goroutine model | ⚠️ Depends what you build |
| JetStream support | ⚠️ WIT-complete, body-stubbed (Phase 5) | ✅ Full, mature | ✅ Full, mature | ❌ None |
| Production maturity / battle-testing | New | ✅ Widely deployed | ✅ Widely deployed | N/A |
| License | Apache-2.0 OR MIT | Apache-2.0 | Apache-2.0 | N/A |
| Core dependency footprint (inside the sandbox) | Small (codec + PQC crates only) | Large (`tokio`, TLS stack, etc.) | Moderate (Go stdlib + NATS internals) | Minimal, but zero security properties out of the box |

---

## Where each alternative is genuinely strong

- **`async-nats`/`nats.rs`** is the mature, production-proven, feature-complete Rust NATS client —
  full JetStream support, connection pooling, reconnect logic, and years of real-world hardening. If
  you don't need PQC transport identity and you're not running inside a WASM sandbox, it is the
  better-tested choice today, full stop.
- **`nats.go`** is the reference client for the Go ecosystem, equally mature, and the client most
  NATS server operators are most familiar with operationally.
- **Raw TCP + hand-rolled framing** gives you total control and zero dependency overhead — the
  right choice if your protocol needs are so specialized that even a client library gets in your
  way. It gives you nothing for free, including nothing resembling `erand-nats`'s credential model.

None of these are "bad" — they solve real problems well, most of them at a scale and maturity level
`erand-nats` does not yet claim to match. They simply target a **different threat model**: none of
them assume "this traffic must remain confidential even after a future quantum computer exists,"
and none of them are designed to run inside a capability-sandboxed WASM Component.

---

## The differentiator, stated plainly

Every mainstream NATS client trusts the operating system process boundary and classical Ed25519
NKeys as its security model. `erand-nats` trusts **neither**: it runs inside a `wasmtime` sandbox
with an explicit, minimal capability grant (network only, no filesystem), and its entire identity/
credential/authorization chain is rooted in FIPS 203/204 post-quantum primitives with zero classical
fallback. Combine that with an optional but default-on AEAD tunnel that is cryptographically
independent of whatever the outer transport's TLS negotiates, and you get a transport-identity
story that survives a scenario none of the classical alternatives are designed to survive: an
adversary who recorded your traffic years ago and only now has a quantum computer.

- **PQC as the default, not an add-on** — there is no classical-only code path to accidentally leave
  enabled in production.
- **A WASM Component Model client** — the same audited binary embeds in any `wasmtime`-compatible
  host, in any host language, with a WASI capability grant the host controls explicitly.
- **No async runtime inside the sandbox** — a smaller, more auditable dependency surface for the
  code that touches your keys and your socket.

That combination — a sandboxed, quantum-resistant NATS client with an optional full-wire AEAD
tunnel — does not currently have a like-for-like free competitor.

---

## When you might *not* want `erand-nats` (yet)

In the interest of an honest comparison:

- If you need JetStream **today** and don't need PQC or WASM sandboxing, `async-nats`/`nats.rs` or
  `nats.go` are the mature, battle-tested choice — `erand-nats`'s JetStream surface is
  signature-complete but not yet implemented (Phase 5).
- If your deployment's threat model genuinely doesn't include harvest-now-decrypt-later risk (e.g.,
  short-lived, non-sensitive internal traffic), the operational simplicity of classical NKey/JWT
  auth with a mature client may be the pragmatic choice.
- If you need hostname-based cluster discovery today, note that this crate's WASI networking world
  does not import a DNS-resolution interface — you'll need to resolve hostnames on the host side
  first (see [`architecture.md`](architecture.md)).
- If you're not already comfortable operating a `wasmtime`-based host, the WASM Component Model
  embedding model is a real, non-trivial adoption cost relative to a plain native client library.

See [`roadmap.md`](roadmap.md) for where these gaps are headed next.
