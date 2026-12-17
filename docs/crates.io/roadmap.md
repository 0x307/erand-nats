# Roadmap

`erand-nats` ships today as a focused, sandboxed core: a from-scratch NATS wire-protocol client
running inside a `wasm32-wasip2` WASM Component, PQC-native identity/credential/revocation replacing
NKey/JWT entirely, and a default-on ChaCha20-Poly1305 AEAD tunnel wrapping 100% of the wire bytes,
independent of whatever the outer transport's TLS negotiates. Here is where it's headed next — the
obvious, high-value directions that follow naturally from that foundation.

None of this is a promise of dates; it's a statement of direction, so integrators can plan around
where the crate is going.

---

## Near-term

- **JetStream and KV — real implementations.** The WIT signatures for `jetstream-create-stream`,
  `jetstream-create-consumer`, `jetstream-pull`, `jetstream-ack`, `jetstream-checkpoint`, `kv-get`,
  and `kv-put` are already authoritative and stable; only the bodies (currently
  `nats-error::not-implemented`) need real logic. This is the single most-requested capability gap
  and the natural next increment.
- **A live, connection-preserving PQC tunnel rekey.** Today, `Tunnel::seal` correctly *refuses* to
  continue past its message-count threshold rather than reusing key material unsafely — but the
  response is "the connection can no longer send," not "the connection transparently re-keys and
  continues." A rekey sub-protocol that re-invokes the bootstrap over the live connection (rather
  than requiring a fresh `nats-connect`) closes this gap.
- **Hostname resolution.** WASI 0.2's `wasi:sockets/ip-name-lookup` interface exists but is not
  currently imported by this component's world — adding it is a deliberate, security-relevant
  capability grant (see the least-privilege table in
  [`docs/ARCHITECTURE.md`](../ARCHITECTURE.md)), not something to add implicitly.
- **A real NATS Auth Callout Service integration.** `erand-nats` today issues/verifies its own
  `ErandNatsCredential`s; wiring this crate's `verify-credential` into a real `nats-server`'s
  `$SYS.REQ.USER.AUTH` Auth Callout mechanism (rather than only the credential-verification logic in
  isolation) would let it gate real, unmodified `nats-server` deployments.
- **Conformance test vectors against a real `nats-server`.** Currently, all integration tests run
  against `erand-nats-testkit`'s mock server. A published set of tests against an actual
  `nats-server` binary (with Auth Callout configured) would validate the wire codec's fidelity to
  real-world NATS server behavior beyond what the mock server's simplified implementation checks.

---

## Medium-term

- **IPv6 support.** The current world only imports `wasi:sockets/tcp` for IPv4; IPv6 support is a
  natural, low-risk extension once there's integrator demand.
- **A published, worked example pairing this crate with `witan-gossip`** end-to-end — the "three
  runtime" architecture (Blockchain + Gossip + NATS) described in
  [`architecture.md`](architecture.md), with a real `RuntimeDispatcher` wiring all three together,
  rather than each runtime's own test suite demonstrating its half of the boundary in isolation.
- **NATS Gateway / clustering topology support**, including the PQC AEAD tunnel extended across
  Gateway links — today's implementation is scoped to a single leaf-to-cluster connection.
- **Observability exporters.** Prometheus/OpenTelemetry adapters that turn `nats-health-check`'s
  JSON output (connection state, subscription count, tunnel status, rekey-needed flag) into metrics
  your existing dashboards already understand.
- **Third-party security audit.** A published, independent audit report of the PQC AEAD tunnel
  design and the credential/revocation system, plus a continuous fuzzing corpus for the NATS wire
  codec's inbound parsing (the highest-value fuzz target, since it processes attacker-controlled
  bytes from the network by definition).

---

## Longer-term direction

- **A tighter, opt-in cryptographic linkage to a paired gossip layer's identity.** Today,
  `trusted-issuers` provides non-invasive governance-level trust delegation (see
  [`architecture.md` §5.1](architecture.md#51-why-erand-nats-uses-its-own-decoupled-pqc-identity)).
  A future, explicitly opt-in `adopt-external-identity`-style function — letting this component's
  credential-signing key be *issued by* rather than merely *trust* an externally-held key — remains
  a legitimate longer-term direction, contingent on a corresponding, carefully-scoped WIT addition
  on the paired project's side.
- **Component registry publishing.** Making the compiled component discoverable through emerging
  WASM Component Model registries, so hosts can pull a versioned, signed binary instead of building
  from source.

---

## Why this roadmap, and not something else

Every item above extends the *edges* of the system — persistence, observability, packaging,
protocol-fidelity conformance testing, and carefully-scoped new capability grants — without growing
the audited sandbox core's fundamental trust model. That's a deliberate choice: the value of a
small, capability-sandboxed trust boundary with zero classical-crypto fallback compounds over time,
and the fastest way to lose it is to keep adding "just one more feature" directly into the component
that holds PQC key material. The roadmap grows what surrounds the core; it does not grow the core's
trust assumptions.

If there's a direction you need that isn't listed here, open an issue against this repository —
integrator feedback is the main input to how this list gets reordered.
