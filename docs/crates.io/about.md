# erand-nats (naming)

"Erend" — in the Witan-Gossip project's own naming convention, the council's *messenger*: the role
that physically carries word between members of the Witan, so that what is decided can actually
reach everyone. A council that convenes but cannot get its word out is powerless; `erend:nats` is
that messenger, rebuilt on wire protocols and key exchanges the Witan itself never has to touch
directly. Free.

## Why two spellings coexist in this codebase

You will see **both** "erend" and "erand" in this project, and that is deliberate, not a typo:

- The **WIT package** is `erend:nats@0.2.0` — this spelling is authoritative, taken verbatim from
  the architecture reference document this crate implements against, and matches the NATS subject
  prefix (`erend.{network}...`) used throughout the wire protocol and the sibling `witan-gossip`
  project's own documentation.
- The **Rust crate names and workspace directory** use "erand-nats" (`erand-nats`,
  `erand-nats-host`, ...) — this was the project's pre-existing name at the Cargo/crates.io level,
  established independently of the WIT package's naming and kept as-is rather than renamed to match,
  to avoid an unnecessary breaking change to published crate names.

If you're integrating this crate and typing `erend:nats` where you expected `erand-nats` (or vice
versa), you haven't made a mistake — check which context you're in: **Cargo/crates.io → "erand"**,
**WIT package/NATS subjects → "erend"**. See
[`docs/ARCHITECTURE.md` §5](../ARCHITECTURE.md#5-naming-note-read-this-if-erend-nats-vs-erand-nats-looks-like-a-typo)
for the full, itemized breakdown.

---

See also:

- [`README.md`](README.md) — the pitch, the layering model, quick start
- [`architecture.md`](architecture.md) — why the WASM-sandboxed, no-async-runtime design, and the boundary with a gossip/message-signing layer
- [`integration-guide.md`](integration-guide.md) — worked integration patterns
- [`extending-customizing.md`](extending-customizing.md) — extension points
- [`comparison.md`](comparison.md) — how this compares to `async-nats`/`nats.rs` and classical NATS auth
- [`roadmap.md`](roadmap.md) — what's coming next
