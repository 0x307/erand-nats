//! `key_epoch` semantics (WP5 decision, spec §17.2).
//!
//! # Decision: `Credential::key_epoch` names the **subject's** key epoch
//!
//! `erand_nats::issue_credential` writes the *issuer's* `key_epoch` into the credential (the
//! issuer identity's own label). That value is useless for rotation: nothing downstream can use
//! it to tell which of a node's keys the credential is bound to, and it changes only when the
//! *governance* key rotates. The architecture says the opposite (doc 08 §4.2 step d: "`key_epoch`
//! matches the **subject's** currently-registered epoch … rejects credentials bound to a
//! rotated-out key"; §5.3: "increment `key_epoch`, re-issue credential"), and everything in this
//! workspace already behaves that way:
//!
//! * `aethel-secure-gossip`: `SecureFrame::key_epoch` is the publishing node's epoch and the
//!   registry requires `credential.key_epoch == frame.key_epoch`;
//! * `aethel-nats-acl`: the registry's 300 s rotation grace is measured between two epochs *of the
//!   same subject*; `issue_credential_with_epoch` is the production issuance path;
//! * `nats-auth-callout`: only audits the epoch (never interprets it as the issuer's).
//!
//! The issuer's epoch is *not* carried in credentials: the issuer is identified by
//! `(issuer_node_id, issuer_sig_public_key)` (key-bound trust, WP3) and issuer-key rotation is a
//! change of the trusted-issuer set ([`crate::acl::registry::CredentialRegistry::set_trusted_issuers`]).
//! `issue_credential` (issuer epoch) is kept **only** as the byte-identical erand-nats golden
//! path; production code uses `issue_credential_with_epoch`.
//!
//! # Epoch labels
//!
//! Labels are opaque strings, but rotation needs an order. A label is `prefix ‖ decimal`
//! (`"e1"`, `"7"`, `"validator-3"`); [`next`] increments the trailing number (a label without one
//! gets `-1` appended) and [`compare`] orders two labels with the *same prefix* numerically.
//! Labels that are not comparable fall back to the credential `issued_at_ms` order in the
//! registry.

use core::cmp::Ordering;

/// Split `label` into `(prefix, trailing number)`. Numbers longer than 18 digits are not numeric.
pub fn split(label: &str) -> (&str, Option<u64>) {
    let digits = label.bytes().rev().take_while(u8::is_ascii_digit).count();
    if digits == 0 || digits > 18 {
        return (label, None);
    }
    let (prefix, num) = label.split_at(label.len() - digits);
    (prefix, num.parse().ok())
}

/// The successor label of `epoch` (`"e1"` → `"e2"`, `"7"` → `"8"`, `"x"` → `"x-1"`).
pub fn next(epoch: &str) -> String {
    match split(epoch) {
        (prefix, Some(n)) if n < u64::MAX / 2 => format!("{prefix}{}", n + 1),
        _ => format!("{epoch}-1"),
    }
}

/// Order two labels; `None` if they are not comparable (different prefix or not numeric).
pub fn compare(a: &str, b: &str) -> Option<Ordering> {
    match (split(a), split(b)) {
        ((pa, Some(na)), (pb, Some(nb))) if pa == pb => Some(na.cmp(&nb)),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn successor_and_order() {
        assert_eq!(next("e1"), "e2");
        assert_eq!(next("e9"), "e10");
        assert_eq!(next("7"), "8");
        assert_eq!(next("validator-3"), "validator-4");
        assert_eq!(next("ephemeral-runtime"), "ephemeral-runtime-1");
        assert_eq!(compare("e2", "e10"), Some(Ordering::Less));
        assert_eq!(compare("e2", "e2"), Some(Ordering::Equal));
        assert_eq!(compare("e2", "f1"), None);
        assert_eq!(compare("alpha", "beta"), None);
        // overlong numbers are opaque
        assert_eq!(
            split("e1234567890123456789012"),
            ("e1234567890123456789012", None)
        );
    }
}
