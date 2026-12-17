//! WP-P1a (doc 10 §4.1 / §4.3, decision Q-2 = **split**): the two governance signer roles and
//! the single, strict **trust-anchor file** loader every binary uses.
//!
//! | role | signs | verified by |
//! |---|---|---|
//! | [`SignerRole::CredentialIssuer`] | credentials; `REGISTRY` / `ANNOUNCE` / `PINS` KV records | registry (register / archive / connect / admission), KvSync |
//! | [`SignerRole::RevocationSigner`] | revocation lists; `REVOCATION` KV records | registry (`apply_revocation_*`), KvSync, refresher |
//!
//! The always-online revocation refresher holds **only** the revocation-signer key, so a
//! compromise of that host can extend / add revocations but can never mint a credential.
//!
//! # Anchor file (`*.pub.json`)
//! ```json
//! { "role": "credential_issuer", "node_id": "gov", "key_epoch": "gov-e1", "sig_public_key_hex": "…" }
//! ```
//! * `role` is **mandatory** and must equal the slot being loaded ([`load_anchor`]): swapping the
//!   issuer and revocation-signer files is a hard error, never a silent trust change;
//! * unknown fields are rejected; `sig_public_key_hex` must decode to exactly one ML-DSA-65
//!   public key (1952 bytes); `node_id` 1..=256 bytes without control characters; the optional
//!   `key_epoch` 1..=128 bytes without control characters.
//!
//! # Trust-set invariant ([`validate_trust_sets`])
//! Both sets must be non-empty and **disjoint by key and by node id**, so no single key (or
//! identity) is ever accepted in both roles even if an operator misconfigures the anchors.
//!
//! # Multiple anchors per role and overlap windows (WP-P1b C-13, doc 10 §4.5)
//! A role may trust up to [`MAX_ANCHORS_PER_ROLE`] anchors at once (`issuer_files = […]`,
//! `revocation_signer_files = […]`, `public_key_files = […]`). Each anchor file may carry an
//! optional validity window `valid_from_ms` / `valid_until_ms` (`from ≤ now < until`):
//!
//! * **rotation** = publish the new anchor (a distinct key **and** node id) to every verifier,
//!   keeping the old one → *dual-trust window* → switch the signer → give the old anchor a
//!   `valid_until_ms` (or remove it);
//! * [`active_trusted`] returns only the anchors active *now* and fails closed when none is;
//! * the sets of the two roles stay disjoint ([`validate_trust_sets`]) over **all** loaded
//!   anchors, active or not, so a retired issuer key can never be re-introduced as a
//!   revocation signer through a window.
//!
//! Windows are evaluated at load time **and** again by the long-running consumers
//! (`aethel-node` re-evaluates on every feed tick), so an anchor expires without a restart.

use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::acl::credential::{TrustedIssuer, MAX_EPOCH_BYTES, MAX_ID_BYTES, SIG_PK_LEN};

/// Largest accepted anchor file.
pub const MAX_ANCHOR_FILE_BYTES: usize = 16 * 1024;
/// Most anchors one role may trust at the same time (current + next + a retiring one + spare).
pub const MAX_ANCHORS_PER_ROLE: usize = 8;

/// Which governance role a key holds.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SignerRole {
    /// Signs credentials and the `REGISTRY` / `ANNOUNCE` / `PINS` KV records.
    CredentialIssuer,
    /// Signs revocation lists and the `REVOCATION` KV record.
    RevocationSigner,
}

impl SignerRole {
    /// The `role` value of an anchor file.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::CredentialIssuer => "credential_issuer",
            Self::RevocationSigner => "revocation_signer",
        }
    }
}

impl std::fmt::Display for SignerRole {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

/// A loaded, validated anchor.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Anchor {
    pub role: SignerRole,
    /// Node id **and** key (key-bound trust).
    pub issuer: TrustedIssuer,
    /// Key epoch label of the signer, if the file carries one (signers need it).
    pub key_epoch: Option<String>,
    /// First millisecond (Unix epoch) at which the anchor is trusted; `None` = always.
    pub valid_from_ms: Option<u64>,
    /// First millisecond at which the anchor is **no longer** trusted; `None` = never expires.
    pub valid_until_ms: Option<u64>,
}

impl Anchor {
    /// `valid_from_ms ≤ now_ms < valid_until_ms` (a missing bound is open).
    pub fn is_active(&self, now_ms: u64) -> bool {
        self.valid_from_ms.is_none_or(|f| now_ms >= f)
            && self.valid_until_ms.is_none_or(|u| now_ms < u)
    }
}

/// Why an anchor file was refused.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AnchorError {
    TooLarge,
    /// Not the strict JSON schema (missing `role`, unknown field, wrong type, …).
    Malformed(String),
    /// The file holds the other role's anchor.
    RoleMismatch {
        expected: SignerRole,
        found: SignerRole,
    },
    BadPublicKey,
    BadNodeId,
    BadKeyEpoch,
    /// `valid_from_ms >= valid_until_ms`: the window is empty.
    BadWindow,
}

impl std::fmt::Display for AnchorError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::TooLarge => write!(f, "anchor file larger than {MAX_ANCHOR_FILE_BYTES} bytes"),
            Self::Malformed(e) => write!(f, "malformed anchor file: {e}"),
            Self::RoleMismatch { expected, found } => write!(
                f,
                "anchor role is `{found}` but this slot requires `{expected}` (the issuer and revocation-signer anchors must not be swapped)"
            ),
            Self::BadPublicKey => write!(
                f,
                "sig_public_key_hex must be exactly one {SIG_PK_LEN}-byte ML-DSA-65 public key"
            ),
            Self::BadNodeId => write!(f, "node_id must be 1..={MAX_ID_BYTES} bytes without control characters"),
            Self::BadKeyEpoch => write!(f, "key_epoch must be 1..={MAX_EPOCH_BYTES} bytes without control characters"),
            Self::BadWindow => f.write_str("valid_from_ms must be smaller than valid_until_ms"),
        }
    }
}

impl std::error::Error for AnchorError {}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct AnchorFile {
    role: SignerRole,
    node_id: String,
    #[serde(default)]
    key_epoch: Option<String>,
    sig_public_key_hex: String,
    #[serde(default)]
    valid_from_ms: Option<u64>,
    #[serde(default)]
    valid_until_ms: Option<u64>,
}

fn label_ok(s: &str, max: usize) -> bool {
    !s.is_empty() && s.len() <= max && !s.chars().any(char::is_control)
}

/// Parse and validate an anchor file that must hold the `expected` role.
pub fn load_anchor(bytes: &[u8], expected: SignerRole) -> Result<Anchor, AnchorError> {
    if bytes.len() > MAX_ANCHOR_FILE_BYTES {
        return Err(AnchorError::TooLarge);
    }
    let f: AnchorFile =
        serde_json::from_slice(bytes).map_err(|e| AnchorError::Malformed(e.to_string()))?;
    if f.role != expected {
        return Err(AnchorError::RoleMismatch {
            expected,
            found: f.role,
        });
    }
    if !label_ok(&f.node_id, MAX_ID_BYTES) {
        return Err(AnchorError::BadNodeId);
    }
    if let Some(e) = &f.key_epoch {
        if !label_ok(e, MAX_EPOCH_BYTES) {
            return Err(AnchorError::BadKeyEpoch);
        }
    }
    let pk = hex::decode(&f.sig_public_key_hex).map_err(|_| AnchorError::BadPublicKey)?;
    if pk.len() != SIG_PK_LEN {
        return Err(AnchorError::BadPublicKey);
    }
    if let (Some(a), Some(b)) = (f.valid_from_ms, f.valid_until_ms) {
        if a >= b {
            return Err(AnchorError::BadWindow);
        }
    }
    Ok(Anchor {
        role: f.role,
        issuer: TrustedIssuer {
            node_id: f.node_id,
            sig_public_key: pk,
        },
        key_epoch: f.key_epoch,
        valid_from_ms: f.valid_from_ms,
        valid_until_ms: f.valid_until_ms,
    })
}

/// Load a set of anchor files of one `role` (WP-P1b C-13).
///
/// Refuses: an empty list, more than [`MAX_ANCHORS_PER_ROLE`] files, the same path twice, any
/// file that is malformed or holds the other role, and two anchors of the set sharing a public
/// key **or** a node id (rotation uses a *new* id and key). Errors name the list index and path.
/// The result still contains anchors that are not active right now; select with
/// [`active_trusted`].
pub fn load_anchor_set_files(paths: &[PathBuf], role: SignerRole) -> Result<Vec<Anchor>, String> {
    if paths.is_empty() {
        return Err(format!("no {role} anchor file configured (fail closed)"));
    }
    if paths.len() > MAX_ANCHORS_PER_ROLE {
        return Err(format!(
            "more than {MAX_ANCHORS_PER_ROLE} {role} anchor files"
        ));
    }
    let mut out: Vec<Anchor> = Vec::with_capacity(paths.len());
    for (i, p) in paths.iter().enumerate() {
        if paths[..i].iter().any(|q| q == p) {
            return Err(format!("{}: listed twice", p.display()));
        }
        let a = load_anchor_file(p, role).map_err(|e| format!("[{i}] {e}"))?;
        check_new_member(&out, &a).map_err(|e| format!("[{i}] {}: {e}", p.display()))?;
        out.push(a);
    }
    Ok(out)
}

/// A new anchor must not repeat the key or node id of one already in the set.
pub fn check_new_member(set: &[Anchor], a: &Anchor) -> Result<(), String> {
    if set.len() >= MAX_ANCHORS_PER_ROLE {
        return Err(format!(
            "more than {MAX_ANCHORS_PER_ROLE} {} anchors",
            a.role
        ));
    }
    for b in set {
        if b.issuer.sig_public_key == a.issuer.sig_public_key {
            return Err("the same public key appears twice in one anchor set".into());
        }
        if b.issuer.node_id == a.issuer.node_id {
            return Err(format!(
                "node id `{}` appears twice in one anchor set (a rotated key needs a new node id)",
                a.issuer.node_id
            ));
        }
    }
    Ok(())
}

/// The anchors of `set` that are active at `now_ms`, as trust-set entries. **Fails closed** when
/// none is active (every anchor expired or not yet valid).
pub fn active_trusted(set: &[Anchor], now_ms: u64) -> Result<Vec<TrustedIssuer>, String> {
    let v: Vec<TrustedIssuer> = set
        .iter()
        .filter(|a| a.is_active(now_ms))
        .map(|a| a.issuer.clone())
        .collect();
    if v.is_empty() {
        let role = set.first().map(|a| a.role.as_str()).unwrap_or("?");
        return Err(format!(
            "no {role} anchor is active at {now_ms} (all expired or not yet valid; fail closed)"
        ));
    }
    Ok(v)
}

/// Disjointness of two **complete** anchor sets (active or not): see the module docs.
pub fn validate_anchor_sets(
    credential_issuers: &[Anchor],
    revocation_signers: &[Anchor],
) -> Result<(), TrustConfigError> {
    let a: Vec<TrustedIssuer> = credential_issuers
        .iter()
        .map(|x| x.issuer.clone())
        .collect();
    let b: Vec<TrustedIssuer> = revocation_signers
        .iter()
        .map(|x| x.issuer.clone())
        .collect();
    validate_trust_sets(&a, &b)
}

/// [`load_anchor`] on a file (size-checked before reading it whole). Errors name the path.
pub fn load_anchor_file(path: &Path, expected: SignerRole) -> Result<Anchor, String> {
    let meta = std::fs::metadata(path).map_err(|e| format!("{}: {e}", path.display()))?;
    if meta.len() > MAX_ANCHOR_FILE_BYTES as u64 {
        return Err(format!("{}: {}", path.display(), AnchorError::TooLarge));
    }
    let b = std::fs::read(path).map_err(|e| format!("{}: {e}", path.display()))?;
    load_anchor(&b, expected).map_err(|e| format!("{}: {e}", path.display()))
}

/// The canonical anchor-file JSON (what `aethel-provision init` writes).
pub fn render_anchor(
    role: SignerRole,
    node_id: &str,
    key_epoch: Option<&str>,
    sig_public_key: &[u8],
) -> Result<Vec<u8>, AnchorError> {
    render_anchor_with_window(role, node_id, key_epoch, sig_public_key, None, None)
}

/// [`render_anchor`] with an optional validity window (C-13 overlap).
pub fn render_anchor_with_window(
    role: SignerRole,
    node_id: &str,
    key_epoch: Option<&str>,
    sig_public_key: &[u8],
    valid_from_ms: Option<u64>,
    valid_until_ms: Option<u64>,
) -> Result<Vec<u8>, AnchorError> {
    if !label_ok(node_id, MAX_ID_BYTES) {
        return Err(AnchorError::BadNodeId);
    }
    if key_epoch.is_some_and(|e| !label_ok(e, MAX_EPOCH_BYTES)) {
        return Err(AnchorError::BadKeyEpoch);
    }
    if sig_public_key.len() != SIG_PK_LEN {
        return Err(AnchorError::BadPublicKey);
    }
    if let (Some(a), Some(b)) = (valid_from_ms, valid_until_ms) {
        if a >= b {
            return Err(AnchorError::BadWindow);
        }
    }
    let mut m = serde_json::Map::new();
    m.insert("role".into(), role.as_str().into());
    m.insert("node_id".into(), node_id.into());
    if let Some(e) = key_epoch {
        m.insert("key_epoch".into(), e.into());
    }
    m.insert(
        "sig_public_key_hex".into(),
        hex::encode(sig_public_key).into(),
    );
    if let Some(v) = valid_from_ms {
        m.insert("valid_from_ms".into(), v.into());
    }
    if let Some(v) = valid_until_ms {
        m.insert("valid_until_ms".into(), v.into());
    }
    serde_json::to_vec_pretty(&serde_json::Value::Object(m))
        .map_err(|e| AnchorError::Malformed(e.to_string()))
}

/// Why a pair of trust sets was refused.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TrustConfigError {
    /// No credential issuer configured.
    NoCredentialIssuers,
    /// No revocation signer configured.
    NoRevocationSigners,
    /// An anchor of `role` has an empty / over-long node id or a key that is not 1952 bytes.
    MalformedAnchor(SignerRole),
    /// The same public key appears in both sets.
    SharedKey,
    /// The same node id appears in both sets.
    SharedNodeId(String),
}

impl std::fmt::Display for TrustConfigError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::NoCredentialIssuers => f.write_str("no trusted credential issuer (fail closed)"),
            Self::NoRevocationSigners => f.write_str("no trusted revocation signer (fail closed)"),
            Self::MalformedAnchor(r) => write!(f, "malformed {r} anchor"),
            Self::SharedKey => f.write_str(
                "the same public key is trusted as credential issuer and as revocation signer (roles must be split)",
            ),
            Self::SharedNodeId(n) => write!(
                f,
                "node id `{n}` is trusted as credential issuer and as revocation signer (roles must be split)"
            ),
        }
    }
}

impl std::error::Error for TrustConfigError {}

fn well_formed(set: &[TrustedIssuer]) -> bool {
    set.iter()
        .all(|t| label_ok(&t.node_id, MAX_ID_BYTES) && t.sig_public_key.len() == SIG_PK_LEN)
}

/// The split-role invariant: both sets non-empty, well formed, and disjoint by key **and** node id.
pub fn validate_trust_sets(
    credential_issuers: &[TrustedIssuer],
    revocation_signers: &[TrustedIssuer],
) -> Result<(), TrustConfigError> {
    if credential_issuers.is_empty() {
        return Err(TrustConfigError::NoCredentialIssuers);
    }
    if revocation_signers.is_empty() {
        return Err(TrustConfigError::NoRevocationSigners);
    }
    if !well_formed(credential_issuers) {
        return Err(TrustConfigError::MalformedAnchor(
            SignerRole::CredentialIssuer,
        ));
    }
    if !well_formed(revocation_signers) {
        return Err(TrustConfigError::MalformedAnchor(
            SignerRole::RevocationSigner,
        ));
    }
    for i in credential_issuers {
        for r in revocation_signers {
            if i.sig_public_key == r.sig_public_key {
                return Err(TrustConfigError::SharedKey);
            }
            if i.node_id == r.node_id {
                return Err(TrustConfigError::SharedNodeId(i.node_id.clone()));
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn pk(b: u8) -> Vec<u8> {
        vec![b; SIG_PK_LEN]
    }

    #[test]
    fn roundtrip_and_role_is_enforced() {
        let b = render_anchor(
            SignerRole::RevocationSigner,
            "gov-revocation",
            Some("e1"),
            &pk(3),
        )
        .unwrap();
        let a = load_anchor(&b, SignerRole::RevocationSigner).unwrap();
        assert_eq!(a.issuer.node_id, "gov-revocation");
        assert_eq!(a.key_epoch.as_deref(), Some("e1"));
        assert_eq!(
            load_anchor(&b, SignerRole::CredentialIssuer),
            Err(AnchorError::RoleMismatch {
                expected: SignerRole::CredentialIssuer,
                found: SignerRole::RevocationSigner
            })
        );
    }

    fn anchor(role: SignerRole, id: &str, b: u8, from: Option<u64>, until: Option<u64>) -> Vec<u8> {
        render_anchor_with_window(role, id, Some("e1"), &pk(b), from, until).unwrap()
    }

    #[test]
    fn window_is_half_open_and_must_not_be_empty() {
        let a = load_anchor(
            &anchor(SignerRole::CredentialIssuer, "g", 1, Some(100), Some(200)),
            SignerRole::CredentialIssuer,
        )
        .unwrap();
        assert!(!a.is_active(99));
        assert!(a.is_active(100));
        assert!(a.is_active(199));
        assert!(!a.is_active(200));
        let open = load_anchor(
            &anchor(SignerRole::CredentialIssuer, "g", 1, None, None),
            SignerRole::CredentialIssuer,
        )
        .unwrap();
        assert!(open.is_active(0) && open.is_active(u64::MAX));
        assert_eq!(
            render_anchor_with_window(
                SignerRole::CredentialIssuer,
                "g",
                None,
                &pk(1),
                Some(5),
                Some(5)
            ),
            Err(AnchorError::BadWindow)
        );
        let bad = format!(
            r#"{{"role":"credential_issuer","node_id":"g","sig_public_key_hex":"{}","valid_from_ms":9,"valid_until_ms":3}}"#,
            hex::encode(pk(1))
        );
        assert_eq!(
            load_anchor(bad.as_bytes(), SignerRole::CredentialIssuer),
            Err(AnchorError::BadWindow)
        );
    }

    #[test]
    fn anchor_set_rotation_overlap_and_fail_closed() {
        let d = std::env::temp_dir().join(format!("aethel-anchor-set-{}", std::process::id()));
        std::fs::create_dir_all(&d).unwrap();
        let w = |n: &str, b: Vec<u8>| {
            let p = d.join(n);
            std::fs::write(&p, b).unwrap();
            p
        };
        let old = w(
            "old.json",
            anchor(SignerRole::CredentialIssuer, "gov-1", 1, None, Some(2_000)),
        );
        let new = w(
            "new.json",
            anchor(SignerRole::CredentialIssuer, "gov-2", 2, Some(1_000), None),
        );
        let set = load_anchor_set_files(&[old.clone(), new.clone()], SignerRole::CredentialIssuer)
            .unwrap();
        // before the overlap: only the old anchor; during: both; after: only the new one
        let ids = |now| {
            active_trusted(&set, now)
                .unwrap()
                .into_iter()
                .map(|t| t.node_id)
                .collect::<Vec<_>>()
        };
        assert_eq!(ids(500), vec!["gov-1"]);
        assert_eq!(ids(1_500), vec!["gov-1", "gov-2"]);
        assert_eq!(ids(2_000), vec!["gov-2"]);
        // nothing active → fail closed
        let only_old =
            load_anchor_set_files(std::slice::from_ref(&old), SignerRole::CredentialIssuer)
                .unwrap();
        assert!(active_trusted(&only_old, 2_000).is_err());
        // duplicates (path, key, node id), wrong role, empty, too many
        assert!(
            load_anchor_set_files(&[old.clone(), old.clone()], SignerRole::CredentialIssuer)
                .is_err()
        );
        let same_key = w(
            "same-key.json",
            anchor(SignerRole::CredentialIssuer, "gov-3", 1, None, None),
        );
        assert!(
            load_anchor_set_files(&[old.clone(), same_key], SignerRole::CredentialIssuer).is_err()
        );
        let same_id = w(
            "same-id.json",
            anchor(SignerRole::CredentialIssuer, "gov-1", 9, None, None),
        );
        assert!(
            load_anchor_set_files(&[old.clone(), same_id], SignerRole::CredentialIssuer).is_err()
        );
        assert!(
            load_anchor_set_files(std::slice::from_ref(&old), SignerRole::RevocationSigner)
                .is_err()
        );
        assert!(load_anchor_set_files(&[], SignerRole::CredentialIssuer).is_err());
        let many: Vec<PathBuf> = (0..=MAX_ANCHORS_PER_ROLE)
            .map(|i| d.join(format!("{i}")))
            .collect();
        assert!(load_anchor_set_files(&many, SignerRole::CredentialIssuer).is_err());
        // the other role may never reuse an issuer key, even one whose window has closed
        let rev = w(
            "rev.json",
            anchor(SignerRole::RevocationSigner, "gov-rev", 1, None, None),
        );
        let rev_set = load_anchor_set_files(&[rev], SignerRole::RevocationSigner).unwrap();
        assert_eq!(
            validate_anchor_sets(&set, &rev_set),
            Err(TrustConfigError::SharedKey)
        );
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn strict_schema() {
        let k = hex::encode(pk(1));
        for bad in [
            // role missing (the pre-split format)
            format!(r#"{{"node_id":"gov","sig_public_key_hex":"{k}"}}"#),
            // unknown role
            format!(r#"{{"role":"admin","node_id":"gov","sig_public_key_hex":"{k}"}}"#),
            // unknown field
            format!(
                r#"{{"role":"credential_issuer","node_id":"gov","sig_public_key_hex":"{k}","x":1}}"#
            ),
            // short key
            r#"{"role":"credential_issuer","node_id":"gov","sig_public_key_hex":"00"}"#.into(),
            // empty node id
            format!(r#"{{"role":"credential_issuer","node_id":"","sig_public_key_hex":"{k}"}}"#),
            // control char in epoch
            format!(
                r#"{{"role":"credential_issuer","node_id":"g","key_epoch":"a\nb","sig_public_key_hex":"{k}"}}"#
            ),
        ] {
            assert!(
                load_anchor(bad.as_bytes(), SignerRole::CredentialIssuer).is_err(),
                "accepted {bad}"
            );
        }
        assert_eq!(
            load_anchor(
                &vec![b' '; MAX_ANCHOR_FILE_BYTES + 1],
                SignerRole::CredentialIssuer
            ),
            Err(AnchorError::TooLarge)
        );
    }

    #[test]
    fn trust_sets_must_be_split() {
        let t = |n: &str, b: u8| TrustedIssuer {
            node_id: n.into(),
            sig_public_key: pk(b),
        };
        assert_eq!(validate_trust_sets(&[t("gov", 1)], &[t("rev", 2)]), Ok(()));
        assert_eq!(
            validate_trust_sets(&[], &[t("rev", 2)]),
            Err(TrustConfigError::NoCredentialIssuers)
        );
        assert_eq!(
            validate_trust_sets(&[t("gov", 1)], &[]),
            Err(TrustConfigError::NoRevocationSigners)
        );
        assert_eq!(
            validate_trust_sets(&[t("gov", 1)], &[t("rev", 1)]),
            Err(TrustConfigError::SharedKey)
        );
        assert_eq!(
            validate_trust_sets(&[t("gov", 1)], &[t("gov", 2)]),
            Err(TrustConfigError::SharedNodeId("gov".into()))
        );
        let short = TrustedIssuer {
            node_id: "x".into(),
            sig_public_key: vec![0; 3],
        };
        assert!(validate_trust_sets(&[short], &[t("rev", 2)]).is_err());
    }
}
