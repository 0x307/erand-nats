//! [`PeerRecord`] (spec §7 / WP5): what the registry knows about one peer — its stable
//! `node_id`, the **current** and **previous** key generation (key hash, `key_epoch`, credential
//! digest, validity) and when it was last seen. Built by
//! [`crate::acl::registry::CredentialRegistry::peer_record`]; the registry's rotation grace is expressed
//! through it (`previous_accepted_until_ms`).
//!
//! Also here: the node-id derivation shared with `witan` and `erand-nats`, and the **credential
//! announcement** body used to distribute a refreshed / rotated credential through gossip.
//!
//! # `node_id` — a compatibility mismatch found by WP5
//!
//! Spec §4.3 assumed that `witan` and `erand-nats` derive the same id from the same key material
//! ("same ordering … unverified"). They do **not**:
//!
//! * `witan 0.2.1`: `hex(SHA-256(x25519_raw ‖ mlkem_raw ‖ sig_pk))` — raw key bytes
//!   ([`derive_node_id`]);
//! * `erand-nats 0.1.1`: `hex(SHA-256(x25519_key.as_bytes() ‖ mlkem_key.as_bytes() ‖ sig_pk))`
//!   where `x25519_key`/`mlkem_key` are the **base64url text** of the keys inside
//!   `HybridPublicKey` ([`derive_node_id_erand`]) — verified against the published crate in
//!   `tests/rotation.rs::wp5_node_id_derivation_matches_erand_nats`.
//!
//! Both are reproduced here. The id used by this workspace for validators is the **witan** one
//! (credentials name the witan node, `SecureFrame::sender_node_id` is the witan id); the erand-nats
//! identity is decoupled (spec Q4) and its id never appears on the wire.
//!
//! The mismatch that matters: the id commits to the signing key, so a *new* signing key yields a
//! *new* derived id. witan's `gossip-rotate-keys` therefore changes `node_id` (it generates a whole
//! new identity). Our rotation keeps the **logical node id stable** (ACL subjects `peers.{id}…`,
//! quorum membership and credentials are keyed by it; changing it on every rotation would
//! double-count a validator during the overlap and rewrite every permission). The id is the one
//! derived at **enrolment** (epoch 0) and attested by the governance issuer in the credential;
//! [`PeerRecord::node_id_is_derived_from`] tells whether a given key triple still *is* that
//! derivation (true for the enrolment generation only). Upstream request: let
//! `gossip-rotate-keys` rotate the signing key while preserving `node_id`.

use witan::identity::NodeIdentity;
use witan::profile::{CryptoDigest, CryptoProfile};

use crate::acl::credential::Credential;
use crate::acl::error::CodecError;

/// Pure-PQC node id derivation (`default`): `hex(SHA3-512(mlkem_pk ‖ sig_pk))` (128 hex chars).
pub fn derive_node_id(mlkem_pk: &[u8], sig_pk: &[u8]) -> String {
    derive_node_id_pqc(mlkem_pk, sig_pk)
}

/// Pure-PQC node id derivation: `hex(SHA3-512(mlkem_pk ‖ sig_pk))` (128 hex chars).
pub fn derive_node_id_pqc(mlkem_pk: &[u8], sig_pk: &[u8]) -> String {
    NodeIdentity::derive_node_id_pqc(mlkem_pk, sig_pk)
}

/// Hybrid bridge node id derivation: `hex(SHA-256(mlkem_pk ‖ sig_pk))` (64 hex chars).
#[cfg(feature = "hybrid")]
pub fn derive_node_id_hybrid(mlkem_pk: &[u8], sig_pk: &[u8]) -> String {
    NodeIdentity::derive_node_id_hybrid(mlkem_pk, sig_pk)
}

/// Profile-dispatched node id derivation (`SHA3-512` for `PurePqc`, `SHA-256` for `Hybrid`).
pub fn derive_node_id_for(profile: CryptoProfile, mlkem_pk: &[u8], sig_pk: &[u8]) -> String {
    NodeIdentity::derive_node_id_for(profile, mlkem_pk, sig_pk)
        .unwrap_or_else(|_| derive_node_id_pqc(mlkem_pk, sig_pk))
}

/// One key generation of a peer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KeyGeneration {
    /// The subject's key epoch (see [`crate::acl::key_epoch`]).
    pub key_epoch: String,
    /// Cryptographic digest (`SHA3-512` in `PurePqc`, `SHA-256` in `Hybrid`) of the witan `ML-DSA-65` public key.
    pub sig_pk_digest: CryptoDigest,
    /// Cryptographic digest (`SHA3-512` in `PurePqc`, `SHA-256` in `Hybrid`) of the credential.
    pub credential_digest: CryptoDigest,
    pub issued_at_ms: u64,
    pub expires_at_ms: u64,
}

impl KeyGeneration {
    pub(crate) fn of(c: &Credential, digest: CryptoDigest, key_digest: CryptoDigest) -> Self {
        Self {
            key_epoch: c.key_epoch.clone(),
            sig_pk_digest: key_digest,
            credential_digest: digest,
            issued_at_ms: c.issued_at_ms,
            expires_at_ms: c.expires_at_ms,
        }
    }
}

/// Which generation a key hash belongs to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Generation {
    Current,
    Previous,
}

/// See module docs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PeerRecord {
    /// Stable logical node id.
    pub node_id: String,
    pub current: KeyGeneration,
    /// The superseded generation, **while it is still inside the rotation grace window**.
    pub previous: Option<KeyGeneration>,
    /// End of the previous generation's grace (`superseded_at + rotation_grace`).
    pub previous_accepted_until_ms: Option<u64>,
    pub first_seen_ms: u64,
    pub last_seen_ms: u64,
}

impl PeerRecord {
    /// Is `key_digest` accepted at `now_ms` (current generation, or previous within its grace)?
    pub fn generation_of(
        &self,
        key_digest: impl Into<CryptoDigest>,
        now_ms: u64,
    ) -> Option<Generation> {
        let key_digest = key_digest.into();
        if self.current.sig_pk_digest == key_digest {
            return Some(Generation::Current);
        }
        match (&self.previous, self.previous_accepted_until_ms) {
            (Some(p), Some(until)) if p.sig_pk_digest == key_digest && now_ms <= until => {
                Some(Generation::Previous)
            }
            _ => None,
        }
    }

    /// `true` iff `node_id` matches the enrolment derivation (`SHA3-512(mlkem_pk ‖ sig_pk)` in `PurePqc`,
    /// or `SHA-256(mlkem_pk ‖ sig_pk)` when `hybrid` is compiled).
    pub fn node_id_is_derived_from(&self, mlkem_pk: &[u8], sig_pk: &[u8]) -> bool {
        if derive_node_id_pqc(mlkem_pk, sig_pk) == self.node_id {
            return true;
        }
        #[cfg(feature = "hybrid")]
        if derive_node_id_hybrid(mlkem_pk, sig_pk) == self.node_id {
            return true;
        }
        false
    }
}

/// Magic of a credential announcement body.
pub const ANNOUNCE_MAGIC: &[u8; 4] = b"VCA1";

/// Body of a **credential announcement**: `"VCA1" ‖ credential bytes`. Published as a normal
/// `SecureFrame` on `erend.{net}.peers.{id}.discovery` by the node itself (signed with the key
/// the receivers already admit — the *old* key during a rotation), so that every peer can register
/// the refreshed / rotated credential **before** frames carrying its digest arrive.
pub fn encode_announcement(credential: &Credential) -> Vec<u8> {
    let mut out = ANNOUNCE_MAGIC.to_vec();
    out.extend_from_slice(&credential.encode());
    out
}

/// Strict inverse of [`encode_announcement`]. Does not verify the credential.
pub fn decode_announcement(body: &[u8]) -> Result<Credential, CodecError> {
    let rest = body
        .strip_prefix(ANNOUNCE_MAGIC)
        .ok_or(CodecError::InvalidTag)?;
    Credential::decode(rest)
}

/// Why an announcement was refused by `CredentialRegistry::ingest_announcement`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AnnounceError {
    /// Not a canonical announcement.
    Malformed(CodecError),
    /// The credential names another subject than the frame's sender.
    SubjectMismatch,
    /// The sender is unknown, or the signing key is not one the registry currently admits for it
    /// (an announcement cannot enrol a node: enrolment is out of band).
    SenderNotAdmitted,
    /// Credential verification / registration failed.
    Register(crate::acl::error::RegisterError),
}

impl core::fmt::Display for AnnounceError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "{self:?}")
    }
}

impl std::error::Error for AnnounceError {}
