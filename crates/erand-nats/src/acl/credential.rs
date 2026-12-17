//! Credential model and verifier, byte-compatible with `erand_nats::ErandNatsCredential`
//! (`erand-nats 0.1.1`).
//!
//! * Wire/signing layout: bincode 1.x fixint of the struct fields in declaration order (see
//!   [`crate::acl::codec`]); the signed bytes are the same struct **without** `signature`.
//! * Signature: ML-DSA-65, deterministic, [`Convention::ErandLenPrefixed`] with ctx
//!   `ERENDNATS_CREDENTIAL_V1`.
//! * The decoder is **stricter** than `bincode::deserialize` (bounded lengths, fixed key and
//!   signature sizes, no trailing bytes, canonical `Option` tag); everything erand-nats issues is
//!   accepted, and `decode(x).encode() == x` for every accepted `x`.
//! * `credential_digest = SHA3-512(encode())` (`PurePqc` default) or `SHA-256(encode())`
//!   (`Hybrid` bridge) — the value a `SecureFrame` must carry.

use pqc_sig::types::{SigAlgorithm, SigPublicKey};
use serde::{Deserialize, Serialize};
#[cfg(feature = "hybrid")]
use witan::profile::sha256_concat;
use witan::profile::{sha3_512_concat, CryptoDigest, CryptoProfile};

use crate::acl::codec::{put_bytes, put_str, put_u64, Reader};
use crate::acl::error::{CodecError, CredentialError};
use crate::acl::permissions::Permissions;
use crate::acl::sigctx::{labels, verify, Convention};

/// Current credential wire version (erand-nats `CREDENTIAL_VERSION`).
pub const CREDENTIAL_VERSION: u8 = 1;
/// ML-DSA-65 public key length.
pub const SIG_PK_LEN: usize = 1952;
/// ML-DSA-65 signature length.
pub const SIG_LEN: usize = 3309;
/// Default credential TTL (erand-nats `DEFAULT_TTL_MS`, doc 08 §4.2).
pub const DEFAULT_TTL_MS: u64 = 900_000;
/// Clock-skew tolerance of the validity window (erand-nats `CLOCK_SKEW_TOLERANCE_MS`).
pub const CLOCK_SKEW_TOLERANCE_MS: u64 = 30_000;
/// Upper bound of an encoded credential (a role credential is ≈ 7.5 KB).
pub const MAX_CREDENTIAL_BYTES: usize = 16 * 1024;
/// Upper bound of node-id / epoch strings.
pub const MAX_ID_BYTES: usize = 256;
/// Upper bound of the `key_epoch` string (SecureFrame uses ≤ 256; keep ≤ 128 like doc 08).
pub const MAX_EPOCH_BYTES: usize = 128;

/// A decoded erand-nats credential (single unified credential representation).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Credential {
    pub version: u8,
    /// The **witan** node id this credential names.
    pub subject_node_id: String,
    /// The **witan** ML-DSA-65 public key (1952 B) the credential is bound to.
    pub subject_sig_public_key: Vec<u8>,
    pub issuer_node_id: String,
    pub issuer_sig_public_key: Vec<u8>,
    pub issued_at_ms: u64,
    pub expires_at_ms: u64,
    pub key_epoch: String,
    pub permissions: Permissions,
    pub signature: Vec<u8>,
}

/// A trusted issuer: node id **and** key (erand-nats' forgery-regression: the key is bound).
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct TrustedIssuer {
    pub node_id: String,
    pub sig_public_key: Vec<u8>,
}

impl Credential {
    fn encode_fields(&self, out: &mut Vec<u8>) {
        out.push(self.version);
        put_str(out, &self.subject_node_id);
        put_bytes(out, &self.subject_sig_public_key);
        put_str(out, &self.issuer_node_id);
        put_bytes(out, &self.issuer_sig_public_key);
        put_u64(out, self.issued_at_ms);
        put_u64(out, self.expires_at_ms);
        put_str(out, &self.key_epoch);
        self.permissions.encode_into(out);
    }

    /// The signed bytes: every field except `signature`.
    pub fn signing_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(4096);
        self.encode_fields(&mut out);
        out
    }

    /// Canonical wire encoding (== `erand_nats::ErandNatsCredential::to_bincode`).
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(8192);
        self.encode_fields(&mut out);
        put_bytes(&mut out, &self.signature);
        out
    }

    /// Strict decode. Does **not** verify the signature.
    pub fn decode(bytes: &[u8]) -> Result<Self, CodecError> {
        if bytes.len() > MAX_CREDENTIAL_BYTES {
            return Err(CodecError::TooLarge);
        }
        let mut r = Reader::new(bytes);
        let version = r.u8()?;
        if version != CREDENTIAL_VERSION {
            return Err(CodecError::UnsupportedVersion(version));
        }
        let subject_node_id = r.string(MAX_ID_BYTES)?;
        let subject_sig_public_key = r.bytes(SIG_PK_LEN)?;
        let issuer_node_id = r.string(MAX_ID_BYTES)?;
        let issuer_sig_public_key = r.bytes(SIG_PK_LEN)?;
        let issued_at_ms = r.u64()?;
        let expires_at_ms = r.u64()?;
        let key_epoch = r.string(MAX_EPOCH_BYTES)?;
        let permissions = Permissions::decode_from(&mut r)?;
        let signature = r.bytes(SIG_LEN)?;
        r.finish()?;
        if subject_sig_public_key.len() != SIG_PK_LEN
            || issuer_sig_public_key.len() != SIG_PK_LEN
            || signature.len() != SIG_LEN
        {
            return Err(CodecError::InvalidSize);
        }
        Ok(Self {
            version,
            subject_node_id,
            subject_sig_public_key,
            issuer_node_id,
            issuer_sig_public_key,
            issued_at_ms,
            expires_at_ms,
            key_epoch,
            permissions,
            signature,
        })
    }

    /// Returns `true` when `issuer_node_id == subject_node_id`.
    pub fn is_self_issued(&self) -> bool {
        self.issuer_node_id == self.subject_node_id
    }

    /// Canonical bincode wire encoding (`== encode()`).
    pub fn to_bincode(&self) -> crate::error::CoreResult<Vec<u8>> {
        Ok(self.encode())
    }

    /// Strict canonical bincode wire decode (`== decode()`).
    pub fn from_bincode(bytes: &[u8]) -> crate::error::CoreResult<Self> {
        Self::decode(bytes).map_err(|e| crate::error::CoreError::Serialization(e.to_string()))
    }

    /// Pure-PQC `SHA3-512(encode())` (64 bytes).
    pub fn digest_pqc(&self) -> [u8; 64] {
        sha3_512_concat(&[&self.encode()])
    }

    /// Hybrid bridge `SHA-256(encode())` (32 bytes).
    #[cfg(feature = "hybrid")]
    pub fn digest_hybrid(&self) -> [u8; 32] {
        sha256_concat(&[&self.encode()])
    }

    /// Profile-dispatched `credential_digest` (`Sha3_512` for `PurePqc`, `Sha256` for `Hybrid`).
    pub fn digest_for(&self, profile: CryptoProfile) -> CryptoDigest {
        match profile {
            CryptoProfile::PurePqc => CryptoDigest::Sha3_512(self.digest_pqc()),
            CryptoProfile::Hybrid => {
                #[cfg(feature = "hybrid")]
                {
                    CryptoDigest::Sha256(self.digest_hybrid())
                }
                #[cfg(not(feature = "hybrid"))]
                {
                    CryptoDigest::Sha3_512(self.digest_pqc())
                }
            }
        }
    }

    /// Default `PurePqc` `SHA3-512(encode())` `CryptoDigest`, carried by v2 `SecureFrame`s.
    pub fn digest(&self) -> CryptoDigest {
        self.digest_for(CryptoProfile::PurePqc)
    }

    /// Full typed `pqc_sig` `ML-DSA-65` subject public key for direct key-equality revocation matching.
    pub fn subject_sig_pk(&self) -> SigPublicKey {
        SigPublicKey::new(SigAlgorithm::MlDsa65, self.subject_sig_public_key.clone())
    }

    /// Pure-PQC `SHA3-512(subject_sig_public_key)` (64 bytes).
    pub fn subject_key_digest_pqc(&self) -> [u8; 64] {
        sha3_512_concat(&[&self.subject_sig_public_key])
    }

    /// Hybrid bridge `SHA-256(subject_sig_public_key)` (32 bytes).
    #[cfg(feature = "hybrid")]
    pub fn subject_key_sha256(&self) -> [u8; 32] {
        sha256_concat(&[&self.subject_sig_public_key])
    }

    /// Profile-dispatched `subject_sig_public_key` digest (`Sha3_512` for `PurePqc`, `Sha256` for `Hybrid`).
    pub fn subject_key_digest_for(&self, profile: CryptoProfile) -> CryptoDigest {
        match profile {
            CryptoProfile::PurePqc => CryptoDigest::Sha3_512(self.subject_key_digest_pqc()),
            CryptoProfile::Hybrid => {
                #[cfg(feature = "hybrid")]
                {
                    CryptoDigest::Sha256(self.subject_key_sha256())
                }
                #[cfg(not(feature = "hybrid"))]
                {
                    CryptoDigest::Sha3_512(self.subject_key_digest_pqc())
                }
            }
        }
    }

    /// Default `PurePqc` `SHA3-512(subject_sig_public_key)` — what `SecureFrame::sender_sig_pk_digest` carries.
    pub fn subject_key_digest(&self) -> CryptoDigest {
        self.subject_key_digest_for(CryptoProfile::PurePqc)
    }

    /// The `(issuer id, issuer key)` pair.
    pub fn issuer(&self) -> TrustedIssuer {
        TrustedIssuer {
            node_id: self.issuer_node_id.clone(),
            sig_public_key: self.issuer_sig_public_key.clone(),
        }
    }

    /// Step (a): signature over [`Credential::signing_bytes`] by the *embedded* issuer key.
    /// (The embedded key is attacker-controlled; step (b) is what binds it to a trusted issuer.)
    pub fn verify_signature(&self) -> bool {
        verify(
            &self.issuer_sig_public_key,
            Convention::ErandLenPrefixed,
            labels::ERAND_CREDENTIAL,
            &self.signing_bytes(),
            &self.signature,
        )
    }

    /// Structural checks beyond the codec: non-empty subject id, `expires ≥ issued`, valid
    /// permission patterns.
    pub fn validate_structure(&self) -> Result<(), CredentialError> {
        if self.subject_node_id.is_empty() || self.expires_at_ms < self.issued_at_ms {
            return Err(CredentialError::Inconsistent);
        }
        self.permissions
            .validate()
            .map_err(|_| CredentialError::InvalidPermissions)
    }
}

/// Mirror of `erand_nats::verify_credential` (steps a–e, same order, same error mapping) with
/// typed errors. Used by the equivalence tests against the published crate.
///
/// * `is_trusted_issuer(issuer_node_id, issuer_sig_pk)` — step (b); **must bind the key**.
/// * `current_epoch_for_subject(subject_node_id)` — step (d); `None` = unknown subject.
/// * `is_revoked(subject_node_id, subject_sig_pk)` — step (e); `Err` ⇒ rejection.
pub fn verify_credential_with(
    cred: &Credential,
    now_ms: u64,
    is_trusted_issuer: impl Fn(&str, &[u8]) -> bool,
    current_epoch_for_subject: impl Fn(&str) -> Option<String>,
    is_revoked: impl Fn(&str, &[u8]) -> Result<bool, String>,
) -> Result<(), CredentialError> {
    if !cred.verify_signature() {
        return Err(CredentialError::SignatureInvalid);
    }
    if !is_trusted_issuer(&cred.issuer_node_id, &cred.issuer_sig_public_key) {
        return Err(CredentialError::UntrustedIssuer);
    }
    check_window(cred, now_ms)?;
    if let Some(e) = current_epoch_for_subject(&cred.subject_node_id) {
        if e != cred.key_epoch {
            return Err(CredentialError::EpochMismatch);
        }
    }
    match is_revoked(&cred.subject_node_id, &cred.subject_sig_public_key) {
        Ok(true) => Err(CredentialError::Revoked),
        Ok(false) => Ok(()),
        Err(_) => Err(CredentialError::RevocationUnavailable),
    }
}

/// Step (c): validity window with ±30 s tolerance (same arithmetic as erand-nats).
pub fn check_window(cred: &Credential, now_ms: u64) -> Result<(), CredentialError> {
    if cred.issued_at_ms > now_ms.saturating_add(CLOCK_SKEW_TOLERANCE_MS) {
        return Err(CredentialError::NotYetValid);
    }
    if cred.expires_at_ms.saturating_add(CLOCK_SKEW_TOLERANCE_MS) < now_ms {
        return Err(CredentialError::Expired);
    }
    Ok(())
}

/// Signature + trusted-issuer (key-bound) + validity window + structure. Epoch and revocation
/// are registry concerns ([`crate::acl::registry::CredentialRegistry`]).
pub fn verify_credential(
    cred: &Credential,
    now_ms: u64,
    trusted: &[TrustedIssuer],
) -> Result<(), CredentialError> {
    verify_credential_with(
        cred,
        now_ms,
        |id, pk| {
            trusted
                .iter()
                .any(|t| t.node_id == id && t.sig_public_key == pk)
        },
        |_| None,
        |_, _| Ok(false),
    )?;
    cred.validate_structure()
}
