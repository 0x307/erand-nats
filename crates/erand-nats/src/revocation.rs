//! `RevocationRecord` and unified [`RevocationRegistry`] matching full [`pqc_sig::types::SigPublicKey`]
//! bytes directly (eliminating 256-bit hash-collision risk) alongside `SHA3-512` (`64`-byte `PurePqc`)
//! and optional `SHA-256` (`32`-byte `Hybrid`) [`CryptoDigest`] tracking, with bidirectional
//! [`aethel_auth`] revocation support.

use std::collections::HashSet;

use pqc_sig::types::{SigAlgorithm, SigPublicKey};
use serde::{Deserialize, Serialize};
use witan::profile::sha3_512_concat;
use witan::CryptoDigest;

use crate::error::{CoreError, CoreResult};
use crate::identity::{self, ctx, Identity};

/// Hashable full post-quantum verifying key `(SigAlgorithm, raw_bytes)` derived from [`SigPublicKey`].
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct FullKeyId {
    algorithm: SigAlgorithm,
    bytes: Vec<u8>,
}

impl FullKeyId {
    fn from_sig_pk(pk: &SigPublicKey) -> Self {
        Self {
            algorithm: pk.algorithm,
            bytes: pk.bytes.clone(),
        }
    }

    fn mldsa65(bytes: &[u8]) -> Self {
        Self {
            algorithm: SigAlgorithm::MlDsa65,
            bytes: bytes.to_vec(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct RevocationSigningFields {
    node_id: String,
    sig_public_key: Vec<u8>,
    key_epoch: String,
    revoked_at_ms: u64,
    reason: String,
    issuer_node_id: String,
}

/// A signed record revoking a node's signing key.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RevocationRecord {
    pub node_id: String,
    pub sig_public_key: Vec<u8>,
    pub key_epoch: String,
    pub revoked_at_ms: u64,
    pub reason: String,
    pub issuer_node_id: String,
    /// ML-DSA-65 signature by the governance issuer, context [`ctx::REVOCATION`].
    pub signature: Vec<u8>,
}

impl RevocationRecord {
    fn signing_fields(&self) -> RevocationSigningFields {
        RevocationSigningFields {
            node_id: self.node_id.clone(),
            sig_public_key: self.sig_public_key.clone(),
            key_epoch: self.key_epoch.clone(),
            revoked_at_ms: self.revoked_at_ms,
            reason: self.reason.clone(),
            issuer_node_id: self.issuer_node_id.clone(),
        }
    }

    fn canonical_bytes(&self) -> CoreResult<Vec<u8>> {
        bincode::serialize(&self.signing_fields())
            .map_err(|e| CoreError::Serialization(e.to_string()))
    }

    pub fn to_bincode(&self) -> CoreResult<Vec<u8>> {
        bincode::serialize(self).map_err(|e| CoreError::Serialization(e.to_string()))
    }

    pub fn from_bincode(bytes: &[u8]) -> CoreResult<Self> {
        bincode::deserialize(bytes).map_err(|e| CoreError::Serialization(e.to_string()))
    }

    /// Returns the revoked subject key as a [`pqc_sig::types::SigPublicKey`] (`ML-DSA-65`).
    pub fn subject_sig_public_key(&self) -> SigPublicKey {
        SigPublicKey::new(SigAlgorithm::MlDsa65, self.sig_public_key.clone())
    }

    /// Quantum-native `SHA3-512(sig_public_key)` (`64` bytes).
    pub fn subject_key_sha3_512(&self) -> [u8; 64] {
        sha3_512_concat(&[&self.sig_public_key])
    }

    /// Transitional `SHA-256(sig_public_key)` (`32` bytes, `hybrid` feature).
    #[cfg(feature = "hybrid")]
    pub fn subject_key_sha256(&self) -> [u8; 32] {
        witan::profile::sha256_concat(&[&self.sig_public_key])
    }
}

/// Issue a signed revocation record.
pub fn issue_revocation(
    issuer: &Identity,
    node_id: &str,
    sig_public_key: &[u8],
    key_epoch: &str,
    reason: &str,
    revoked_at_ms: u64,
    issuer_pk_override: Option<&[u8]>,
) -> CoreResult<RevocationRecord> {
    let issuer_node_id = issuer.node_id().to_string();
    let unsigned = RevocationRecord {
        node_id: node_id.to_string(),
        sig_public_key: sig_public_key.to_vec(),
        key_epoch: key_epoch.to_string(),
        revoked_at_ms,
        reason: reason.to_string(),
        issuer_node_id,
        signature: Vec::new(),
    };
    let _ = issuer_pk_override;
    let canonical = unsigned.canonical_bytes()?;
    let sig = issuer.sign_with_context(ctx::REVOCATION, &canonical)?;
    Ok(RevocationRecord {
        signature: sig.as_bytes().to_vec(),
        ..unsigned
    })
}

/// Verify a `RevocationRecord`'s signature against the claimed issuer's known-good public key.
pub fn verify_revocation(
    record: &RevocationRecord,
    issuer_sig_public_key: &[u8],
) -> CoreResult<()> {
    let issuer_pk = identity::sig_public_key_from_bytes(issuer_sig_public_key)?;
    let canonical = record.canonical_bytes()?;
    let sig = pqc_sig::types::Signature::new(
        pqc_sig::types::SigAlgorithm::MlDsa65,
        record.signature.clone(),
    );
    identity::verify_with_context(&issuer_pk, ctx::REVOCATION, &canonical, &sig)
}

/// Fail-closed in-memory revocation mirror storing **full [`SigPublicKey`] values directly**
/// alongside `SHA3-512` (`64`-byte) and optional `SHA-256` (`32`-byte) [`CryptoDigest`] entries,
/// implementing [`aethel_auth::RevokedKeys`].
#[derive(Debug, Default, Clone)]
pub struct RevocationRegistry {
    revoked_node_keys: HashSet<(String, FullKeyId)>,
    revoked_full_keys: HashSet<FullKeyId>,
    revoked_key_digests: HashSet<CryptoDigest>,
    synced_at_least_once: bool,
}

impl RevocationRegistry {
    pub fn new() -> Self {
        Self::default()
    }

    /// Mark that a sync attempt against the authoritative source completed.
    pub fn mark_synced(&mut self) {
        self.synced_at_least_once = true;
    }

    /// Record a revoked `(node_id, SigPublicKey)` pair by full key bytes + `SHA3-512` digest.
    pub fn record_sig_public_key(&mut self, node_id: Option<&str>, key: &SigPublicKey) {
        let full = FullKeyId::from_sig_pk(key);
        if let Some(id) = node_id {
            self.revoked_node_keys
                .insert((id.to_string(), full.clone()));
        }
        self.revoked_full_keys.insert(full);
        self.revoked_key_digests
            .insert(CryptoDigest::Sha3_512(sha3_512_concat(&[&key.bytes])));
        #[cfg(feature = "hybrid")]
        self.revoked_key_digests
            .insert(CryptoDigest::Sha256(witan::profile::sha256_concat(&[
                &key.bytes
            ])));
    }

    /// Record a revoked `(node_id, ML-DSA-65 sig_public_key)` pair directly by full key bytes.
    pub fn record(&mut self, node_id: &str, sig_public_key: &[u8]) {
        let pk = SigPublicKey::new(SigAlgorithm::MlDsa65, sig_public_key.to_vec());
        self.record_sig_public_key(Some(node_id), &pk);
    }

    /// Record a revoked key digest (`64`-byte `SHA3-512` or `32`-byte `SHA-256`).
    pub fn record_key_digest(&mut self, digest: impl Into<CryptoDigest>) {
        self.revoked_key_digests.insert(digest.into());
    }

    /// Backwards-compatible helper recording a `32`-byte `SHA-256` digest (`hybrid` bridge).
    pub fn record_key_hash(&mut self, sig_pk_sha256: [u8; 32]) {
        self.revoked_key_digests
            .insert(CryptoDigest::Sha256(sig_pk_sha256));
    }

    /// Verify and apply an [`aethel_auth::Revocation`] statement, immediately marking the full
    /// subject public key revoked in this registry.
    pub fn apply_aethel_revocation(
        &mut self,
        revocation: &aethel_auth::Revocation,
        expected_audience: &[u8],
        authority_keys: &[Vec<u8>],
    ) -> Result<(), aethel_auth::AuthError> {
        aethel_auth::verify_revocation(revocation, expected_audience, authority_keys, false)?;
        // The subject may be named in its longer hybrid form. Lookups use the
        // ML-DSA part, so record that.
        let pk = SigPublicKey::new(
            SigAlgorithm::MlDsa65,
            aethel_auth::ml_dsa_half(&revocation.subject_key).to_vec(),
        );
        self.record_sig_public_key(None, &pk);
        Ok(())
    }

    fn matches_any(&self, node_id: Option<&str>, key: &FullKeyId) -> bool {
        if self.revoked_full_keys.contains(key) {
            return true;
        }
        if let Some(id) = node_id {
            if self
                .revoked_node_keys
                .contains(&(id.to_string(), key.clone()))
            {
                return true;
            }
        }
        let d64 = CryptoDigest::Sha3_512(sha3_512_concat(&[&key.bytes]));
        if self.revoked_key_digests.contains(&d64) {
            return true;
        }
        #[cfg(feature = "hybrid")]
        {
            let d32 = CryptoDigest::Sha256(witan::profile::sha256_concat(&[&key.bytes]));
            if self.revoked_key_digests.contains(&d32) {
                return true;
            }
        }
        false
    }

    /// Fail-closed check against a full [`SigPublicKey`].
    pub fn check_sig_public_key(&self, node_id: &str, key: &SigPublicKey) -> Result<bool, String> {
        if !self.synced_at_least_once {
            return Err("revocation registry has never been synced".to_string());
        }
        Ok(self.matches_any(Some(node_id), &FullKeyId::from_sig_pk(key)))
    }

    /// Fail-closed check: returns `Err` until [`RevocationRegistry::mark_synced`] has been called.
    pub fn check(&self, node_id: &str, sig_public_key: &[u8]) -> Result<bool, String> {
        if !self.synced_at_least_once {
            return Err("revocation registry has never been synced".to_string());
        }
        Ok(self.matches_any(Some(node_id), &FullKeyId::mldsa65(sig_public_key)))
    }
}

impl aethel_auth::RevokedKeys for RevocationRegistry {
    /// Fail-closed `aethel-auth` revocation check matching full `ML-DSA-65` key bytes directly.
    fn is_revoked(&self, key: aethel_auth::MlDsaHalf<'_>) -> bool {
        let public_key = key.as_bytes();
        if !self.synced_at_least_once {
            return true;
        }
        self.matches_any(None, &FullKeyId::mldsa65(public_key))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Asks `registry` about `key` the way `aethel-auth` does: by verifying a
    /// genuine delegation whose delegate is that key.
    fn revoked<R: aethel_auth::RevokedKeys>(registry: &R, key: &[u8]) -> bool {
        let principal = aethel_core::signing::Identity::generate(&[0xA5u8; 32]).unwrap();
        let holder = aethel_auth::Holder::new(&principal, b"revocation-probe".to_vec());
        let bounds = aethel_auth::Bounds {
            actions: vec![b"probe".to_vec()],
            max_per_invocation: None,
            max_total: None,
            window_secs: None,
            approval_required_above: None,
            approvers: Vec::new(),
        };
        let delegation = holder.delegate_to(key.to_vec(), bounds, 1, 100);
        let outcome = aethel_auth::VerifiedDelegation::verify(
            &delegation,
            b"revocation-probe",
            &[principal.public_key()],
            registry,
            &[] as &[[u8; 32]],
            10,
            false,
        );
        match outcome {
            Ok(_) => false,
            Err(aethel_auth::AuthError::Revoked) => true,
            Err(other) => panic!("revocation probe failed for another reason: {other:?}"),
        }
    }

    #[test]
    fn issue_and_verify_revocation_roundtrip() {
        let issuer = Identity::generate("epoch-1").unwrap();
        let victim_pk = vec![9u8; 1952];
        let rec = issue_revocation(
            &issuer,
            "victim-node",
            &victim_pk,
            "epoch-1",
            "key compromise suspected",
            1_000_000,
            None,
        )
        .unwrap();

        let issuer_pub = issuer.public().unwrap();
        verify_revocation(&rec, &issuer_pub.sig_public_key).unwrap();
    }

    #[test]
    fn verify_rejects_wrong_issuer_key() {
        let issuer = Identity::generate("epoch-1").unwrap();
        let other = Identity::generate("epoch-1").unwrap();
        let rec = issue_revocation(
            &issuer,
            "victim",
            &[1u8; 1952],
            "epoch-1",
            "reason",
            1,
            None,
        )
        .unwrap();
        let other_pub = other.public().unwrap();
        assert!(verify_revocation(&rec, &other_pub.sig_public_key).is_err());
    }

    #[test]
    fn registry_fails_closed_before_first_sync() {
        let reg = RevocationRegistry::new();
        let err = reg.check("n1", &[1u8; 4]).unwrap_err();
        assert!(err.contains("never been synced"));
        assert!(revoked(&reg, &[1u8; 1952]));
    }

    #[test]
    fn registry_matches_full_sig_public_key_and_sha3_512_digest() {
        let mut reg = RevocationRegistry::new();
        reg.mark_synced();
        let pk = SigPublicKey::new(SigAlgorithm::MlDsa65, vec![7u8; 1952]);
        assert!(!reg.check_sig_public_key("n1", &pk).unwrap());
        reg.record_sig_public_key(Some("n1"), &pk);
        assert!(reg.check_sig_public_key("n1", &pk).unwrap());
        assert!(revoked(&reg, &pk.bytes));
    }

    #[test]
    fn revocation_naming_the_hybrid_form_also_revokes_the_pure_key() {
        let authority = aethel_core::signing::Identity::generate(&[0x31u8; 32]).unwrap();
        let subject = aethel_core::signing::Identity::generate(&[0x32u8; 32]).unwrap();
        let pure = subject.public_key();
        let mut hybrid = pure.clone();
        hybrid.extend_from_slice(&[4u8; 65]);
        let statement = aethel_auth::revoke_as_authority(&authority, hybrid, b"mesh".to_vec(), 5);

        let mut reg = RevocationRegistry::new();
        reg.mark_synced();
        assert!(!revoked(&reg, &pure), "control: not revoked yet");
        reg.apply_aethel_revocation(&statement, b"mesh", &[authority.public_key()])
            .unwrap();
        assert!(revoked(&reg, &pure));
    }
}
