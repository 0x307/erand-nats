//! Client-side pure-PQC Sentinel identity pinning, dual-family (`ML-DSA-65` + `SLH-DSA-SHAKE-192f`)
//! pinning, Key Transparency Merkle verification, overlap rotation, and sticky retirement,
//! shared between `erand-nats` clients and `aethel-sentinel`.

use std::collections::{HashMap, HashSet};

use pqc_certs::transparency::{
    ClientLogVerifier, ConsistencyProof, InclusionProof, KeyLogEvent, KeyLogEventKind,
    SignedTreeHead,
};
use thiserror::Error;

#[cfg(feature = "hybrid")]
use crate::tunnel::sentinel_node_id_v2;
use crate::tunnel::{
    sentinel_dual_node_id_pqc, sentinel_node_id_pqc, SentinelKey, ML_DSA_65_PK_LEN,
    ML_KEM_768_PK_LEN, SLH_DSA_SHAKE_192F_PK_LEN,
};

/// Errors produced by [`PinnedSentinels`] operations.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum PinError {
    #[error("invalid key size (expected 1184B ML-KEM-768, 1952B ML-DSA-65, and optional 48B SLH-DSA-SHAKE-192f public keys)")]
    InvalidKeyLength,
    #[error("supplied node_id '{expected}' does not match derived pure-PQC node_id '{derived}'")]
    NodeIdMismatch { expected: String, derived: String },
    #[error("sentinel identity '{0}' has been permanently retired and cannot be re-pinned")]
    Retired(String),
    #[error("sentinel identity '{0}' is not currently pinned")]
    UnknownNode(String),
    #[error("cannot retire the last active pinned sentinel identity")]
    LastActivePin,
    #[error("key transparency log verification failed: {0}")]
    TransparencyRejected(String),
}

/// A verified pinned pure-PQC Sentinel public identity.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PinnedKey {
    pub node_id: String,
    pub mlkem_pk: Vec<u8>,
    pub sig_pk: Vec<u8>,
    /// Optional pinned `48`-byte `SLH-DSA-SHAKE-192f` public key enforcing strict dual-family
    /// (`ML-DSA-65` + `SLH-DSA-SHAKE-192f`) offer authentication.
    pub slh_sig_pk: Option<Vec<u8>>,
    pub retire_after_ms: Option<u64>,
}

/// Client-side trust store of pinned pure-PQC Sentinel edge nodes.
#[derive(Debug, Clone, Default)]
pub struct PinnedSentinels {
    active: HashMap<String, PinnedKey>,
    retired_nodes: HashSet<String>,
    retired_mlkem_pks: HashSet<Vec<u8>>,
    retired_sig_pks: HashSet<Vec<u8>>,
    retired_slh_pks: HashSet<Vec<u8>>,
}

impl PinnedSentinels {
    pub fn new() -> Self {
        Self::default()
    }

    /// Pins a Sentinel identity by `(expected_node_id, mlkem_pk, ml_dsa_pk)`.
    pub fn pin(
        &mut self,
        expected_node_id: &str,
        mlkem_pk: Vec<u8>,
        sig_pk: Vec<u8>,
    ) -> Result<(), PinError> {
        if mlkem_pk.len() != ML_KEM_768_PK_LEN || sig_pk.len() != ML_DSA_65_PK_LEN {
            return Err(PinError::InvalidKeyLength);
        }
        let pqc_derived =
            sentinel_node_id_pqc(&mlkem_pk, &sig_pk).map_err(|_| PinError::InvalidKeyLength)?;
        let derived = if expected_node_id == pqc_derived {
            pqc_derived
        } else {
            #[cfg(feature = "hybrid")]
            {
                let hybrid_derived = sentinel_node_id_v2(&mlkem_pk, &sig_pk)
                    .map_err(|_| PinError::InvalidKeyLength)?;
                if expected_node_id == hybrid_derived {
                    hybrid_derived
                } else {
                    return Err(PinError::NodeIdMismatch {
                        expected: expected_node_id.to_string(),
                        derived: pqc_derived,
                    });
                }
            }
            #[cfg(not(feature = "hybrid"))]
            {
                return Err(PinError::NodeIdMismatch {
                    expected: expected_node_id.to_string(),
                    derived: pqc_derived,
                });
            }
        };
        if self.retired_nodes.contains(&derived)
            || self.retired_mlkem_pks.contains(&mlkem_pk)
            || self.retired_sig_pks.contains(&sig_pk)
        {
            return Err(PinError::Retired(derived));
        }
        self.active.insert(
            derived.clone(),
            PinnedKey {
                node_id: derived,
                mlkem_pk,
                sig_pk,
                slh_sig_pk: None,
                retire_after_ms: None,
            },
        );
        Ok(())
    }

    /// Pins a dual-family pure-PQC Sentinel identity binding `ML-KEM-768` (`1184`B),
    /// `ML-DSA-65` (`1952`B), AND `SLH-DSA-SHAKE-192f` (`48`B).
    ///
    /// Accepts `expected_node_id` matching either `sentinel_node_id_pqc` (wire `OfferSignature.node_id`)
    /// or `sentinel_dual_node_id_pqc`, and stores the pin indexed by wire `sentinel_node_id_pqc`
    /// while strictly enforcing `slh_sig_pk` on every `VFS3` offer verification.
    pub fn pin_dual(
        &mut self,
        expected_node_id: &str,
        mlkem_pk: Vec<u8>,
        sig_pk: Vec<u8>,
        slh_sig_pk: Vec<u8>,
    ) -> Result<(), PinError> {
        if mlkem_pk.len() != ML_KEM_768_PK_LEN
            || sig_pk.len() != ML_DSA_65_PK_LEN
            || slh_sig_pk.len() != SLH_DSA_SHAKE_192F_PK_LEN
        {
            return Err(PinError::InvalidKeyLength);
        }
        let wire_node_id =
            sentinel_node_id_pqc(&mlkem_pk, &sig_pk).map_err(|_| PinError::InvalidKeyLength)?;
        let dual_node_id = sentinel_dual_node_id_pqc(&mlkem_pk, &sig_pk, &slh_sig_pk)
            .map_err(|_| PinError::InvalidKeyLength)?;
        if expected_node_id != wire_node_id && expected_node_id != dual_node_id {
            return Err(PinError::NodeIdMismatch {
                expected: expected_node_id.to_string(),
                derived: dual_node_id,
            });
        }
        if self.retired_nodes.contains(&wire_node_id)
            || self.retired_nodes.contains(&dual_node_id)
            || self.retired_mlkem_pks.contains(&mlkem_pk)
            || self.retired_sig_pks.contains(&sig_pk)
            || self.retired_slh_pks.contains(&slh_sig_pk)
        {
            return Err(PinError::Retired(wire_node_id));
        }
        self.active.insert(
            wire_node_id.clone(),
            PinnedKey {
                node_id: wire_node_id,
                mlkem_pk,
                sig_pk,
                slh_sig_pk: Some(slh_sig_pk),
                retire_after_ms: None,
            },
        );
        Ok(())
    }

    /// Convenience helper pinning a [`SentinelKey`] with full dual-family keys when present.
    pub fn pin_sentinel(&mut self, sentinel: &SentinelKey) -> Result<(), PinError> {
        if let Some(slh_pk) = sentinel.slh_public_key() {
            self.pin_dual(
                sentinel.node_id(),
                sentinel.mlkem_public_key().to_vec(),
                sentinel.sig_public_key().to_vec(),
                slh_pk.to_vec(),
            )
        } else {
            self.pin(
                sentinel.node_id(),
                sentinel.mlkem_public_key().to_vec(),
                sentinel.sig_public_key().to_vec(),
            )
        }
    }

    /// Verifies a witnessed append-only Key Transparency [`KeyLogEventKind::SentinelPin`] event
    /// against `log_verifier` (checking authority `DualPublicKey`, witness quorum, consistency
    /// from the client's prior `SignedTreeHead`, and Merkle inclusion) before pinning the
    /// Sentinel's dual-family keys in [`PinnedSentinels`]. Fails closed on stale/rolled-back or
    /// split-view tree heads.
    pub fn apply_transparency_event(
        &mut self,
        log_verifier: &mut ClientLogVerifier,
        sth: &SignedTreeHead,
        consistency_from_prior: Option<&ConsistencyProof>,
        event: &KeyLogEvent,
        inclusion: &InclusionProof,
        retire_grace_ms: u64,
    ) -> Result<(), PinError> {
        let KeyLogEventKind::SentinelPin {
            sentinel_id,
            dual_public_key,
            kem_public_key,
            ..
        } = &event.kind
        else {
            return Err(PinError::TransparencyRejected(
                "expected KeyLogEventKind::SentinelPin event".into(),
            ));
        };
        log_verifier
            .update_checkpoint(sth.clone(), consistency_from_prior)
            .map_err(|e| PinError::TransparencyRejected(e.to_string()))?;
        log_verifier
            .verify_event_inclusion(event, inclusion)
            .map_err(|e| PinError::TransparencyRejected(e.to_string()))?;

        let new_wire_id = sentinel_node_id_pqc(kem_public_key, &dual_public_key.lattice.bytes)
            .map_err(|_| PinError::InvalidKeyLength)?;
        let existing_ids: Vec<String> = self.active.keys().cloned().collect();
        self.pin_dual(
            sentinel_id,
            kem_public_key.clone(),
            dual_public_key.lattice.bytes.clone(),
            dual_public_key.hash_based.bytes.clone(),
        )?;
        if retire_grace_ms > 0 {
            let retire_at = event.timestamp.saturating_add(retire_grace_ms);
            for old_id in existing_ids {
                if old_id != new_wire_id {
                    let _ = self.schedule_retire(&old_id, retire_at);
                }
            }
        }
        Ok(())
    }

    pub fn begin_rotation(
        &mut self,
        old_node_id: &str,
        new_node_id: &str,
        new_mlkem_pk: Vec<u8>,
        new_sig_pk: Vec<u8>,
        retire_old_at_ms: u64,
    ) -> Result<(), PinError> {
        if !self.active.contains_key(old_node_id) {
            return Err(PinError::UnknownNode(old_node_id.to_string()));
        }
        self.pin(new_node_id, new_mlkem_pk, new_sig_pk)?;
        if let Some(old) = self.active.get_mut(old_node_id) {
            old.retire_after_ms = Some(retire_old_at_ms);
        }
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    pub fn begin_dual_rotation(
        &mut self,
        old_node_id: &str,
        new_node_id: &str,
        new_mlkem_pk: Vec<u8>,
        new_sig_pk: Vec<u8>,
        new_slh_sig_pk: Vec<u8>,
        retire_old_at_ms: u64,
    ) -> Result<(), PinError> {
        if !self.active.contains_key(old_node_id) {
            return Err(PinError::UnknownNode(old_node_id.to_string()));
        }
        self.pin_dual(new_node_id, new_mlkem_pk, new_sig_pk, new_slh_sig_pk)?;
        if let Some(old) = self.active.get_mut(old_node_id) {
            old.retire_after_ms = Some(retire_old_at_ms);
        }
        Ok(())
    }

    pub fn schedule_retire(&mut self, node_id: &str, retire_at_ms: u64) -> Result<(), PinError> {
        let entry = self
            .active
            .get_mut(node_id)
            .ok_or_else(|| PinError::UnknownNode(node_id.to_string()))?;
        entry.retire_after_ms = Some(retire_at_ms);
        Ok(())
    }

    pub fn retire(&mut self, node_id: &str) -> Result<(), PinError> {
        if !self.active.contains_key(node_id) {
            return Err(PinError::UnknownNode(node_id.to_string()));
        }
        if self.active.len() <= 1 {
            return Err(PinError::LastActivePin);
        }
        if let Some(removed) = self.active.remove(node_id) {
            self.retired_nodes.insert(removed.node_id);
            self.retired_mlkem_pks.insert(removed.mlkem_pk);
            self.retired_sig_pks.insert(removed.sig_pk);
            if let Some(slh_pk) = removed.slh_sig_pk {
                self.retired_slh_pks.insert(slh_pk);
            }
        }
        Ok(())
    }

    pub fn retire_expired(&mut self, now_ms: u64) -> usize {
        let due: Vec<String> = self
            .active
            .values()
            .filter(|k| k.retire_after_ms.is_some_and(|t| t <= now_ms))
            .map(|k| k.node_id.clone())
            .collect();
        let mut count = 0;
        for id in due {
            if self.active.len() > 1 && self.retire(&id).is_ok() {
                count += 1;
            }
        }
        count
    }

    pub fn active_at(&self, node_id: &str, now_ms: u64) -> Option<&PinnedKey> {
        let pin = self.active.get(node_id)?;
        if pin.retire_after_ms.is_some_and(|t| t <= now_ms) && self.active.len() > 1 {
            return None;
        }
        Some(pin)
    }

    pub fn active_pins(&self, now_ms: u64) -> Vec<&PinnedKey> {
        let total = self.active.len();
        self.active
            .values()
            .filter(|p| !(total > 1 && p.retire_after_ms.is_some_and(|t| t <= now_ms)))
            .collect()
    }

    pub fn is_retired(&self, node_id: &str) -> bool {
        self.retired_nodes.contains(node_id)
    }
}
