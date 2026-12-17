//! Forward-secret single-use ephemeral `ML-KEM-768` bootstrap offers:
//! - **`VFS3` ([`CryptoProfile::PurePqc`], default)**: `SHA3-512` node IDs, fresh 32-byte
//!   `server_challenge`, and **dual-family post-quantum signatures** (`FIPS 204 ML-DSA-65` +
//!   `FIPS 205 SLH-DSA-SHAKE-192f`) over the exact same canonical offer bytes under
//!   [`pqc_sig::role::SignerRole::SentinelOffer`].
//! - **`VFS2` ([`CryptoProfile::Hybrid`], opt-in bridge)**: `SHA-256` node IDs + single-family
//!   `ML-DSA-65` signatures.

use pqc_sig::fips204::MlDsa65Keypair;
use pqc_sig::fips205::SlhDsaShake192fKeypair;
use pqc_sig::role::{SignerRole, SigningContext};
use pqc_sig::types::{SigAlgorithm, SigPublicKey, Signature};
use rand::rngs::OsRng;
use rand::RngCore;
use subtle::ConstantTimeEq;
use thiserror::Error;
use witan::CryptoProfile;

use crate::pin::PinnedSentinels;
use crate::tunnel::{
    SentinelKey, ML_DSA_65_SIG_LEN, ML_KEM_768_PK_LEN, SLH_DSA_SHAKE_192F_PK_LEN,
    SLH_DSA_SHAKE_192F_SIG_LEN,
};

/// Quantum-native wire magic (`PurePqc` `SHA3-512` 64-byte node IDs + dual `ML-DSA-65` & `SLH-DSA-SHAKE-192f` + `server_challenge`, default).
pub const OFFER_MAGIC_PQC: [u8; 4] = *b"VFS3";
/// Transitional wire magic (`Hybrid` `SHA-256` 32-byte node IDs).
pub const OFFER_MAGIC_HYBRID: [u8; 4] = *b"VFS2";
/// Default wire magic (`VFS3` `PurePqc`).
pub const OFFER_MAGIC: [u8; 4] = OFFER_MAGIC_PQC;

/// Quantum-native client preface requesting a fresh `VFS3` ephemeral offer over TCP before `VST3`.
pub const OFFER_REQUEST_PREFACE_PQC: &[u8; 6] = b"VFS3\r\n";
/// Transitional client preface requesting a `VFS2` ephemeral offer over TCP before `VST2`.
pub const OFFER_REQUEST_PREFACE_HYBRID: &[u8; 6] = b"VFS2\r\n";
/// Default client preface (`VFS3\r\n`).
pub const OFFER_REQUEST_PREFACE: &[u8; 6] = OFFER_REQUEST_PREFACE_PQC;

/// Transitional FIPS 204 domain-separation context for `ML-DSA-65` signatures over `VFS2` ephemeral offers.
pub const CTX_EPHEMERAL_OFFER_HYBRID: &[u8] = b"AETHEL_SENTINEL_EPH_PQC_V2";
/// Maximum number of active rotation signatures attached to a single offer.
pub const MAX_OFFER_SIGNATURES: usize = 4;
/// Maximum encoded `VFS3`/`VFS2` wire length (`256 KiB`, accommodating up to 4 dual `ML-DSA-65` + `SLH-DSA-SHAKE-192f` rotation co-signers).
pub const MAX_OFFER_WIRE_BYTES: usize = 256 * 1024;

/// Canonical role-bound [`SigningContext`] for `VFS3` pure-PQC dual-signed Sentinel offers.
pub const fn vfs3_offer_signing_context() -> SigningContext<'static> {
    SigningContext {
        protocol: "0x307.erand.sentinel",
        version: 3,
        network: "pqc-v3",
        role: SignerRole::SentinelOffer,
        object_type: "vfs3-ephemeral-offer",
    }
}

/// Errors produced when issuing, encoding, decoding, or verifying `VFS3`/`VFS2` offers.
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum OfferError {
    #[error("malformed VFS3/VFS2 ephemeral offer: {0}")]
    Malformed(String),
    #[error("ephemeral offer expired or outside clock skew window")]
    Expired,
    #[error("no dual/pinned signature on ephemeral offer matched an active pinned Sentinel")]
    Untrusted,
    #[error("per-IP or global ephemeral offer store capacity exceeded")]
    RateLimited,
    #[error("ML-DSA-65 / SLH-DSA-SHAKE-192f signing failed: {0}")]
    SigningFailed(String),
}

/// One Sentinel signature entry on an [`Offer`] (`ML-DSA-65` + mandatory `SLH-DSA-SHAKE-192f` on `VFS3`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OfferSignature {
    pub node_id: String,
    pub signature: Vec<u8>,
    pub slh_public_key: Option<Vec<u8>>,
    pub slh_signature: Option<Vec<u8>>,
}

/// Wire representation of a `VFS3` (`PurePqc` dual-signed + `server_challenge`) or `VFS2` (`Hybrid`)
/// multi-signed ephemeral `ML-KEM-768` offer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Offer {
    pub profile: CryptoProfile,
    pub offer_id: [u8; 16],
    /// Fresh 32-byte server challenge bound into `VFS3` offers (and downstream `VAT3` validator admission proofs).
    pub server_challenge: [u8; 32],
    pub issued_at_ms: u64,
    pub expires_at_ms: u64,
    pub ephemeral_mlkem_pk: Vec<u8>,
    pub signatures: Vec<OfferSignature>,
}

/// Verified ephemeral `ML-KEM-768` public key and fresh `server_challenge` ready for
/// [`crate::tunnel::client_connect_bootstrap_with_profile`] and `VAT3` admission binding.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedOffer {
    pub profile: CryptoProfile,
    pub offer_id: [u8; 16],
    pub server_challenge: [u8; 32],
    pub verified_by_node_id: String,
    pub ephemeral_mlkem_pk: Vec<u8>,
    pub expires_at_ms: u64,
    /// `true` when both `ML-DSA-65` and a pinned `SLH-DSA-SHAKE-192f` public key verified the offer.
    pub dual_verified: bool,
}

fn offer_magic_for(profile: CryptoProfile) -> [u8; 4] {
    match profile {
        CryptoProfile::PurePqc => OFFER_MAGIC_PQC,
        CryptoProfile::Hybrid => OFFER_MAGIC_HYBRID,
    }
}

fn canonical_signing_bytes(
    profile: CryptoProfile,
    offer_id: &[u8; 16],
    server_challenge: &[u8; 32],
    issued_at_ms: u64,
    expires_at_ms: u64,
    ephemeral_mlkem_pk: &[u8],
) -> Vec<u8> {
    let extra = if profile == CryptoProfile::PurePqc {
        32
    } else {
        0
    };
    let mut out = Vec::with_capacity(4 + 16 + extra + 8 + 8 + ephemeral_mlkem_pk.len());
    out.extend_from_slice(&offer_magic_for(profile));
    out.extend_from_slice(offer_id);
    if profile == CryptoProfile::PurePqc {
        out.extend_from_slice(server_challenge);
    }
    out.extend_from_slice(&issued_at_ms.to_be_bytes());
    out.extend_from_slice(&expires_at_ms.to_be_bytes());
    out.extend_from_slice(ephemeral_mlkem_pk);
    out
}

fn fresh_non_zero_challenge() -> [u8; 32] {
    let mut ch = [0u8; 32];
    loop {
        OsRng.fill_bytes(&mut ch);
        if ch.iter().any(|&b| b != 0) {
            return ch;
        }
    }
}

impl Offer {
    /// Signs a fresh [`CryptoProfile::PurePqc`] (`VFS3`) dual-signed offer over `ephemeral_mlkem_pk`
    /// with a freshly generated non-zero 32-byte `server_challenge` and every active [`SentinelKey`].
    pub fn sign_multi(
        signers: &[&SentinelKey],
        offer_id: [u8; 16],
        ephemeral_mlkem_pk: Vec<u8>,
        issued_at_ms: u64,
        expires_at_ms: u64,
    ) -> Result<Self, OfferError> {
        Self::sign_multi_with_challenge(
            CryptoProfile::PurePqc,
            signers,
            offer_id,
            fresh_non_zero_challenge(),
            ephemeral_mlkem_pk,
            issued_at_ms,
            expires_at_ms,
        )
    }

    /// Signs a fresh `VFS3` (`PurePqc`) or `VFS2` (`Hybrid`) offer under `profile` (minting a fresh
    /// 32-byte `server_challenge` for `PurePqc`).
    pub fn sign_multi_with_profile(
        profile: CryptoProfile,
        signers: &[&SentinelKey],
        offer_id: [u8; 16],
        ephemeral_mlkem_pk: Vec<u8>,
        issued_at_ms: u64,
        expires_at_ms: u64,
    ) -> Result<Self, OfferError> {
        let challenge = if profile == CryptoProfile::PurePqc {
            fresh_non_zero_challenge()
        } else {
            [0u8; 32]
        };
        Self::sign_multi_with_challenge(
            profile,
            signers,
            offer_id,
            challenge,
            ephemeral_mlkem_pk,
            issued_at_ms,
            expires_at_ms,
        )
    }

    /// Signs a fresh `VFS3` (`PurePqc` dual `ML-DSA-65` + `SLH-DSA-SHAKE-192f`) or `VFS2` (`Hybrid`)
    /// offer with an explicit `server_challenge`.
    pub fn sign_multi_with_challenge(
        profile: CryptoProfile,
        signers: &[&SentinelKey],
        offer_id: [u8; 16],
        server_challenge: [u8; 32],
        ephemeral_mlkem_pk: Vec<u8>,
        issued_at_ms: u64,
        expires_at_ms: u64,
    ) -> Result<Self, OfferError> {
        if !profile.is_compiled() {
            return Err(OfferError::Malformed(
                "hybrid profile requires the `hybrid` Cargo feature".into(),
            ));
        }
        if signers.is_empty() || signers.len() > MAX_OFFER_SIGNATURES {
            return Err(OfferError::Malformed(
                "signers count must be in 1..=MAX_OFFER_SIGNATURES".into(),
            ));
        }
        if ephemeral_mlkem_pk.len() != ML_KEM_768_PK_LEN {
            return Err(OfferError::Malformed(
                "invalid ephemeral ML-KEM-768 pk len".into(),
            ));
        }
        if profile == CryptoProfile::PurePqc && server_challenge == [0u8; 32] {
            return Err(OfferError::Malformed(
                "VFS3 server_challenge must be non-zero".into(),
            ));
        }
        let msg = canonical_signing_bytes(
            profile,
            &offer_id,
            &server_challenge,
            issued_at_ms,
            expires_at_ms,
            &ephemeral_mlkem_pk,
        );
        let v3_ctx = vfs3_offer_signing_context()
            .to_fips_context()
            .map_err(|e| OfferError::Malformed(e.to_string()))?;

        let mut signatures = Vec::with_capacity(signers.len());
        for s in signers {
            let node_id = s
                .node_id_for_profile(profile)
                .map_err(|e| OfferError::Malformed(e.to_string()))?;
            match profile {
                CryptoProfile::PurePqc => {
                    let slh_kp = s.slh_dsa_keypair().ok_or_else(|| {
                        OfferError::SigningFailed(
                            "PurePqc VFS3 offer requires SentinelKey with SLH-DSA-SHAKE-192f keypair"
                                .into(),
                        )
                    })?;
                    let ml_sig = s
                        .ml_dsa_keypair()
                        .sign_ctx(&mut OsRng, &v3_ctx, &msg)
                        .map_err(|e| OfferError::SigningFailed(e.to_string()))?;
                    let slh_sig = slh_kp
                        .sign_ctx(&mut OsRng, &v3_ctx, &msg)
                        .map_err(|e| OfferError::SigningFailed(e.to_string()))?;
                    signatures.push(OfferSignature {
                        node_id,
                        signature: ml_sig.bytes,
                        slh_public_key: Some(slh_kp.public_key().bytes),
                        slh_signature: Some(slh_sig.bytes),
                    });
                }
                CryptoProfile::Hybrid => {
                    let ml_sig = s
                        .ml_dsa_keypair()
                        .sign_ctx(&mut OsRng, CTX_EPHEMERAL_OFFER_HYBRID, &msg)
                        .map_err(|e| OfferError::SigningFailed(e.to_string()))?;
                    signatures.push(OfferSignature {
                        node_id,
                        signature: ml_sig.bytes,
                        slh_public_key: None,
                        slh_signature: None,
                    });
                }
            }
        }
        Ok(Self {
            profile,
            offer_id,
            server_challenge: if profile == CryptoProfile::PurePqc {
                server_challenge
            } else {
                [0u8; 32]
            },
            issued_at_ms,
            expires_at_ms,
            ephemeral_mlkem_pk,
            signatures,
        })
    }

    /// Encodes the `VFS3`/`VFS2` offer into deterministic binary wire bytes.
    pub fn encode(&self) -> Result<Vec<u8>, OfferError> {
        if self.ephemeral_mlkem_pk.len() != ML_KEM_768_PK_LEN {
            return Err(OfferError::Malformed("bad ML-KEM-768 pk length".into()));
        }
        if self.signatures.is_empty() || self.signatures.len() > MAX_OFFER_SIGNATURES {
            return Err(OfferError::Malformed("bad signature count".into()));
        }
        let id_len = self.profile.digest_len();
        let (challenge_len, per_sig) = match self.profile {
            CryptoProfile::PurePqc => {
                if self.server_challenge == [0u8; 32] {
                    return Err(OfferError::Malformed(
                        "VFS3 server_challenge must be non-zero".into(),
                    ));
                }
                (
                    32usize,
                    id_len
                        + ML_DSA_65_SIG_LEN
                        + SLH_DSA_SHAKE_192F_PK_LEN
                        + SLH_DSA_SHAKE_192F_SIG_LEN,
                )
            }
            CryptoProfile::Hybrid => (0usize, id_len + ML_DSA_65_SIG_LEN),
        };
        let mut buf = Vec::with_capacity(
            4 + 16
                + challenge_len
                + 8
                + 8
                + ML_KEM_768_PK_LEN
                + 1
                + self.signatures.len() * per_sig,
        );
        buf.extend_from_slice(&offer_magic_for(self.profile));
        buf.extend_from_slice(&self.offer_id);
        if self.profile == CryptoProfile::PurePqc {
            buf.extend_from_slice(&self.server_challenge);
        }
        buf.extend_from_slice(&self.issued_at_ms.to_be_bytes());
        buf.extend_from_slice(&self.expires_at_ms.to_be_bytes());
        buf.extend_from_slice(&self.ephemeral_mlkem_pk);
        buf.push(self.signatures.len() as u8);
        for s in &self.signatures {
            let id_bytes = hex::decode(&s.node_id)
                .map_err(|_| OfferError::Malformed("node_id must be valid hex".into()))?;
            if id_bytes.len() != id_len || s.signature.len() != ML_DSA_65_SIG_LEN {
                return Err(OfferError::Malformed(
                    "bad node_id or ML-DSA-65 sig len".into(),
                ));
            }
            buf.extend_from_slice(&id_bytes);
            buf.extend_from_slice(&s.signature);
            if self.profile == CryptoProfile::PurePqc {
                let (Some(slh_pk), Some(slh_sig)) = (&s.slh_public_key, &s.slh_signature) else {
                    return Err(OfferError::Malformed(
                        "VFS3 offer missing SLH-DSA-SHAKE-192f key or signature".into(),
                    ));
                };
                if slh_pk.len() != SLH_DSA_SHAKE_192F_PK_LEN
                    || slh_sig.len() != SLH_DSA_SHAKE_192F_SIG_LEN
                {
                    return Err(OfferError::Malformed(
                        "bad SLH-DSA-SHAKE-192f pk or sig len".into(),
                    ));
                }
                buf.extend_from_slice(slh_pk);
                buf.extend_from_slice(slh_sig);
            }
        }
        Ok(buf)
    }

    /// Decodes a `VFS3` (`PurePqc` dual-signed + `server_challenge`) or `VFS2` (`Hybrid`) offer from wire bytes.
    pub fn decode(bytes: &[u8]) -> Result<Self, OfferError> {
        if bytes.len() < 4 || bytes.len() > MAX_OFFER_WIRE_BYTES {
            return Err(OfferError::Malformed("invalid VFS3/VFS2 length".into()));
        }
        let profile = if bytes[..4] == OFFER_MAGIC_PQC {
            CryptoProfile::PurePqc
        } else if bytes[..4] == OFFER_MAGIC_HYBRID {
            #[cfg(feature = "hybrid")]
            {
                CryptoProfile::Hybrid
            }
            #[cfg(not(feature = "hybrid"))]
            {
                return Err(OfferError::Malformed(
                    "VFS2 hybrid offer requires the `hybrid` Cargo feature".into(),
                ));
            }
        } else {
            return Err(OfferError::Malformed("bad VFS3/VFS2 magic".into()));
        };

        let challenge_len = if profile == CryptoProfile::PurePqc {
            32usize
        } else {
            0usize
        };
        let header_len = 4 + 16 + challenge_len + 8 + 8 + ML_KEM_768_PK_LEN + 1;
        if bytes.len() < header_len {
            return Err(OfferError::Malformed("truncated VFS3/VFS2 header".into()));
        }
        let offer_id: [u8; 16] = bytes[4..20]
            .try_into()
            .map_err(|_| OfferError::Malformed("bad offer_id".into()))?;
        let (server_challenge, ts_off) = if profile == CryptoProfile::PurePqc {
            let ch: [u8; 32] = bytes[20..52]
                .try_into()
                .map_err(|_| OfferError::Malformed("bad server_challenge".into()))?;
            if ch == [0u8; 32] {
                return Err(OfferError::Malformed(
                    "VFS3 server_challenge must be non-zero".into(),
                ));
            }
            (ch, 52usize)
        } else {
            ([0u8; 32], 20usize)
        };
        let issued_at_ms = u64::from_be_bytes(bytes[ts_off..ts_off + 8].try_into().unwrap());
        let expires_at_ms = u64::from_be_bytes(bytes[ts_off + 8..ts_off + 16].try_into().unwrap());
        let pk_off = ts_off + 16;
        let ephemeral_mlkem_pk = bytes[pk_off..pk_off + ML_KEM_768_PK_LEN].to_vec();
        let sig_count = bytes[pk_off + ML_KEM_768_PK_LEN] as usize;
        if sig_count == 0 || sig_count > MAX_OFFER_SIGNATURES {
            return Err(OfferError::Malformed("invalid signature count".into()));
        }
        let id_len = profile.digest_len();
        let per_sig = match profile {
            CryptoProfile::PurePqc => {
                id_len + ML_DSA_65_SIG_LEN + SLH_DSA_SHAKE_192F_PK_LEN + SLH_DSA_SHAKE_192F_SIG_LEN
            }
            CryptoProfile::Hybrid => id_len + ML_DSA_65_SIG_LEN,
        };
        if bytes.len() != header_len + sig_count * per_sig {
            return Err(OfferError::Malformed(
                "offer trailing or truncated bytes".into(),
            ));
        }
        let mut signatures = Vec::with_capacity(sig_count);
        let mut pos = header_len;
        for _ in 0..sig_count {
            let node_id = hex::encode(&bytes[pos..pos + id_len]);
            let ml_off = pos + id_len;
            let signature = bytes[ml_off..ml_off + ML_DSA_65_SIG_LEN].to_vec();
            let (slh_public_key, slh_signature) = if profile == CryptoProfile::PurePqc {
                let spk_off = ml_off + ML_DSA_65_SIG_LEN;
                let ssig_off = spk_off + SLH_DSA_SHAKE_192F_PK_LEN;
                (
                    Some(bytes[spk_off..ssig_off].to_vec()),
                    Some(bytes[ssig_off..pos + per_sig].to_vec()),
                )
            } else {
                (None, None)
            };
            signatures.push(OfferSignature {
                node_id,
                signature,
                slh_public_key,
                slh_signature,
            });
            pos += per_sig;
        }
        Ok(Self {
            profile,
            offer_id,
            server_challenge,
            issued_at_ms,
            expires_at_ms,
            ephemeral_mlkem_pk,
            signatures,
        })
    }

    /// Verifies freshness and requires both `ML-DSA-65` and `SLH-DSA-SHAKE-192f` to verify on
    /// `VFS3` (`PurePqc`), or `ML-DSA-65` on `VFS2` (`Hybrid`), against an active pin in `pins`.
    pub fn verify(
        &self,
        pins: &PinnedSentinels,
        now_ms: u64,
        clock_skew_ms: u64,
    ) -> Result<VerifiedOffer, OfferError> {
        self.verify_internal(pins, now_ms, clock_skew_ms, false)
    }

    /// Strict dual-pinned verification: requires `VFS3` (`PurePqc`) AND requires the matching
    /// [`crate::pin::PinnedKey`] to carry a pinned `SLH-DSA-SHAKE-192f` public key (`pin_dual` /
    /// `pin_sentinel` / `apply_transparency_event`), rejecting single-key pins!
    pub fn verify_require_dual(
        &self,
        pins: &PinnedSentinels,
        now_ms: u64,
        clock_skew_ms: u64,
    ) -> Result<VerifiedOffer, OfferError> {
        if self.profile != CryptoProfile::PurePqc {
            return Err(OfferError::Untrusted);
        }
        self.verify_internal(pins, now_ms, clock_skew_ms, true)
    }

    fn verify_internal(
        &self,
        pins: &PinnedSentinels,
        now_ms: u64,
        clock_skew_ms: u64,
        require_dual_pin: bool,
    ) -> Result<VerifiedOffer, OfferError> {
        if self.expires_at_ms <= self.issued_at_ms {
            return Err(OfferError::Malformed(
                "expires_at_ms <= issued_at_ms".into(),
            ));
        }
        if self.profile == CryptoProfile::PurePqc && self.server_challenge == [0u8; 32] {
            return Err(OfferError::Malformed(
                "VFS3 server_challenge must be non-zero".into(),
            ));
        }
        if now_ms > self.expires_at_ms.saturating_add(clock_skew_ms)
            || self.issued_at_ms > now_ms.saturating_add(clock_skew_ms)
        {
            return Err(OfferError::Expired);
        }
        let msg = canonical_signing_bytes(
            self.profile,
            &self.offer_id,
            &self.server_challenge,
            self.issued_at_ms,
            self.expires_at_ms,
            &self.ephemeral_mlkem_pk,
        );
        let v3_ctx = vfs3_offer_signing_context()
            .to_fips_context()
            .map_err(|e| OfferError::Malformed(e.to_string()))?;

        for entry in &self.signatures {
            let Some(pin) = pins.active_at(&entry.node_id, now_ms) else {
                continue;
            };
            match self.profile {
                CryptoProfile::PurePqc => {
                    let (Some(entry_slh_pk), Some(entry_slh_sig)) =
                        (&entry.slh_public_key, &entry.slh_signature)
                    else {
                        return Err(OfferError::Malformed(
                            "VFS3 offer missing SLH-DSA-SHAKE-192f signature".into(),
                        ));
                    };
                    if entry_slh_pk.len() != SLH_DSA_SHAKE_192F_PK_LEN
                        || entry_slh_sig.len() != SLH_DSA_SHAKE_192F_SIG_LEN
                    {
                        return Err(OfferError::Malformed(
                            "VFS3 offer invalid SLH-DSA-SHAKE-192f key or sig length".into(),
                        ));
                    }
                    let dual_pinned = if let Some(pinned_slh_pk) = pin.slh_sig_pk.as_ref() {
                        if pinned_slh_pk.len() != entry_slh_pk.len()
                            || !bool::from(pinned_slh_pk.as_slice().ct_eq(entry_slh_pk.as_slice()))
                        {
                            continue;
                        }
                        true
                    } else if require_dual_pin {
                        continue;
                    } else {
                        false
                    };

                    let ml_pk = SigPublicKey::new(SigAlgorithm::MlDsa65, pin.sig_pk.clone());
                    let ml_sig = Signature::new(SigAlgorithm::MlDsa65, entry.signature.clone());
                    if MlDsa65Keypair::verify_ctx(&ml_pk, &v3_ctx, &msg, &ml_sig).is_err() {
                        continue;
                    }
                    let slh_pk =
                        SigPublicKey::new(SigAlgorithm::SlhDsaShake192f, entry_slh_pk.clone());
                    let slh_sig =
                        Signature::new(SigAlgorithm::SlhDsaShake192f, entry_slh_sig.clone());
                    if SlhDsaShake192fKeypair::verify_ctx(&slh_pk, &v3_ctx, &msg, &slh_sig).is_ok()
                    {
                        return Ok(VerifiedOffer {
                            profile: self.profile,
                            offer_id: self.offer_id,
                            server_challenge: self.server_challenge,
                            verified_by_node_id: pin.node_id.clone(),
                            ephemeral_mlkem_pk: self.ephemeral_mlkem_pk.clone(),
                            expires_at_ms: self.expires_at_ms,
                            dual_verified: dual_pinned,
                        });
                    }
                }
                CryptoProfile::Hybrid => {
                    let pk = SigPublicKey::new(SigAlgorithm::MlDsa65, pin.sig_pk.clone());
                    let sig = Signature::new(SigAlgorithm::MlDsa65, entry.signature.clone());
                    if MlDsa65Keypair::verify_ctx(&pk, CTX_EPHEMERAL_OFFER_HYBRID, &msg, &sig)
                        .is_ok()
                    {
                        return Ok(VerifiedOffer {
                            profile: self.profile,
                            offer_id: self.offer_id,
                            server_challenge: [0u8; 32],
                            verified_by_node_id: pin.node_id.clone(),
                            ephemeral_mlkem_pk: self.ephemeral_mlkem_pk.clone(),
                            expires_at_ms: self.expires_at_ms,
                            dual_verified: false,
                        });
                    }
                }
            }
        }
        Err(OfferError::Untrusted)
    }
}
