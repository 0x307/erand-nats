//! Unified Post-Quantum Tunnel Transport (`pqc-kem` `ML-KEM-768` + `ChaCha20-Poly1305`),
//! supporting both:
//! - **`VST3` ([`CryptoProfile::PurePqc`], default)**: FIPS 202 `SHA3-512` node IDs + `SHAKE-256`
//!   session key derivation (zero SHA-2 anywhere).
//! - **`VST2` ([`CryptoProfile::Hybrid`], opt-in bridge behind `hybrid` feature)**: `SHA-256` node IDs +
//!   `HKDF-SHA256` session key derivation.

use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{ChaCha20Poly1305, Key, Nonce};
use pqc_certs::profile::{kmac256_kem_kdf, KemKdfRole};
use pqc_kem::fips203::MlKem768Keypair;
use pqc_kem::types::{KemAlgorithm, KemCiphertext, KemPublicKey};
use pqc_sig::dual::{DualPolicy, DualPublicKey};
use pqc_sig::fips204::MlDsa65Keypair;
use pqc_sig::fips205::SlhDsaShake192fKeypair;
use rand::rngs::OsRng;
use rand::RngCore;
use thiserror::Error;
use witan::profile::sha3_512_concat;
use witan::CryptoProfile;
#[cfg(feature = "hybrid")]
use zeroize::Zeroizing;

/// Conservative default rekey threshold: 2^28 messages per direction under one tunnel key.
pub const REKEY_THRESHOLD_MESSAGES: u64 = 1 << 28;

/// Quantum-native FIPS 202 `SHAKE-256` tunnel bootstrap magic (`VST3`, default).
pub const TUNNEL_MAGIC_PQC: [u8; 4] = *b"VST3";
/// Transitional `HKDF-SHA256` tunnel bootstrap magic (`VST2`, `hybrid` bridge).
pub const TUNNEL_MAGIC_HYBRID: [u8; 4] = *b"VST2";
/// Default tunnel bootstrap magic (`VST3` `PurePqc`).
pub const TUNNEL_MAGIC: [u8; 4] = TUNNEL_MAGIC_PQC;
/// Flag: bootstrap encapsulates to the Sentinel's static `ML-KEM-768` key.
pub const FLAG_STATIC_KEM: u8 = 0x00;
/// Flag: bootstrap encapsulates to a single-use `VFS3`/`VFS2` ephemeral `ML-KEM-768` offer key.
pub const FLAG_EPHEMERAL_OFFER: u8 = 0x01;

/// FIPS 203 `ML-KEM-768` public encapsulation key byte length.
pub const ML_KEM_768_PK_LEN: usize = 1184;
/// FIPS 203 `ML-KEM-768` secret seed (`d || z`) byte length.
pub const ML_KEM_768_SEED_LEN: usize = 64;
/// FIPS 203 `ML-KEM-768` ciphertext byte length.
pub const ML_KEM_768_CT_LEN: usize = 1088;
/// FIPS 204 `ML-DSA-65` public verification key byte length.
pub const ML_DSA_65_PK_LEN: usize = 1952;
/// FIPS 204 `ML-DSA-65` signature byte length.
pub const ML_DSA_65_SIG_LEN: usize = 3309;
/// FIPS 205 `SLH-DSA-SHAKE-192f` public verification key byte length.
pub const SLH_DSA_SHAKE_192F_PK_LEN: usize = 48;
/// FIPS 205 `SLH-DSA-SHAKE-192f` signature byte length.
pub const SLH_DSA_SHAKE_192F_SIG_LEN: usize = 35_664;

/// Exact byte length of a static `VST3`/`VST2` bootstrap frame (`1111` bytes).
pub const STATIC_BOOTSTRAP_LEN: usize = 4 + 1 + 16 + 2 + ML_KEM_768_CT_LEN;
/// Exact byte length of an ephemeral-offer `VST3`/`VST2` bootstrap frame (`1127` bytes).
pub const EPHEMERAL_BOOTSTRAP_LEN: usize = STATIC_BOOTSTRAP_LEN + 16;

const AEAD_TAG_LEN: usize = 16;
const DIR_C2S_PQC: [u8; 4] = *b"C2S3";
const DIR_S2C_PQC: [u8; 4] = *b"S2C3";
#[cfg(feature = "hybrid")]
const DIR_C2S_HYBRID: [u8; 4] = *b"C2S2";
#[cfg(feature = "hybrid")]
const DIR_S2C_HYBRID: [u8; 4] = *b"S2C2";
const KMAC256_VST3_DOMAIN: &[u8] = b"0x307.erand.vst3.sp800-227.v3";
#[cfg(feature = "hybrid")]
const HKDF_SALT: &[u8] = b"AETHEL_SENTINEL_PQC_TUNNEL_SALT_V2";
#[cfg(feature = "hybrid")]
const HKDF_INFO_PREFIX: &[u8] = b"AETHEL_SENTINEL_PQC_TUNNEL_AEAD_V2";

/// Errors returned by tunnel key management, handshake, and record framing.
#[derive(Debug, Error, PartialEq, Eq, Clone)]
pub enum TunnelError {
    #[error("invalid ML-KEM-768 or ML-DSA-65 key material: {0}")]
    InvalidKey(String),
    #[error("malformed VST2 bootstrap frame: {0}")]
    MalformedBootstrap(String),
    #[error("replayed VST2 tunnel bootstrap rejected")]
    BootstrapReplay,
    #[error("bootstrap replay cache saturated or persistence I/O failed (fail-closed): {0}")]
    ReplayCacheUnavailable(String),
    #[error("unknown, expired, or already-consumed ephemeral offer")]
    InvalidEphemeralOffer,
    #[error("AEAD decryption or record authentication failed")]
    AeadRejected,
    #[error("out-of-order or replayed record sequence number (expected {expected}, got {got})")]
    SequenceViolation { expected: u64, got: u64 },
    #[error("record size {got} exceeds maximum tunnel record payload {max}")]
    RecordTooLarge { got: usize, max: usize },
    #[error("directional session frame budget ({max}) exhausted; reconnect to rekey")]
    FrameBudgetExhausted { max: u64 },
}

/// Per-session record framing and rekey limits.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TunnelLimits {
    /// Maximum decrypted plaintext bytes in a single AEAD record.
    pub max_record_plaintext: usize,
    /// Maximum frames permitted in either direction before forcing session termination/rekey.
    pub max_frames_per_direction: u64,
}

impl Default for TunnelLimits {
    fn default() -> Self {
        Self {
            max_record_plaintext: 1024 * 1024 + 4096,
            max_frames_per_direction: REKEY_THRESHOLD_MESSAGES,
        }
    }
}

/// Derives the quantum-native FIPS 202 `SHA3-512` (`128`-hex-char) Sentinel node identifier
/// binding both the `1184`-byte `ML-KEM-768` key and the `1952`-byte `ML-DSA-65` key.
pub fn sentinel_node_id_pqc(mlkem_pk: &[u8], sig_pk: &[u8]) -> Result<String, TunnelError> {
    if mlkem_pk.len() != ML_KEM_768_PK_LEN {
        return Err(TunnelError::InvalidKey(format!(
            "ML-KEM-768 public key must be {ML_KEM_768_PK_LEN} bytes, got {}",
            mlkem_pk.len()
        )));
    }
    if sig_pk.len() != ML_DSA_65_PK_LEN {
        return Err(TunnelError::InvalidKey(format!(
            "ML-DSA-65 public key must be {ML_DSA_65_PK_LEN} bytes, got {}",
            sig_pk.len()
        )));
    }
    Ok(hex::encode(sha3_512_concat(&[
        b"AETHEL_SENTINEL_PQC_ID_V3",
        mlkem_pk,
        sig_pk,
    ])))
}

/// Derives the legacy hybrid v1 Sentinel node identifier (`SHA-256`, `hybrid` feature).
#[cfg(feature = "hybrid")]
pub fn sentinel_node_id(mlkem_pk: &[u8]) -> Result<String, TunnelError> {
    if mlkem_pk.len() != ML_KEM_768_PK_LEN {
        return Err(TunnelError::InvalidKey(format!(
            "ML-KEM-768 public key must be {ML_KEM_768_PK_LEN} bytes, got {}",
            mlkem_pk.len()
        )));
    }
    Ok(hex::encode(witan::profile::sha256_concat(&[
        b"AETHEL_SENTINEL_PQC_ID_V1",
        mlkem_pk,
    ])))
}

/// Derives the transitional hybrid v2 Sentinel node identifier (`SHA-256`, `64` hex chars, `hybrid` feature).
#[cfg(feature = "hybrid")]
pub fn sentinel_node_id_v2(mlkem_pk: &[u8], sig_pk: &[u8]) -> Result<String, TunnelError> {
    if mlkem_pk.len() != ML_KEM_768_PK_LEN {
        return Err(TunnelError::InvalidKey(format!(
            "ML-KEM-768 public key must be {ML_KEM_768_PK_LEN} bytes, got {}",
            mlkem_pk.len()
        )));
    }
    if sig_pk.len() != ML_DSA_65_PK_LEN {
        return Err(TunnelError::InvalidKey(format!(
            "ML-DSA-65 public key must be {ML_DSA_65_PK_LEN} bytes, got {}",
            sig_pk.len()
        )));
    }
    Ok(hex::encode(witan::profile::sha256_concat(&[
        b"AETHEL_SENTINEL_PQC_ID_V2",
        mlkem_pk,
        sig_pk,
    ])))
}

/// Profile-dispatched Sentinel node identifier (`128`-char `SHA3-512` for `PurePqc`, `64`-char `SHA-256` for `Hybrid`).
pub fn sentinel_node_id_for(
    profile: CryptoProfile,
    mlkem_pk: &[u8],
    sig_pk: &[u8],
) -> Result<String, TunnelError> {
    match profile {
        CryptoProfile::PurePqc => sentinel_node_id_pqc(mlkem_pk, sig_pk),
        #[cfg(feature = "hybrid")]
        CryptoProfile::Hybrid => sentinel_node_id_v2(mlkem_pk, sig_pk),
        #[cfg(not(feature = "hybrid"))]
        CryptoProfile::Hybrid => Err(TunnelError::InvalidKey(
            "hybrid profile requires the `hybrid` Cargo feature".into(),
        )),
    }
}

/// Derives the quantum-native FIPS 202 `SHA3-512` (`128`-hex-char) dual-family Sentinel node
/// identifier binding the `1184`-byte `ML-KEM-768` key, `1952`-byte `ML-DSA-65` key, and
/// `48`-byte `SLH-DSA-SHAKE-192f` key.
pub fn sentinel_dual_node_id_pqc(
    mlkem_pk: &[u8],
    sig_pk: &[u8],
    slh_pk: &[u8],
) -> Result<String, TunnelError> {
    if mlkem_pk.len() != ML_KEM_768_PK_LEN {
        return Err(TunnelError::InvalidKey(format!(
            "ML-KEM-768 public key must be {ML_KEM_768_PK_LEN} bytes, got {}",
            mlkem_pk.len()
        )));
    }
    if sig_pk.len() != ML_DSA_65_PK_LEN {
        return Err(TunnelError::InvalidKey(format!(
            "ML-DSA-65 public key must be {ML_DSA_65_PK_LEN} bytes, got {}",
            sig_pk.len()
        )));
    }
    if slh_pk.len() != SLH_DSA_SHAKE_192F_PK_LEN {
        return Err(TunnelError::InvalidKey(format!(
            "SLH-DSA-SHAKE-192f public key must be {SLH_DSA_SHAKE_192F_PK_LEN} bytes, got {}",
            slh_pk.len()
        )));
    }
    Ok(hex::encode(sha3_512_concat(&[
        b"AETHEL_SENTINEL_PQC_DUAL_ID_V3",
        mlkem_pk,
        sig_pk,
        slh_pk,
    ])))
}

/// Complete pure-PQC Sentinel identity (`pqc-kem` `ML-KEM-768` tunnel key + `pqc-sig` `ML-DSA-65`
/// lattice signing key + `SLH-DSA-SHAKE-192f` stateless hash-based signing key).
pub struct SentinelKey {
    profile: CryptoProfile,
    kem: MlKem768Keypair,
    kem_pk_bytes: Vec<u8>,
    sig: MlDsa65Keypair,
    sig_pk_bytes: Vec<u8>,
    slh: Option<SlhDsaShake192fKeypair>,
    slh_pk_bytes: Option<Vec<u8>>,
    node_id: String,
    dual_node_id: Option<String>,
}

impl std::fmt::Debug for SentinelKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SentinelKey")
            .field("node_id", &self.node_id)
            .field("dual_node_id", &self.dual_node_id)
            .field("profile", &self.profile)
            .field("has_slh_dsa", &self.slh.is_some())
            .finish_non_exhaustive()
    }
}

impl SentinelKey {
    /// Generates a fresh pure-PQC dual-family Sentinel identity ([`CryptoProfile::PurePqc`])
    /// via `pqc-kem` (`ML-KEM-768`) & `pqc-sig` (`ML-DSA-65` + `SLH-DSA-SHAKE-192f`).
    pub fn generate() -> Result<Self, TunnelError> {
        Self::generate_with_profile(CryptoProfile::PurePqc)
    }

    /// Generates a fresh Sentinel identity under `profile`.
    pub fn generate_with_profile(profile: CryptoProfile) -> Result<Self, TunnelError> {
        let kem = MlKem768Keypair::generate(&mut OsRng)
            .map_err(|e| TunnelError::InvalidKey(e.to_string()))?;
        let sig = MlDsa65Keypair::generate(&mut OsRng)
            .map_err(|e| TunnelError::InvalidKey(e.to_string()))?;
        let (slh, slh_pk_bytes) = if profile == CryptoProfile::PurePqc {
            let s = SlhDsaShake192fKeypair::generate(&mut OsRng)
                .map_err(|e| TunnelError::InvalidKey(e.to_string()))?;
            let pk = s.public_key().bytes;
            (Some(s), Some(pk))
        } else {
            (None, None)
        };
        let kem_pk_bytes = kem.public_key().bytes;
        let sig_pk_bytes = sig.public_key().bytes;
        let node_id = sentinel_node_id_for(profile, &kem_pk_bytes, &sig_pk_bytes)?;
        let dual_node_id = match slh_pk_bytes.as_deref() {
            Some(slh_pk) => Some(sentinel_dual_node_id_pqc(
                &kem_pk_bytes,
                &sig_pk_bytes,
                slh_pk,
            )?),
            None => None,
        };
        Ok(Self {
            profile,
            kem,
            kem_pk_bytes,
            sig,
            sig_pk_bytes,
            slh,
            slh_pk_bytes,
            node_id,
            dual_node_id,
        })
    }

    /// Reconstructs a pure-PQC dual-family [`SentinelKey`] from explicit `ML-KEM-768`, `ML-DSA-65`,
    /// and `SLH-DSA-SHAKE-192f` components stored in separate custody domains.
    pub fn from_dual_parts(
        kem_seed: &[u8; ML_KEM_768_SEED_LEN],
        sig: MlDsa65Keypair,
        slh: SlhDsaShake192fKeypair,
    ) -> Result<Self, TunnelError> {
        let kem = MlKem768Keypair::from_secret_key_bytes(kem_seed)
            .map_err(|e| TunnelError::InvalidKey(e.to_string()))?;
        let kem_pk_bytes = kem.public_key().bytes;
        let sig_pk_bytes = sig.public_key().bytes;
        let slh_pk_bytes = slh.public_key().bytes;
        let node_id = sentinel_node_id_pqc(&kem_pk_bytes, &sig_pk_bytes)?;
        let dual_node_id = sentinel_dual_node_id_pqc(&kem_pk_bytes, &sig_pk_bytes, &slh_pk_bytes)?;
        Ok(Self {
            profile: CryptoProfile::PurePqc,
            kem,
            kem_pk_bytes,
            sig,
            sig_pk_bytes,
            slh: Some(slh),
            slh_pk_bytes: Some(slh_pk_bytes),
            node_id,
            dual_node_id: Some(dual_node_id),
        })
    }

    /// Reconstructs a [`SentinelKey`] under [`CryptoProfile::PurePqc`] from a `64`-byte `ML-KEM-768` seed and an `MlDsa65Keypair`
    /// (minting an independent `SLH-DSA-SHAKE-192f` co-signing keypair via `OsRng`).
    pub fn from_parts(
        kem_seed: &[u8; ML_KEM_768_SEED_LEN],
        sig: MlDsa65Keypair,
    ) -> Result<Self, TunnelError> {
        Self::from_parts_with_profile(kem_seed, sig, CryptoProfile::PurePqc)
    }

    /// Reconstructs a [`SentinelKey`] under `profile`.
    pub fn from_parts_with_profile(
        kem_seed: &[u8; ML_KEM_768_SEED_LEN],
        sig: MlDsa65Keypair,
        profile: CryptoProfile,
    ) -> Result<Self, TunnelError> {
        let kem = MlKem768Keypair::from_secret_key_bytes(kem_seed)
            .map_err(|e| TunnelError::InvalidKey(e.to_string()))?;
        let (slh, slh_pk_bytes) = if profile == CryptoProfile::PurePqc {
            let s = SlhDsaShake192fKeypair::generate(&mut OsRng)
                .map_err(|e| TunnelError::InvalidKey(e.to_string()))?;
            let pk = s.public_key().bytes;
            (Some(s), Some(pk))
        } else {
            (None, None)
        };
        let kem_pk_bytes = kem.public_key().bytes;
        let sig_pk_bytes = sig.public_key().bytes;
        let node_id = sentinel_node_id_for(profile, &kem_pk_bytes, &sig_pk_bytes)?;
        let dual_node_id = match slh_pk_bytes.as_deref() {
            Some(slh_pk) => Some(sentinel_dual_node_id_pqc(
                &kem_pk_bytes,
                &sig_pk_bytes,
                slh_pk,
            )?),
            None => None,
        };
        Ok(Self {
            profile,
            kem,
            kem_pk_bytes,
            sig,
            sig_pk_bytes,
            slh,
            slh_pk_bytes,
            node_id,
            dual_node_id,
        })
    }

    pub const fn profile(&self) -> CryptoProfile {
        self.profile
    }

    /// Derives this keypair's node ID under `profile` (useful when co-signing bridge offers).
    pub fn node_id_for_profile(&self, profile: CryptoProfile) -> Result<String, TunnelError> {
        sentinel_node_id_for(profile, &self.kem_pk_bytes, &self.sig_pk_bytes)
    }

    /// Canonical `node_id` (`128`-hex-char `SHA3-512` in `PurePqc`, `64`-hex-char `SHA-256` in `Hybrid`).
    pub fn node_id(&self) -> &str {
        &self.node_id
    }

    /// Dual-family `128`-hex-char `SHA3-512` `node_id` binding `(mlkem_pk, ml_dsa_pk, slh_dsa_pk)`.
    pub fn dual_node_id(&self) -> Option<&str> {
        self.dual_node_id.as_deref()
    }

    /// Returns the `1184`-byte `ML-KEM-768` public encapsulation key slice.
    pub fn mlkem_public_key(&self) -> &[u8] {
        &self.kem_pk_bytes
    }

    /// Returns the `pqc_kem::types::KemPublicKey` (`ML-KEM-768`).
    pub fn kem_public_key(&self) -> KemPublicKey {
        self.kem.public_key()
    }

    /// Returns the `1952`-byte `ML-DSA-65` public verification key slice.
    pub fn sig_public_key(&self) -> &[u8] {
        &self.sig_pk_bytes
    }

    /// Returns the `48`-byte `SLH-DSA-SHAKE-192f` public verification key slice (present on `PurePqc` Sentinels).
    pub fn slh_public_key(&self) -> Option<&[u8]> {
        self.slh_pk_bytes.as_deref()
    }

    /// Returns the `pqc_sig::dual::DualPublicKey` (`ML-DSA-65` + `SLH-DSA-SHAKE-192f`) when running `PurePqc`.
    pub fn dual_public_key(&self) -> Option<DualPublicKey> {
        let slh = self.slh.as_ref()?;
        DualPublicKey::new(
            self.sig.public_key(),
            slh.public_key(),
            DualPolicy::PureShakeLevel3,
        )
        .ok()
    }

    /// Borrows the underlying `ML-DSA-65` keypair.
    pub fn ml_dsa_keypair(&self) -> &MlDsa65Keypair {
        &self.sig
    }

    /// Borrows the underlying `SLH-DSA-SHAKE-192f` keypair (present on `PurePqc` Sentinels).
    pub fn slh_dsa_keypair(&self) -> Option<&SlhDsaShake192fKeypair> {
        self.slh.as_ref()
    }

    /// Borrows the underlying `pqc_kem::fips203::MlKem768Keypair`.
    pub fn kem_keypair(&self) -> &MlKem768Keypair {
        &self.kem
    }

    /// Accepts a static `VST2` bootstrap frame against this Sentinel's static `ML-KEM-768` key.
    pub fn accept_static_bootstrap_raw(
        &self,
        bootstrap: &[u8],
        limits: TunnelLimits,
    ) -> Result<TunnelSession, TunnelError> {
        server_accept_static(&self.kem, bootstrap, limits)
    }
}

/// Parsed fields of a `VST3` (`PurePqc`) or `VST2` (`Hybrid`) wire bootstrap frame.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedBootstrap {
    pub profile: CryptoProfile,
    pub flags: u8,
    pub client_nonce: [u8; 16],
    pub offer_id: Option<[u8; 16]>,
    pub ciphertext: Vec<u8>,
}

impl ParsedBootstrap {
    /// Parses and length-validates a `VST3` (`PurePqc`) or `VST2` (`Hybrid`) wire bootstrap frame.
    pub fn parse(bytes: &[u8]) -> Result<Self, TunnelError> {
        if bytes.len() < 23 {
            return Err(TunnelError::MalformedBootstrap("truncated header".into()));
        }
        let profile = if bytes[..4] == TUNNEL_MAGIC_PQC {
            CryptoProfile::PurePqc
        } else if bytes[..4] == TUNNEL_MAGIC_HYBRID {
            #[cfg(feature = "hybrid")]
            {
                CryptoProfile::Hybrid
            }
            #[cfg(not(feature = "hybrid"))]
            {
                return Err(TunnelError::MalformedBootstrap(
                    "VST2 hybrid bootstrap requires the `hybrid` Cargo feature".into(),
                ));
            }
        } else {
            return Err(TunnelError::MalformedBootstrap(
                "bad VST3/VST2 magic".into(),
            ));
        };
        let flags = bytes[4];
        let client_nonce: [u8; 16] = bytes[5..21]
            .try_into()
            .map_err(|_| TunnelError::MalformedBootstrap("bad nonce".into()))?;
        let (offer_id, pos) = match flags {
            FLAG_STATIC_KEM => (None, 21usize),
            FLAG_EPHEMERAL_OFFER => {
                if bytes.len() != EPHEMERAL_BOOTSTRAP_LEN {
                    return Err(TunnelError::MalformedBootstrap(format!(
                        "expected {EPHEMERAL_BOOTSTRAP_LEN}B ephemeral bootstrap, got {}",
                        bytes.len()
                    )));
                }
                let id: [u8; 16] = bytes[21..37]
                    .try_into()
                    .map_err(|_| TunnelError::MalformedBootstrap("bad offer_id".into()))?;
                (Some(id), 37usize)
            }
            other => {
                return Err(TunnelError::MalformedBootstrap(format!(
                    "unsupported tunnel flags 0x{other:02x}"
                )));
            }
        };
        if flags == FLAG_STATIC_KEM && bytes.len() != STATIC_BOOTSTRAP_LEN {
            return Err(TunnelError::MalformedBootstrap(format!(
                "expected {STATIC_BOOTSTRAP_LEN}B static bootstrap, got {}",
                bytes.len()
            )));
        }
        let ct_len = u16::from_be_bytes([bytes[pos], bytes[pos + 1]]) as usize;
        if ct_len != ML_KEM_768_CT_LEN || bytes.len() != pos + 2 + ct_len {
            return Err(TunnelError::MalformedBootstrap(format!(
                "unexpected ML-KEM-768 ct_len {ct_len}"
            )));
        }
        Ok(Self {
            profile,
            flags,
            client_nonce,
            offer_id,
            ciphertext: bytes[pos + 2..].to_vec(),
        })
    }
}

/// Builds a default [`CryptoProfile::PurePqc`] (`VST3` `SHAKE-256`) client bootstrap frame.
pub fn client_connect_bootstrap(
    recipient_mlkem_pk: &[u8],
    offer_id: Option<[u8; 16]>,
    limits: TunnelLimits,
) -> Result<(Vec<u8>, TunnelSession), TunnelError> {
    client_connect_bootstrap_with_profile(
        CryptoProfile::PurePqc,
        recipient_mlkem_pk,
        offer_id,
        limits,
    )
}

/// Builds a client `VST3` (`PurePqc`) or `VST2` (`Hybrid`) bootstrap frame under `profile`.
pub fn client_connect_bootstrap_with_profile(
    profile: CryptoProfile,
    recipient_mlkem_pk: &[u8],
    offer_id: Option<[u8; 16]>,
    limits: TunnelLimits,
) -> Result<(Vec<u8>, TunnelSession), TunnelError> {
    if !profile.is_compiled() {
        return Err(TunnelError::InvalidKey(
            "hybrid profile requires the `hybrid` Cargo feature".into(),
        ));
    }
    if recipient_mlkem_pk.len() != ML_KEM_768_PK_LEN {
        return Err(TunnelError::InvalidKey(format!(
            "ML-KEM-768 public key must be {ML_KEM_768_PK_LEN} bytes, got {}",
            recipient_mlkem_pk.len()
        )));
    }
    let pk = KemPublicKey::new(KemAlgorithm::MlKem768, recipient_mlkem_pk.to_vec());
    let (ct, ss) = MlKem768Keypair::encapsulate(&mut OsRng, &pk)
        .map_err(|e| TunnelError::InvalidKey(e.to_string()))?;
    let ss_32 = ss
        .as_32_bytes()
        .map_err(|e| TunnelError::InvalidKey(e.to_string()))?;

    let mut client_nonce = [0u8; 16];
    OsRng.fill_bytes(&mut client_nonce);

    let flags = if offer_id.is_some() {
        FLAG_EPHEMERAL_OFFER
    } else {
        FLAG_STATIC_KEM
    };
    let cap = if offer_id.is_some() {
        EPHEMERAL_BOOTSTRAP_LEN
    } else {
        STATIC_BOOTSTRAP_LEN
    };
    let magic = match profile {
        CryptoProfile::PurePqc => TUNNEL_MAGIC_PQC,
        CryptoProfile::Hybrid => TUNNEL_MAGIC_HYBRID,
    };
    let mut frame = Vec::with_capacity(cap);
    frame.extend_from_slice(&magic);
    frame.push(flags);
    frame.extend_from_slice(&client_nonce);
    if let Some(id) = &offer_id {
        frame.extend_from_slice(id);
    }
    frame.extend_from_slice(&(ML_KEM_768_CT_LEN as u16).to_be_bytes());
    frame.extend_from_slice(&ct.bytes);

    let session = derive_session(
        profile,
        ss_32,
        recipient_mlkem_pk,
        &client_nonce,
        &ct.bytes,
        true,
        limits,
    )?;
    Ok((frame, session))
}

/// Server helper to accept a static bootstrap frame against `kem` (accepting `VST3` and, when `hybrid` is compiled, `VST2`).
pub fn server_accept_static(
    kem: &MlKem768Keypair,
    bootstrap: &[u8],
    limits: TunnelLimits,
) -> Result<TunnelSession, TunnelError> {
    let parsed = ParsedBootstrap::parse(bootstrap)?;
    if parsed.offer_id.is_some() {
        return Err(TunnelError::MalformedBootstrap(
            "ephemeral offer bootstrap passed to static acceptor".into(),
        ));
    }
    server_accept_with_kem(kem, &parsed, limits)
}

/// Server helper to complete a bootstrap using `pqc-kem` (`MlKem768Keypair::decapsulate`), enforcing an explicit profile policy.
pub fn server_accept_with_kem_and_policy(
    kem: &MlKem768Keypair,
    parsed: &ParsedBootstrap,
    limits: TunnelLimits,
    policy_profile: CryptoProfile,
    accept_hybrid_bridge: bool,
) -> Result<TunnelSession, TunnelError> {
    if !policy_profile.accepts(parsed.profile, accept_hybrid_bridge) {
        return Err(TunnelError::MalformedBootstrap(format!(
            "bootstrap profile {:?} rejected by server policy {:?} (accept_hybrid_bridge={accept_hybrid_bridge})",
            parsed.profile, policy_profile
        )));
    }
    server_accept_with_kem(kem, parsed, limits)
}

/// Server helper to complete a `VST3`/`VST2` bootstrap using `pqc-kem` (`MlKem768Keypair::decapsulate`).
pub fn server_accept_with_kem(
    kem: &MlKem768Keypair,
    parsed: &ParsedBootstrap,
    limits: TunnelLimits,
) -> Result<TunnelSession, TunnelError> {
    let ct = KemCiphertext::new(KemAlgorithm::MlKem768, parsed.ciphertext.clone());
    let ss = kem
        .decapsulate(&ct)
        .map_err(|e| TunnelError::MalformedBootstrap(e.to_string()))?;
    let ss_32 = ss
        .as_32_bytes()
        .map_err(|e| TunnelError::InvalidKey(e.to_string()))?;
    let pk_bytes = kem.public_key().bytes;
    derive_session(
        parsed.profile,
        ss_32,
        &pk_bytes,
        &parsed.client_nonce,
        &parsed.ciphertext,
        false,
        limits,
    )
}

fn derive_session(
    profile: CryptoProfile,
    shared_secret: &[u8; 32],
    mlkem_pk: &[u8],
    client_nonce: &[u8; 16],
    mlkem_ct: &[u8],
    is_client: bool,
    limits: TunnelLimits,
) -> Result<TunnelSession, TunnelError> {
    let (c2s_raw, s2c_raw, transcript_binding, c2s_dir, s2c_dir) = match profile {
        CryptoProfile::PurePqc => {
            let c2s = kmac256_kem_kdf::<32>(
                shared_secret,
                "ML-KEM-768",
                mlkem_pk,
                mlkem_ct,
                KemKdfRole::Initiator,
                client_nonce,
                KMAC256_VST3_DOMAIN,
            );
            let s2c = kmac256_kem_kdf::<32>(
                shared_secret,
                "ML-KEM-768",
                mlkem_pk,
                mlkem_ct,
                KemKdfRole::Responder,
                client_nonce,
                KMAC256_VST3_DOMAIN,
            );
            let tb = kmac256_kem_kdf::<64>(
                shared_secret,
                "ML-KEM-768",
                mlkem_pk,
                mlkem_ct,
                KemKdfRole::TranscriptBinding,
                client_nonce,
                KMAC256_VST3_DOMAIN,
            );
            (c2s, s2c, Some(*tb), DIR_C2S_PQC, DIR_S2C_PQC)
        }
        #[cfg(feature = "hybrid")]
        CryptoProfile::Hybrid => {
            use hkdf::Hkdf;
            use sha2::Sha256;
            let th = witan::profile::sha256_concat(&[
                HKDF_INFO_PREFIX,
                mlkem_pk,
                client_nonce,
                mlkem_ct,
            ]);
            let hk = Hkdf::<Sha256>::new(Some(HKDF_SALT), shared_secret);
            let mut okm = Zeroizing::new([0u8; 64]);
            let mut info = Vec::with_capacity(HKDF_INFO_PREFIX.len() + 32);
            info.extend_from_slice(HKDF_INFO_PREFIX);
            info.extend_from_slice(&th);
            hk.expand(&info, &mut *okm)
                .expect("64-byte HKDF-SHA256 output is always valid");
            let mut c2s = Zeroizing::new([0u8; 32]);
            let mut s2c = Zeroizing::new([0u8; 32]);
            c2s.copy_from_slice(&okm[..32]);
            s2c.copy_from_slice(&okm[32..64]);
            (c2s, s2c, None, DIR_C2S_HYBRID, DIR_S2C_HYBRID)
        }
        #[cfg(not(feature = "hybrid"))]
        CryptoProfile::Hybrid => {
            return Err(TunnelError::MalformedBootstrap(
                "VST2 hybrid bootstrap requires the `hybrid` Cargo feature".into(),
            ));
        }
    };

    let c2s_key = Key::from_slice(&*c2s_raw);
    let s2c_key = Key::from_slice(&*s2c_raw);

    let (tx_cipher, rx_cipher, tx_dir, rx_dir) = if is_client {
        (
            ChaCha20Poly1305::new(c2s_key),
            ChaCha20Poly1305::new(s2c_key),
            c2s_dir,
            s2c_dir,
        )
    } else {
        (
            ChaCha20Poly1305::new(s2c_key),
            ChaCha20Poly1305::new(c2s_key),
            s2c_dir,
            c2s_dir,
        )
    };

    Ok(TunnelSession {
        tx_cipher,
        rx_cipher,
        tx_dir,
        rx_dir,
        tx_seq: 0,
        rx_seq: 0,
        limits,
        transcript_binding,
    })
}

/// Directional `ChaCha20-Poly1305` authenticated tunnel session derived from `ML-KEM-768` (`VST3`/`VST2`).
pub struct TunnelSession {
    tx_cipher: ChaCha20Poly1305,
    rx_cipher: ChaCha20Poly1305,
    tx_dir: [u8; 4],
    rx_dir: [u8; 4],
    tx_seq: u64,
    rx_seq: u64,
    limits: TunnelLimits,
    transcript_binding: Option<[u8; 64]>,
}

/// Type alias preserving `erand_nats::Tunnel` naming over the unified [`TunnelSession`].
pub type Tunnel = TunnelSession;

impl std::fmt::Debug for TunnelSession {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TunnelSession")
            .field("tx_seq", &self.tx_seq)
            .field("rx_seq", &self.rx_seq)
            .field("limits", &self.limits)
            .finish_non_exhaustive()
    }
}

impl TunnelSession {
    /// Returns `true` when either directional counter has reached the frame budget.
    pub fn needs_rekey(&self) -> bool {
        self.tx_seq >= self.limits.max_frames_per_direction
            || self.rx_seq >= self.limits.max_frames_per_direction
    }

    /// Seals `plaintext` into `[u32 BE body_len][u64 BE seq][ciphertext + 16B tag]`.
    pub fn seal_record(&mut self, plaintext: &[u8]) -> Result<Vec<u8>, TunnelError> {
        if plaintext.len() > self.limits.max_record_plaintext {
            return Err(TunnelError::RecordTooLarge {
                got: plaintext.len(),
                max: self.limits.max_record_plaintext,
            });
        }
        if self.tx_seq >= self.limits.max_frames_per_direction {
            return Err(TunnelError::FrameBudgetExhausted {
                max: self.limits.max_frames_per_direction,
            });
        }
        let seq = self.tx_seq;
        self.tx_seq += 1;

        let body_len = (8 + plaintext.len() + AEAD_TAG_LEN) as u32;
        let mut aad = [0u8; 12];
        aad[..4].copy_from_slice(&body_len.to_be_bytes());
        aad[4..12].copy_from_slice(&seq.to_be_bytes());

        let mut nonce_bytes = [0u8; 12];
        nonce_bytes[..4].copy_from_slice(&self.tx_dir);
        nonce_bytes[4..12].copy_from_slice(&seq.to_be_bytes());

        let ct = self
            .tx_cipher
            .encrypt(
                Nonce::from_slice(&nonce_bytes),
                Payload {
                    msg: plaintext,
                    aad: &aad,
                },
            )
            .map_err(|_| TunnelError::AeadRejected)?;

        let mut out = Vec::with_capacity(4 + 8 + ct.len());
        out.extend_from_slice(&body_len.to_be_bytes());
        out.extend_from_slice(&seq.to_be_bytes());
        out.extend_from_slice(&ct);
        Ok(out)
    }

    /// Opens `[u64 BE seq][ciphertext + 16B tag]` after the 4-byte `body_len` prefix was read.
    pub fn open_record_body(&mut self, body: &[u8]) -> Result<Vec<u8>, TunnelError> {
        self.check_incoming_body_len(body.len())?;
        if self.rx_seq >= self.limits.max_frames_per_direction {
            return Err(TunnelError::FrameBudgetExhausted {
                max: self.limits.max_frames_per_direction,
            });
        }
        let seq = u64::from_be_bytes(
            body[..8]
                .try_into()
                .map_err(|_| TunnelError::AeadRejected)?,
        );
        if seq != self.rx_seq {
            return Err(TunnelError::SequenceViolation {
                expected: self.rx_seq,
                got: seq,
            });
        }

        let body_len = body.len() as u32;
        let mut aad = [0u8; 12];
        aad[..4].copy_from_slice(&body_len.to_be_bytes());
        aad[4..12].copy_from_slice(&seq.to_be_bytes());

        let mut nonce_bytes = [0u8; 12];
        nonce_bytes[..4].copy_from_slice(&self.rx_dir);
        nonce_bytes[4..12].copy_from_slice(&seq.to_be_bytes());

        let pt = self
            .rx_cipher
            .decrypt(
                Nonce::from_slice(&nonce_bytes),
                Payload {
                    msg: &body[8..],
                    aad: &aad,
                },
            )
            .map_err(|_| TunnelError::AeadRejected)?;

        self.rx_seq += 1;
        Ok(pt)
    }

    /// Convenience helper opening a full `[u32 BE body_len][body]` record slice.
    pub fn open_record(&mut self, frame: &[u8]) -> Result<Vec<u8>, TunnelError> {
        if frame.len() < 4 {
            return Err(TunnelError::AeadRejected);
        }
        let len = u32::from_be_bytes([frame[0], frame[1], frame[2], frame[3]]) as usize;
        if frame.len() != 4 + len {
            return Err(TunnelError::AeadRejected);
        }
        self.open_record_body(&frame[4..])
    }

    /// Validates `body_len` from the 4-byte wire header *before* buffer allocation.
    pub fn check_incoming_body_len(&self, body_len: usize) -> Result<(), TunnelError> {
        if body_len < 8 + AEAD_TAG_LEN {
            return Err(TunnelError::AeadRejected);
        }
        let pt_len = body_len - 8 - AEAD_TAG_LEN;
        if pt_len > self.limits.max_record_plaintext {
            return Err(TunnelError::RecordTooLarge {
                got: pt_len,
                max: self.limits.max_record_plaintext,
            });
        }
        Ok(())
    }

    /// Sent frame count.
    pub fn tx_frames(&self) -> u64 {
        self.tx_seq
    }

    /// Received frame count.
    pub fn rx_frames(&self) -> u64 {
        self.rx_seq
    }

    /// Returns the 64-byte NIST SP 800-227 `KMAC256` `VST3` tunnel transcript binding tag
    /// (`Some(&[u8; 64])` on `VST3` `PurePqc`, `None` on legacy `VST2` `Hybrid`).
    pub fn transcript_binding(&self) -> Option<&[u8; 64]> {
        self.transcript_binding.as_ref()
    }

    /// Live, connection-preserving in-place tunnel rekey using a fresh `ML-KEM-768` shared secret
    /// and ciphertext bound to the previous session's `transcript_binding` and monotonic `rekey_epoch`.
    ///
    /// Rotates both `tx_cipher` and `rx_cipher` via NIST SP 800-227 `KMAC256`, updates
    /// `transcript_binding`, and resets directional sequence counters to `0` without tearing down
    /// the underlying TCP socket!
    pub fn rekey_in_place(
        &mut self,
        fresh_shared_secret: &[u8; 32],
        kem_ciphertext: &[u8],
        rekey_epoch: u64,
        is_client: bool,
    ) -> Result<(), TunnelError> {
        if rekey_epoch == 0 {
            return Err(TunnelError::InvalidKey("rekey_epoch must be >= 1".into()));
        }
        let prev_binding = self.transcript_binding.unwrap_or([0u8; 64]);
        let mut ctx = Vec::with_capacity(64 + 8 + 4 + kem_ciphertext.len());
        ctx.extend_from_slice(&prev_binding);
        ctx.extend_from_slice(&rekey_epoch.to_be_bytes());
        ctx.extend_from_slice(&(kem_ciphertext.len() as u32).to_be_bytes());
        ctx.extend_from_slice(kem_ciphertext);

        let c2s_raw = kmac256_kem_kdf::<32>(
            fresh_shared_secret,
            KemAlgorithm::MlKem768.as_str(),
            &prev_binding,
            kem_ciphertext,
            KemKdfRole::Initiator,
            &ctx,
            b"0x307.erand.vst3.rekey.c2s.v1",
        );
        let s2c_raw = kmac256_kem_kdf::<32>(
            fresh_shared_secret,
            KemAlgorithm::MlKem768.as_str(),
            &prev_binding,
            kem_ciphertext,
            KemKdfRole::Responder,
            &ctx,
            b"0x307.erand.vst3.rekey.s2c.v1",
        );
        let next_binding = sha3_512_concat(&[
            b"0x307.erand.vst3.rekey.binding.v1",
            &prev_binding,
            &rekey_epoch.to_be_bytes(),
            kem_ciphertext,
        ]);

        let c2s_key = Key::from_slice(&*c2s_raw);
        let s2c_key = Key::from_slice(&*s2c_raw);
        if is_client {
            self.tx_cipher = ChaCha20Poly1305::new(c2s_key);
            self.rx_cipher = ChaCha20Poly1305::new(s2c_key);
        } else {
            self.tx_cipher = ChaCha20Poly1305::new(s2c_key);
            self.rx_cipher = ChaCha20Poly1305::new(c2s_key);
        }
        self.tx_seq = 0;
        self.rx_seq = 0;
        self.transcript_binding = Some(next_binding);
        Ok(())
    }

    /// Splits the session into lock-free full-duplex [`TunnelSealer`] and [`TunnelOpener`] halves.
    pub fn into_split(self) -> (TunnelSealer, TunnelOpener) {
        (
            TunnelSealer {
                tx_cipher: self.tx_cipher,
                tx_dir: self.tx_dir,
                tx_seq: self.tx_seq,
                limits: self.limits,
                transcript_binding: self.transcript_binding,
            },
            TunnelOpener {
                rx_cipher: self.rx_cipher,
                rx_dir: self.rx_dir,
                rx_seq: self.rx_seq,
                limits: self.limits,
                transcript_binding: self.transcript_binding,
            },
        )
    }
}

/// Send half of a split [`TunnelSession`].
pub struct TunnelSealer {
    tx_cipher: ChaCha20Poly1305,
    tx_dir: [u8; 4],
    tx_seq: u64,
    limits: TunnelLimits,
    transcript_binding: Option<[u8; 64]>,
}

impl std::fmt::Debug for TunnelSealer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TunnelSealer")
            .field("tx_seq", &self.tx_seq)
            .field("has_transcript_binding", &self.transcript_binding.is_some())
            .finish_non_exhaustive()
    }
}

impl TunnelSealer {
    /// Returns the 64-byte NIST SP 800-227 `KMAC256` `VST3` tunnel transcript binding tag.
    pub fn transcript_binding(&self) -> Option<&[u8; 64]> {
        self.transcript_binding.as_ref()
    }
    /// Seals `plaintext` into `[u32 BE body_len][u64 BE seq][ciphertext + 16B tag]`.
    pub fn seal_record(&mut self, plaintext: &[u8]) -> Result<Vec<u8>, TunnelError> {
        if plaintext.len() > self.limits.max_record_plaintext {
            return Err(TunnelError::RecordTooLarge {
                got: plaintext.len(),
                max: self.limits.max_record_plaintext,
            });
        }
        if self.tx_seq >= self.limits.max_frames_per_direction {
            return Err(TunnelError::FrameBudgetExhausted {
                max: self.limits.max_frames_per_direction,
            });
        }
        let seq = self.tx_seq;
        self.tx_seq += 1;

        let body_len = (8 + plaintext.len() + AEAD_TAG_LEN) as u32;
        let mut aad = [0u8; 12];
        aad[..4].copy_from_slice(&body_len.to_be_bytes());
        aad[4..12].copy_from_slice(&seq.to_be_bytes());

        let mut nonce_bytes = [0u8; 12];
        nonce_bytes[..4].copy_from_slice(&self.tx_dir);
        nonce_bytes[4..12].copy_from_slice(&seq.to_be_bytes());

        let ct = self
            .tx_cipher
            .encrypt(
                Nonce::from_slice(&nonce_bytes),
                Payload {
                    msg: plaintext,
                    aad: &aad,
                },
            )
            .map_err(|_| TunnelError::AeadRejected)?;

        let mut out = Vec::with_capacity(4 + 8 + ct.len());
        out.extend_from_slice(&body_len.to_be_bytes());
        out.extend_from_slice(&seq.to_be_bytes());
        out.extend_from_slice(&ct);
        Ok(out)
    }
}

/// Receive half of a split [`TunnelSession`].
pub struct TunnelOpener {
    rx_cipher: ChaCha20Poly1305,
    rx_dir: [u8; 4],
    rx_seq: u64,
    limits: TunnelLimits,
    transcript_binding: Option<[u8; 64]>,
}

impl std::fmt::Debug for TunnelOpener {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TunnelOpener")
            .field("rx_seq", &self.rx_seq)
            .field("has_transcript_binding", &self.transcript_binding.is_some())
            .finish_non_exhaustive()
    }
}

impl TunnelOpener {
    /// Returns the 64-byte NIST SP 800-227 `KMAC256` `VST3` tunnel transcript binding tag.
    pub fn transcript_binding(&self) -> Option<&[u8; 64]> {
        self.transcript_binding.as_ref()
    }
    /// Validates `body_len` prior to buffer allocation.
    pub fn check_incoming_body_len(&self, body_len: usize) -> Result<(), TunnelError> {
        if body_len < 8 + AEAD_TAG_LEN {
            return Err(TunnelError::AeadRejected);
        }
        let pt_len = body_len - 8 - AEAD_TAG_LEN;
        if pt_len > self.limits.max_record_plaintext {
            return Err(TunnelError::RecordTooLarge {
                got: pt_len,
                max: self.limits.max_record_plaintext,
            });
        }
        Ok(())
    }

    /// Opens `[u64 BE seq][ciphertext + 16B tag]`, enforcing strict sequence monotonicity and budget.
    pub fn open_record_body(&mut self, body: &[u8]) -> Result<Vec<u8>, TunnelError> {
        self.check_incoming_body_len(body.len())?;
        if self.rx_seq >= self.limits.max_frames_per_direction {
            return Err(TunnelError::FrameBudgetExhausted {
                max: self.limits.max_frames_per_direction,
            });
        }
        let seq = u64::from_be_bytes(
            body[..8]
                .try_into()
                .map_err(|_| TunnelError::AeadRejected)?,
        );
        if seq != self.rx_seq {
            return Err(TunnelError::SequenceViolation {
                expected: self.rx_seq,
                got: seq,
            });
        }

        let body_len = body.len() as u32;
        let mut aad = [0u8; 12];
        aad[..4].copy_from_slice(&body_len.to_be_bytes());
        aad[4..12].copy_from_slice(&seq.to_be_bytes());

        let mut nonce_bytes = [0u8; 12];
        nonce_bytes[..4].copy_from_slice(&self.rx_dir);
        nonce_bytes[4..12].copy_from_slice(&seq.to_be_bytes());

        let pt = self
            .rx_cipher
            .decrypt(
                Nonce::from_slice(&nonce_bytes),
                Payload {
                    msg: &body[8..],
                    aad: &aad,
                },
            )
            .map_err(|_| TunnelError::AeadRejected)?;

        self.rx_seq += 1;
        Ok(pt)
    }
}

/// Length-prefix (`u32` BE) helper for framing raw payloads.
pub fn frame(payload: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(4 + payload.len());
    out.extend_from_slice(&(payload.len() as u32).to_be_bytes());
    out.extend_from_slice(payload);
    out
}

/// Incremental reader extracting `[u32 BE body_len][body]` frames from a byte stream.
#[derive(Debug, Default)]
pub struct FrameReader {
    buf: Vec<u8>,
}

impl FrameReader {
    pub fn new() -> Self {
        Self { buf: Vec::new() }
    }

    pub fn feed(&mut self, bytes: &[u8]) {
        self.buf.extend_from_slice(bytes);
    }

    /// Extracts the next complete `body` (`[u64 BE seq][ct+tag]`) once `4 + body_len` bytes are buffered.
    pub fn next_frame(&mut self) -> Option<Vec<u8>> {
        if self.buf.len() < 4 {
            return None;
        }
        let len = u32::from_be_bytes([self.buf[0], self.buf[1], self.buf[2], self.buf[3]]) as usize;
        if self.buf.len() < 4 + len {
            return None;
        }
        let payload = self.buf[4..4 + len].to_vec();
        self.buf.drain(..4 + len);
        Some(payload)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn vst2_handshake_and_directional_record_framing_roundtrip() {
        let sentinel = SentinelKey::generate().unwrap();
        let limits = TunnelLimits {
            max_record_plaintext: 4096,
            max_frames_per_direction: 2,
        };
        let (bootstrap, mut cli) =
            client_connect_bootstrap(sentinel.mlkem_public_key(), None, limits).unwrap();
        let mut srv = sentinel
            .accept_static_bootstrap_raw(&bootstrap, limits)
            .unwrap();

        let r0 = cli.seal_record(b"CONNECT {}\r\n").unwrap();
        let r1 = cli.seal_record(b"PING\r\n").unwrap();
        assert!(cli.needs_rekey());
        assert_eq!(
            cli.seal_record(b"EXTRA\r\n").unwrap_err(),
            TunnelError::FrameBudgetExhausted { max: 2 }
        );

        let mut reader = FrameReader::new();
        reader.feed(&r0[..5]);
        assert!(reader.next_frame().is_none());
        reader.feed(&r0[5..]);
        reader.feed(&r1);
        let b0 = reader.next_frame().unwrap();
        let b1 = reader.next_frame().unwrap();
        assert_eq!(srv.open_record_body(&b0).unwrap(), b"CONNECT {}\r\n");
        assert_eq!(
            srv.open_record_body(&b0).unwrap_err(),
            TunnelError::SequenceViolation {
                expected: 1,
                got: 0
            }
        );
        assert_eq!(srv.open_record_body(&b1).unwrap(), b"PING\r\n");
    }
}
