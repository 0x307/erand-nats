//! Post-Quantum node identity for `erand-nats` using `pqc-kem` (`MlKem768Keypair`)
//! and `pqc-sig` (`MlDsa65Keypair`), supporting [`CryptoProfile::PurePqc`] (`SHA3-512` + `SHAKE-256`, default)
//! and [`CryptoProfile::Hybrid`] (`SHA-256` + `HKDF-SHA256` bridge).

use pqc_kem::fips203::MlKem768Keypair;
use pqc_kem::types::{KemAlgorithm, KemCiphertext, KemPublicKey};
use pqc_sig::fips204::MlDsa65Keypair;
use pqc_sig::types::{SigAlgorithm, SigPublicKey, Signature};
use rand::rngs::OsRng;
use witan::profile::{sha3_512_concat, shake256_kdf};
use witan::CryptoProfile;
use zeroize::Zeroize;

use crate::acl::issuer::{CredentialSigner, SignerError};
use crate::error::{CoreError, CoreResult};
use crate::tunnel::{server_accept_static, TunnelLimits, TunnelSession};

/// Domain-separation context strings for `ML-DSA-65` signing operations.
pub mod ctx {
    /// Context for signing an `ErandNatsCredential` / `acl::Credential`.
    pub const CREDENTIAL: &[u8] = b"ERENDNATS_CREDENTIAL_V1";
    /// Context for signing a `RevocationRecord`.
    pub const REVOCATION: &[u8] = b"ERENDNATS_REVOCATION_V1";
    /// Context for signing an Auth Callout mutual-auth nonce.
    pub const AUTH_NONCE: &[u8] = b"ERENDNATS_AUTH_NONCE_V1";
}

/// FIPS 202 `SHAKE-256` domain-separation label for `PurePqc` raw KEM tunnel-key derivation.
pub const SHAKE256_DOMAIN_TUNNEL_KEY: &[u8] = b"ERENDNATS_TUNNEL_AEAD_PQC_SHAKE256_V3";

/// Transitional `HKDF-SHA256` domain-separation label for `Hybrid` raw KEM tunnel-key derivation.
pub const HKDF_INFO_TUNNEL_KEY: &[u8] = b"ERENDNATS_TUNNEL_AEAD_PQC_V2";

/// Public-facing fields of an `erand-nats` node identity.
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct IdentityPublic {
    /// `hex(SHA3-512(mlkem768_pk || mldsa65_pk))` (`128` hex chars in `PurePqc`) or
    /// `hex(SHA-256(mlkem768_pk || mldsa65_pk))` (`64` hex chars in `Hybrid`).
    pub node_id: String,
    /// `ML-DSA-65` public key bytes (`1952` bytes).
    pub sig_public_key: Vec<u8>,
    /// `pqc_kem::types::KemPublicKey` (`ML-KEM-768`), JSON-encoded.
    pub kem_public_key_json: String,
    /// Free-form key-epoch label (rotation marker).
    pub key_epoch: String,
}

/// Full pure-PQC `erand-nats` node identity (`ML-DSA-65` + `ML-KEM-768`).
pub struct Identity {
    profile: CryptoProfile,
    sig_keypair: MlDsa65Keypair,
    sig_pk_bytes: Vec<u8>,
    kem_keypair: MlKem768Keypair,
    node_id: String,
    key_epoch: String,
}

impl std::fmt::Debug for Identity {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Identity")
            .field("node_id", &self.node_id)
            .field("profile", &self.profile)
            .field("key_epoch", &self.key_epoch)
            .finish_non_exhaustive()
    }
}

impl Identity {
    /// Generate a fresh pure-PQC identity ([`CryptoProfile::PurePqc`]) with random OS keys.
    pub fn generate(key_epoch: impl Into<String>) -> CoreResult<Self> {
        Self::generate_with_profile(key_epoch, CryptoProfile::PurePqc)
    }

    /// Generate a fresh identity under `profile`.
    pub fn generate_with_profile(
        key_epoch: impl Into<String>,
        profile: CryptoProfile,
    ) -> CoreResult<Self> {
        if !profile.is_compiled() {
            return Err(CoreError::InvalidInput(
                "hybrid profile requires the `hybrid` Cargo feature".to_string(),
            ));
        }
        let mut rng = OsRng;
        let sig_keypair = MlDsa65Keypair::generate(&mut rng)
            .map_err(|e| CoreError::Signing(format!("keygen: {e:?}")))?;
        let kem_keypair = MlKem768Keypair::generate(&mut rng)
            .map_err(|e| CoreError::Kem(format!("keygen: {e:?}")))?;
        let sig_pk_bytes = sig_keypair.public_key().bytes;
        let kem_pk_bytes = kem_keypair.public_key().bytes;
        let node_id = compute_node_id_for(profile, &sig_pk_bytes, &kem_pk_bytes)?;
        Ok(Self {
            profile,
            sig_keypair,
            sig_pk_bytes,
            kem_keypair,
            node_id,
            key_epoch: key_epoch.into(),
        })
    }

    /// Restore an identity deterministically from pure-PQC seed bytes under [`CryptoProfile::PurePqc`].
    pub fn from_seeds(
        sig_seed: &[u8],
        kem_mlkem_seed: &[u8],
        key_epoch: impl Into<String>,
    ) -> CoreResult<Self> {
        Self::from_seeds_with_profile(sig_seed, kem_mlkem_seed, key_epoch, CryptoProfile::PurePqc)
    }

    /// Restore an identity deterministically from pure-PQC seed bytes under `profile`.
    pub fn from_seeds_with_profile(
        sig_seed: &[u8],
        kem_mlkem_seed: &[u8],
        key_epoch: impl Into<String>,
        profile: CryptoProfile,
    ) -> CoreResult<Self> {
        if !profile.is_compiled() {
            return Err(CoreError::InvalidInput(
                "hybrid profile requires the `hybrid` Cargo feature".to_string(),
            ));
        }
        let sig_keypair = MlDsa65Keypair::from_secret_key_bytes(sig_seed)
            .map_err(|e| CoreError::Signing(format!("from_seeds sig: {e:?}")))?;
        let kem_keypair = MlKem768Keypair::from_secret_key_bytes(kem_mlkem_seed)
            .map_err(|e| CoreError::Kem(format!("from_seeds kem: {e:?}")))?;
        let sig_pk_bytes = sig_keypair.public_key().bytes;
        let kem_pk_bytes = kem_keypair.public_key().bytes;
        let node_id = compute_node_id_for(profile, &sig_pk_bytes, &kem_pk_bytes)?;
        Ok(Self {
            profile,
            sig_keypair,
            sig_pk_bytes,
            kem_keypair,
            node_id,
            key_epoch: key_epoch.into(),
        })
    }

    pub const fn profile(&self) -> CryptoProfile {
        self.profile
    }

    pub fn node_id(&self) -> &str {
        &self.node_id
    }

    pub fn key_epoch(&self) -> &str {
        &self.key_epoch
    }

    pub fn sig_public_key(&self) -> SigPublicKey {
        self.sig_keypair.public_key()
    }

    pub fn kem_public_key(&self) -> KemPublicKey {
        self.kem_keypair.public_key()
    }

    pub fn kem_keypair(&self) -> &MlKem768Keypair {
        &self.kem_keypair
    }

    /// Public-facing identity fields, safe to distribute.
    pub fn public(&self) -> CoreResult<IdentityPublic> {
        let kem_public_key_json = serde_json::to_string(&self.kem_public_key())
            .map_err(|e| CoreError::Json(e.to_string()))?;
        Ok(IdentityPublic {
            node_id: self.node_id.clone(),
            sig_public_key: self.sig_pk_bytes.clone(),
            kem_public_key_json,
            key_epoch: self.key_epoch.clone(),
        })
    }

    /// Sign `message` with domain-separation `context` (`context || be_u64(len) || message`).
    pub fn sign_with_context(&self, context: &[u8], message: &[u8]) -> CoreResult<Signature> {
        let mut rng = OsRng;
        let buf = domain_separated_buffer(context, message);
        self.sig_keypair
            .sign(&mut rng, &buf)
            .map_err(|e| CoreError::Signing(format!("{e:?}")))
    }

    /// Encapsulate to a peer's `pqc-kem` `ML-KEM-768` public key.
    pub fn kem_encapsulate_to(
        &self,
        peer_kem_public_key: &KemPublicKey,
    ) -> CoreResult<(KemCiphertext, [u8; 32])> {
        if peer_kem_public_key.algorithm != KemAlgorithm::MlKem768 {
            return Err(CoreError::Kem(format!(
                "expected ML-KEM-768 public key, got {:?}",
                peer_kem_public_key.algorithm
            )));
        }
        let mut rng = OsRng;
        let (ct, ss) = MlKem768Keypair::encapsulate(&mut rng, peer_kem_public_key)
            .map_err(|e| CoreError::Kem(format!("encapsulate: {e:?}")))?;
        let ss_32 = ss
            .as_32_bytes()
            .copied()
            .map_err(|e| CoreError::Kem(format!("shared secret size: {e:?}")))?;
        Ok((ct, ss_32))
    }

    /// Decapsulate a `pqc-kem` `ML-KEM-768` ciphertext received from a peer.
    pub fn kem_decapsulate(&self, ciphertext: &KemCiphertext) -> CoreResult<[u8; 32]> {
        if ciphertext.algorithm != KemAlgorithm::MlKem768 {
            return Err(CoreError::Kem(format!(
                "expected ML-KEM-768 ciphertext, got {:?}",
                ciphertext.algorithm
            )));
        }
        let ss = self
            .kem_keypair
            .decapsulate(ciphertext)
            .map_err(|e| CoreError::Kem(format!("decapsulate: {e:?}")))?;
        ss.as_32_bytes()
            .copied()
            .map_err(|e| CoreError::Kem(format!("shared secret size: {e:?}")))
    }

    /// Accepts an incoming static tunnel bootstrap frame matching this identity's profile.
    pub fn accept_static_tunnel_bootstrap(
        &self,
        bootstrap: &[u8],
        limits: TunnelLimits,
    ) -> CoreResult<TunnelSession> {
        server_accept_static(&self.kem_keypair, bootstrap, limits)
            .map_err(|e| CoreError::Kem(e.to_string()))
    }
}

impl CredentialSigner for Identity {
    fn node_id(&self) -> &str {
        &self.node_id
    }
    fn key_epoch(&self) -> &str {
        &self.key_epoch
    }
    fn sig_public_key(&self) -> &[u8] {
        &self.sig_pk_bytes
    }
    fn sign_framed(&self, message: &[u8]) -> Result<Vec<u8>, SignerError> {
        self.sig_keypair
            .sign_ctx(&mut OsRng, &[], message)
            .map(|s| s.bytes)
            .map_err(|e| SignerError::Backend(e.to_string()))
    }
    fn sign_with_fips_context(&self, ctx: &[u8], message: &[u8]) -> Result<Vec<u8>, SignerError> {
        self.sig_keypair
            .sign_ctx(&mut OsRng, ctx, message)
            .map(|s| s.bytes)
            .map_err(|e| SignerError::Backend(e.to_string()))
    }
}

/// Verify a signature produced by [`Identity::sign_with_context`].
pub fn verify_with_context(
    public_key: &SigPublicKey,
    context: &[u8],
    message: &[u8],
    signature: &Signature,
) -> CoreResult<()> {
    let buf = domain_separated_buffer(context, message);
    MlDsa65Keypair::verify(public_key, &buf, signature)
        .map_err(|e| CoreError::VerificationFailed(format!("{e:?}")))
}

/// Construct an `ML-DSA-65` public key wrapper from raw `1952`-byte bytes.
pub fn sig_public_key_from_bytes(bytes: &[u8]) -> CoreResult<SigPublicKey> {
    if bytes.len() != SigAlgorithm::MlDsa65.public_key_size() {
        return Err(CoreError::InvalidInput(format!(
            "ML-DSA-65 public key must be {} bytes, got {}",
            SigAlgorithm::MlDsa65.public_key_size(),
            bytes.len()
        )));
    }
    Ok(SigPublicKey::new(SigAlgorithm::MlDsa65, bytes.to_vec()))
}

fn domain_separated_buffer(context: &[u8], message: &[u8]) -> Vec<u8> {
    let mut buf = Vec::with_capacity(context.len() + 8 + message.len());
    buf.extend_from_slice(context);
    buf.extend_from_slice(&(message.len() as u64).to_be_bytes());
    buf.extend_from_slice(message);
    buf
}

fn compute_node_id_for(
    profile: CryptoProfile,
    sig_pk_bytes: &[u8],
    mlkem_pk_bytes: &[u8],
) -> CoreResult<String> {
    match profile {
        CryptoProfile::PurePqc => Ok(hex::encode(sha3_512_concat(&[
            mlkem_pk_bytes,
            sig_pk_bytes,
        ]))),
        #[cfg(feature = "hybrid")]
        CryptoProfile::Hybrid => Ok(hex::encode(witan::profile::sha256_concat(&[
            mlkem_pk_bytes,
            sig_pk_bytes,
        ]))),
        #[cfg(not(feature = "hybrid"))]
        CryptoProfile::Hybrid => Err(CoreError::InvalidInput(
            "hybrid profile requires the `hybrid` Cargo feature".to_string(),
        )),
    }
}

/// Pure-PQC FIPS 202 `SHAKE-256` 32-byte key derivation from a raw `ML-KEM-768` shared secret.
pub fn derive_tunnel_key_pqc(shared_secret: &[u8; 32]) -> [u8; 32] {
    shake256_kdf::<32>(SHAKE256_DOMAIN_TUNNEL_KEY, &[shared_secret])
}

/// Transitional `HKDF-SHA256` 32-byte key derivation from a raw `ML-KEM-768` shared secret.
#[cfg(feature = "hybrid")]
pub fn derive_tunnel_key_hybrid(shared_secret: &[u8; 32]) -> [u8; 32] {
    use hkdf::Hkdf;
    use sha2::Sha256;
    let hk = Hkdf::<Sha256>::new(None, shared_secret);
    let mut out = [0u8; 32];
    hk.expand(HKDF_INFO_TUNNEL_KEY, &mut out)
        .expect("HKDF-SHA256 expand to 32 bytes cannot fail");
    out
}

/// Profile-dispatched 32-byte tunnel key derivation.
pub fn derive_tunnel_key_for(
    profile: CryptoProfile,
    shared_secret: &[u8; 32],
) -> CoreResult<[u8; 32]> {
    match profile {
        CryptoProfile::PurePqc => Ok(derive_tunnel_key_pqc(shared_secret)),
        #[cfg(feature = "hybrid")]
        CryptoProfile::Hybrid => Ok(derive_tunnel_key_hybrid(shared_secret)),
        #[cfg(not(feature = "hybrid"))]
        CryptoProfile::Hybrid => Err(CoreError::InvalidInput(
            "hybrid profile requires the `hybrid` Cargo feature".to_string(),
        )),
    }
}

/// Default (`PurePqc` `SHAKE-256`) 32-byte tunnel key derivation.
pub fn derive_tunnel_key(shared_secret: &[u8; 32]) -> [u8; 32] {
    derive_tunnel_key_pqc(shared_secret)
}

/// Best-effort zeroization helper for raw seed buffers.
pub fn zeroize_seed(seed: &mut [u8]) {
    seed.zeroize();
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn generate_produces_stable_node_id_fields() {
        let id = Identity::generate("test-epoch").unwrap();
        assert_eq!(id.node_id().len(), 128);
        assert_eq!(id.key_epoch(), "test-epoch");
        let pub_id = id.public().unwrap();
        assert_eq!(pub_id.node_id, id.node_id());
        assert_eq!(pub_id.sig_public_key.len(), 1952);
    }

    #[cfg(feature = "hybrid")]
    #[test]
    fn hybrid_profile_produces_64_char_sha256_node_id() {
        let id = Identity::generate_with_profile("test-epoch", CryptoProfile::Hybrid).unwrap();
        assert_eq!(id.node_id().len(), 64);
    }

    #[test]
    fn sign_and_verify_with_context_roundtrip() {
        let id = Identity::generate("epoch-1").unwrap();
        let msg = b"hello erand-nats";
        let sig = id.sign_with_context(ctx::CREDENTIAL, msg).unwrap();
        verify_with_context(&id.sig_public_key(), ctx::CREDENTIAL, msg, &sig).unwrap();
    }

    #[test]
    fn verify_fails_with_wrong_context() {
        let id = Identity::generate("epoch-1").unwrap();
        let msg = b"hello erand-nats";
        let sig = id.sign_with_context(ctx::CREDENTIAL, msg).unwrap();
        let err = verify_with_context(&id.sig_public_key(), ctx::REVOCATION, msg, &sig);
        assert!(err.is_err());
    }

    #[test]
    fn verify_fails_with_tampered_message() {
        let id = Identity::generate("epoch-1").unwrap();
        let sig = id.sign_with_context(ctx::CREDENTIAL, b"original").unwrap();
        let err = verify_with_context(&id.sig_public_key(), ctx::CREDENTIAL, b"tampered", &sig);
        assert!(err.is_err());
    }

    #[test]
    fn kem_roundtrip_between_two_identities() {
        let alice = Identity::generate("e1").unwrap();
        let bob = Identity::generate("e1").unwrap();

        let bob_pub = bob.kem_public_key();
        let (ct, alice_ss) = alice.kem_encapsulate_to(&bob_pub).unwrap();
        let bob_ss = bob.kem_decapsulate(&ct).unwrap();

        assert_eq!(alice_ss, bob_ss);
    }

    #[test]
    fn tunnel_key_derivation_is_deterministic_and_distinct_from_raw_secret() {
        let secret = [7u8; 32];
        let k1 = derive_tunnel_key(&secret);
        let k2 = derive_tunnel_key(&secret);
        assert_eq!(k1, k2);
        assert_ne!(k1, secret);
    }

    #[test]
    fn deterministic_from_seeds_reproducible() {
        let sig_seed = [1u8; 32];
        let mlkem_seed = [3u8; 64];
        let a = Identity::from_seeds(&sig_seed, &mlkem_seed, "e").unwrap();
        let b = Identity::from_seeds(&sig_seed, &mlkem_seed, "e").unwrap();
        assert_eq!(a.node_id(), b.node_id());
    }
}
