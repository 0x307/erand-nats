//! Pure Post-Quantum compact JWT/JWS codec (`{"typ":"JWT","alg":"ML-DSA-65"}`).
//!
//! Uses NIST FIPS 204 `ML-DSA-65` (`pqc-sig` `0.5.3`) with domain-separated context
//! [`CTX_CALLOUT_JWT`] (`0x307:nats-auth-callout:jwt:v2`). Classical `ed25519-nkey` is rejected.

use crate::acl::credential::{SIG_LEN, SIG_PK_LEN};
use base64::engine::general_purpose::URL_SAFE_NO_PAD as B64;
use base64::Engine;
use pqc_sig::fips204::MlDsa65Keypair;
use pqc_sig::types::{SigAlgorithm, SigPublicKey, Signature};
use serde_json::Value;

use crate::callout::signer::{IssuerSigner, CTX_CALLOUT_JWT};

/// Largest JWT accepted (embedded-credential tokens + ML-DSA-65 signatures ≈ 36 KB; 128 KiB cap).
pub const MAX_JWT_BYTES: usize = 128 * 1024;

/// Pure-PQC JWT algorithm header value.
pub const JWT_ALG_ML_DSA_65: &str = "ML-DSA-65";

/// JWT decoding, verification, or signing errors.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum JwtError {
    TooLarge,
    Malformed,
    BadAlgorithm,
    BadSignature,
    Signing(String),
}

impl core::fmt::Display for JwtError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::TooLarge => f.write_str("jwt too large"),
            Self::Malformed => f.write_str("jwt malformed"),
            Self::BadAlgorithm => f.write_str("jwt algorithm is not ML-DSA-65"),
            Self::BadSignature => f.write_str("jwt ML-DSA-65 signature invalid"),
            Self::Signing(m) => write!(f, "jwt signing failed: {m}"),
        }
    }
}

impl std::error::Error for JwtError {}

/// A parsed, not-yet-verified `ML-DSA-65` JWT.
#[derive(Debug, Clone)]
pub struct Decoded {
    pub claims: Value,
    signing_input: String,
    signature: Vec<u8>,
}

impl Decoded {
    /// Verifies the `ML-DSA-65` signature against a hex-encoded 1952-byte `ML-DSA-65` public key.
    pub fn verify(&self, public_key_hex: &str) -> Result<(), JwtError> {
        let pk_bytes = hex::decode(public_key_hex.trim()).map_err(|_| JwtError::BadSignature)?;
        if pk_bytes.len() != SIG_PK_LEN || self.signature.len() != SIG_LEN {
            return Err(JwtError::BadSignature);
        }
        let pk = SigPublicKey::new(SigAlgorithm::MlDsa65, pk_bytes);
        let sig = Signature::new(SigAlgorithm::MlDsa65, self.signature.clone());
        MlDsa65Keypair::verify_ctx(&pk, CTX_CALLOUT_JWT, self.signing_input.as_bytes(), &sig)
            .map_err(|_| JwtError::BadSignature)
    }
}

/// Parses `header.body.signature`; the header must be `{"typ":"JWT","alg":"ML-DSA-65"}`.
pub fn decode(token: &[u8]) -> Result<Decoded, JwtError> {
    if token.len() > MAX_JWT_BYTES {
        return Err(JwtError::TooLarge);
    }
    let s = core::str::from_utf8(token).map_err(|_| JwtError::Malformed)?;
    let mut parts = s.split('.');
    let (h, b, sig) = match (parts.next(), parts.next(), parts.next(), parts.next()) {
        (Some(h), Some(b), Some(sig), None) => (h, b, sig),
        _ => return Err(JwtError::Malformed),
    };
    let header: Value = serde_json::from_slice(&B64.decode(h).map_err(|_| JwtError::Malformed)?)
        .map_err(|_| JwtError::Malformed)?;
    if header.get("alg").and_then(Value::as_str) != Some(JWT_ALG_ML_DSA_65)
        || header.get("typ").and_then(Value::as_str) != Some("JWT")
    {
        return Err(JwtError::BadAlgorithm);
    }
    let claims: Value = serde_json::from_slice(&B64.decode(b).map_err(|_| JwtError::Malformed)?)
        .map_err(|_| JwtError::Malformed)?;
    let signature = B64.decode(sig).map_err(|_| JwtError::Malformed)?;
    if signature.len() != SIG_LEN {
        return Err(JwtError::BadSignature);
    }
    Ok(Decoded {
        claims,
        signing_input: format!("{h}.{b}"),
        signature,
    })
}

/// Encodes and signs `claims` with `signer` (`alg = "ML-DSA-65"`).
pub fn encode(signer: &dyn IssuerSigner, claims: &Value) -> Result<String, JwtError> {
    let header = B64.encode(br#"{"typ":"JWT","alg":"ML-DSA-65"}"#);
    let body = B64.encode(serde_json::to_vec(claims).map_err(|_| JwtError::Malformed)?);
    let input = format!("{header}.{body}");
    let sig = signer
        .sign(input.as_bytes())
        .map_err(|e| JwtError::Signing(e.to_string()))?;
    Ok(format!("{input}.{}", B64.encode(sig)))
}
