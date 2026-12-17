//! Pure Post-Quantum Sentinel source-address assertion (`ML-DSA-65`, feature `source-assertion`).
//!
//! Behind an `aethel-sentinel` tunnel every client reaches the colocated `nats-server` from
//! loopback, so `client_info.host` carries no remote peer information. The Sentinel overwrites
//! the `CONNECT` `name` field with an `ML-DSA-65` signed assertion of the real peer IP address:
//!
//! ```text
//! vsa2|<ip>|<issued_at_ms>|<hex(SHAKE-256(domain, auth_token)[..16])>|<base64url(ML-DSA-65 sig)>
//! FIPS 204 context = "AETHEL_SENTINEL_SRC_PQC_V2"
//! signature input  = "AETHEL_SENTINEL_SRC_PQC_V2|" ‖ ip ‖ "|" ‖ issued_at_ms ‖ "|" ‖ token_tag_hex
//! ```
//!
//! Zero classical cryptography (`Ed25519` / NKeys / SHA-256 completely eliminated).

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use pqc_sig::fips204::MlDsa65Keypair;
use pqc_sig::types::{SigAlgorithm, SigPublicKey, Signature};
use rand::rngs::OsRng;
use witan::profile::shake256_kdf;

use crate::acl::credential::{SIG_LEN, SIG_PK_LEN};
use crate::acl::issuer::{CredentialSigner, SignerError};

/// Prefix of the `CONNECT` `name` field when carrying a pure-PQC v2 source assertion.
pub const ASSERTION_PREFIX: &str = "vsa2|";
/// Native FIPS 204 domain-separation context for Sentinel source-address assertions.
pub const CTX_SOURCE_ASSERTION: &[u8] = b"AETHEL_SENTINEL_SRC_PQC_V2";
const LABEL: &str = "AETHEL_SENTINEL_SRC_PQC_V2";

/// Why a source-address assertion was refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SourceError {
    /// Malformed fields or non-canonical timestamp.
    Malformed,
    /// Not signed by a trusted Sentinel `ML-DSA-65` public key.
    Untrusted,
    /// Outside the allowed freshness window.
    Stale,
    /// Bound to a different `auth_token`.
    TokenMismatch,
}

/// A verified peer source-address assertion.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SourceAssertion {
    pub ip: String,
    pub issued_at_ms: u64,
}

fn token_tag(auth_token: &str) -> String {
    hex::encode(shake256_kdf::<16>(
        b"AETHEL_SENTINEL_SRC_TOKEN_TAG_V3",
        &[auth_token.as_bytes()],
    ))
}

fn signing_input(ip: &str, issued_at_ms: u64, tag: &str) -> Vec<u8> {
    format!("{LABEL}|{ip}|{issued_at_ms}|{tag}").into_bytes()
}

/// Returns `true` if `name` starts with the pure-PQC [`ASSERTION_PREFIX`] (`vsa2|`).
pub fn looks_like_assertion(name: &str) -> bool {
    name.starts_with(ASSERTION_PREFIX)
}

/// Sentinel side: signs the `CONNECT` `name` assertion with an `MlDsa65Keypair`.
pub fn sign_assertion(
    sentinel: &MlDsa65Keypair,
    ip: &str,
    auth_token: &str,
    issued_at_ms: u64,
) -> Result<String, SignerError> {
    let tag = token_tag(auth_token);
    let sig = sentinel
        .sign_ctx(
            &mut OsRng,
            CTX_SOURCE_ASSERTION,
            &signing_input(ip, issued_at_ms, &tag),
        )
        .map_err(|e| SignerError::Backend(e.to_string()))?;
    Ok(format!(
        "{ASSERTION_PREFIX}{ip}|{issued_at_ms}|{tag}|{}",
        URL_SAFE_NO_PAD.encode(&sig.bytes)
    ))
}

/// Sentinel side (HSM / abstract signer): signs the `CONNECT` `name` assertion via [`CredentialSigner`].
pub fn sign_assertion_with(
    sentinel: &dyn CredentialSigner,
    ip: &str,
    auth_token: &str,
    issued_at_ms: u64,
) -> Result<String, SignerError> {
    let tag = token_tag(auth_token);
    let sig = sentinel
        .sign_with_fips_context(CTX_SOURCE_ASSERTION, &signing_input(ip, issued_at_ms, &tag))?;
    Ok(format!(
        "{ASSERTION_PREFIX}{ip}|{issued_at_ms}|{tag}|{}",
        URL_SAFE_NO_PAD.encode(&sig)
    ))
}

/// Callout side: verifies `name` against hex-encoded `1952`-byte `ML-DSA-65` Sentinel public keys.
pub fn verify_assertion(
    name: &str,
    auth_token: &str,
    trusted_sentinels_hex: &[String],
    now_ms: u64,
    max_age_ms: u64,
) -> Result<SourceAssertion, SourceError> {
    let rest = name
        .strip_prefix(ASSERTION_PREFIX)
        .ok_or(SourceError::Malformed)?;
    let parts: Vec<&str> = rest.split('|').collect();
    let [ip, ts, tag, sig_b64] = parts.as_slice() else {
        return Err(SourceError::Malformed);
    };
    if ip.is_empty()
        || ip.len() > 64
        || !ip
            .bytes()
            .all(|b| b.is_ascii_hexdigit() || b == b'.' || b == b':')
    {
        return Err(SourceError::Malformed);
    }
    if ts.is_empty()
        || ts.len() > 20
        || !ts.bytes().all(|b| b.is_ascii_digit())
        || (ts.len() > 1 && ts.starts_with('0'))
    {
        return Err(SourceError::Malformed);
    }
    let issued_at_ms: u64 = ts.parse().map_err(|_| SourceError::Malformed)?;
    let sig_bytes = URL_SAFE_NO_PAD
        .decode(sig_b64)
        .map_err(|_| SourceError::Malformed)?;
    if sig_bytes.len() != SIG_LEN {
        return Err(SourceError::Malformed);
    }
    let input = signing_input(ip, issued_at_ms, tag);
    let sig = Signature::new(SigAlgorithm::MlDsa65, sig_bytes);

    let trusted = trusted_sentinels_hex.iter().any(|pk_hex| {
        let Ok(pk_bytes) = hex::decode(pk_hex.trim()) else {
            return false;
        };
        if pk_bytes.len() != SIG_PK_LEN {
            return false;
        }
        let pk = SigPublicKey::new(SigAlgorithm::MlDsa65, pk_bytes);
        MlDsa65Keypair::verify_ctx(&pk, CTX_SOURCE_ASSERTION, &input, &sig).is_ok()
    });
    if !trusted {
        return Err(SourceError::Untrusted);
    }
    if now_ms.abs_diff(issued_at_ms) > max_age_ms {
        return Err(SourceError::Stale);
    }
    if *tag != token_tag(auth_token) {
        return Err(SourceError::TokenMismatch);
    }
    Ok(SourceAssertion {
        ip: (*ip).to_string(),
        issued_at_ms,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roundtrip_and_rejections() {
        let s = MlDsa65Keypair::generate(&mut OsRng).unwrap();
        let other = MlDsa65Keypair::generate(&mut OsRng).unwrap();
        let trusted = vec![hex::encode(&s.public_key().bytes)];
        let other_trusted = vec![hex::encode(&other.public_key().bytes)];

        let name = sign_assertion(&s, "203.0.113.9", "abcd", 1_000).unwrap();
        let a = verify_assertion(&name, "abcd", &trusted, 1_500, 30_000).unwrap();
        assert_eq!(a.ip, "203.0.113.9");
        assert_eq!(
            verify_assertion(&name, "abce", &trusted, 1_500, 30_000),
            Err(SourceError::TokenMismatch)
        );
        assert_eq!(
            verify_assertion(&name, "abcd", &other_trusted, 1_500, 30_000),
            Err(SourceError::Untrusted)
        );
        assert_eq!(
            verify_assertion(&name, "abcd", &trusted, 100_000, 30_000),
            Err(SourceError::Stale)
        );
        let forged = name.replace("203.0.113.9", "198.51.100.1");
        assert_eq!(
            verify_assertion(&forged, "abcd", &trusted, 1_500, 30_000),
            Err(SourceError::Untrusted)
        );
        assert_eq!(
            verify_assertion("erand-nats", "abcd", &trusted, 1_500, 30_000),
            Err(SourceError::Malformed)
        );
    }

    #[test]
    fn issued_at_must_be_canonical_decimal() {
        let s = MlDsa65Keypair::generate(&mut OsRng).unwrap();
        let trusted = vec![hex::encode(&s.public_key().bytes)];
        let name = sign_assertion(&s, "203.0.113.9", "abcd", 1_000).unwrap();
        assert!(verify_assertion(&name, "abcd", &trusted, 1_500, 30_000).is_ok());
        for alt in ["|01000|", "|+1000|", "|0001000|"] {
            let n = name.replace("|1000|", alt);
            assert_eq!(
                verify_assertion(&n, "abcd", &trusted, 1_500, 30_000),
                Err(SourceError::Malformed),
                "{alt}"
            );
        }
        let zero = sign_assertion(&s, "203.0.113.9", "abcd", 0).unwrap();
        assert!(verify_assertion(&zero, "abcd", &trusted, 0, 30_000).is_ok());
    }
}
