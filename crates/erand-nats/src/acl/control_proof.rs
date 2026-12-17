#[cfg(feature = "hybrid")]
use pqc_sig::fips205::SlhDsaSha2_192fKeypair;
use pqc_sig::{fips205::SlhDsaShake192fKeypair, SigAlgorithm, SigPublicKey, Signature};
use witan::profile::CryptoProfile;

/// Pure-PQC default FIPS 205 Keccak/SHAKE-256 stateless hash-based control-plane algorithm.
pub const ALGORITHM_PQC: SigAlgorithm = SigAlgorithm::SlhDsaShake192f;
/// Hybrid bridge FIPS 205 SHA-2 stateless hash-based control-plane algorithm.
#[cfg(feature = "hybrid")]
pub const ALGORITHM_HYBRID: SigAlgorithm = SigAlgorithm::SlhDsaSha2_192f;
/// Pure-PQC `SLH-DSA-SHAKE-192f` control-record proof magic (`default`).
pub const MAGIC_PQC: &[u8; 8] = b"AETSLH02";
/// Hybrid bridge `SLH-DSA-SHA2-192f` control-record proof magic.
pub const MAGIC_HYBRID: &[u8; 8] = b"AETSLH01";
pub const SIGNATURE_BYTES: usize = 35_664;

#[derive(Clone, Copy, Debug)]
pub enum ControlKind {
    Release,
    Registry,
    Revocation,
    ValidatorConnect,
}

impl ControlKind {
    fn context(self) -> &'static [u8] {
        match self {
            Self::Release => b"AETHEL_RELEASE_SLH_V1",
            Self::Registry => b"AETHEL_REGISTRY_SLH_V1",
            Self::Revocation => b"AETHEL_REVOCATION_KV_SLH_V1",
            Self::ValidatorConnect => b"AETHEL_VALIDATOR_CONNECT_SLH_V1",
        }
    }
}

#[derive(Clone, Debug, PartialEq)]
pub struct ControlKey(SigPublicKey);

impl Eq for ControlKey {}

impl ControlKey {
    /// Pure-PQC default `SLH-DSA-SHAKE-192f` control-plane verification key (`48` bytes).
    pub fn from_bytes(bytes: Vec<u8>) -> Result<Self, &'static str> {
        Self::from_bytes_with_profile(CryptoProfile::PurePqc, bytes)
    }

    /// Canonical verification key bytes, used to enforce disjoint per-validator and governance SLH signing roles.
    pub fn as_bytes(&self) -> &[u8] {
        &self.0.bytes
    }

    /// Returns the underlying [`SigAlgorithm`] (`SlhDsaShake192f` for `PurePqc`, `SlhDsaSha2_192f` for `Hybrid`).
    pub fn algorithm(&self) -> SigAlgorithm {
        self.0.algorithm
    }

    /// Hybrid bridge `SLH-DSA-SHA2-192f` control-plane verification key (`48` bytes).
    #[cfg(feature = "hybrid")]
    pub fn from_bytes_hybrid(bytes: Vec<u8>) -> Result<Self, &'static str> {
        Self::from_bytes_with_profile(CryptoProfile::Hybrid, bytes)
    }

    /// Construct a control-plane verification key for the given [`CryptoProfile`].
    pub fn from_bytes_with_profile(
        profile: CryptoProfile,
        bytes: Vec<u8>,
    ) -> Result<Self, &'static str> {
        let alg = match profile {
            CryptoProfile::PurePqc => ALGORITHM_PQC,
            CryptoProfile::Hybrid => {
                #[cfg(feature = "hybrid")]
                {
                    ALGORITHM_HYBRID
                }
                #[cfg(not(feature = "hybrid"))]
                {
                    return Err("hybrid SLH-DSA-SHA2-192f profile is not compiled");
                }
            }
        };
        if bytes.len() != alg.public_key_size() {
            return Err("invalid control-plane SLH public key length");
        }
        Ok(Self(SigPublicKey::new(alg, bytes)))
    }

    /// Returns the [`CryptoProfile`] associated with this key (`PurePqc` for `SLH-DSA-SHAKE-192f`,
    /// `Hybrid` for `SLH-DSA-SHA2-192f`).
    pub fn profile(&self) -> CryptoProfile {
        match self.0.algorithm {
            SigAlgorithm::SlhDsaShake192f => CryptoProfile::PurePqc,
            _ => CryptoProfile::Hybrid,
        }
    }

    /// Verify a proof over exact canonical bytes; the caller also verifies the pre-existing proof.
    pub fn verify(
        &self,
        kind: ControlKind,
        bytes: &[u8],
        proof: &[u8],
    ) -> Result<(), &'static str> {
        if proof.len() != SIGNATURE_BYTES {
            return Err("missing or malformed SLH control-plane signature");
        }
        match self.0.algorithm {
            SigAlgorithm::SlhDsaShake192f => SlhDsaShake192fKeypair::verify_ctx(
                &self.0,
                kind.context(),
                bytes,
                &Signature::new(ALGORITHM_PQC, proof.to_vec()),
            )
            .map_err(|_| "SLH control-plane signature rejected"),
            #[cfg(feature = "hybrid")]
            SigAlgorithm::SlhDsaSha2_192f => SlhDsaSha2_192fKeypair::verify_ctx(
                &self.0,
                kind.context(),
                bytes,
                &Signature::new(ALGORITHM_HYBRID, proof.to_vec()),
            )
            .map_err(|_| "SLH control-plane signature rejected"),
            _ => Err("unsupported SLH control-plane key algorithm"),
        }
    }

    /// Verifies a `VAT3` `ValidatorConnect` `SLH-DSA-SHAKE-192f` proof cryptographically bound to
    /// both the fresh 32-byte `server_challenge` and 64-byte `VST3` `tunnel_transcript_binding`.
    pub fn verify_validator_connect_v3(
        &self,
        vat_bytes: &[u8],
        server_challenge: &[u8; 32],
        tunnel_transcript_binding: &[u8; 64],
        proof: &[u8],
    ) -> Result<(), &'static str> {
        if server_challenge == &[0u8; 32] || tunnel_transcript_binding == &[0u8; 64] {
            return Err("missing VFS3 server_challenge or VST3 tunnel_transcript_binding");
        }
        let msg = validator_connect_v3_signing_bytes(
            vat_bytes,
            server_challenge,
            tunnel_transcript_binding,
        );
        self.verify(ControlKind::ValidatorConnect, &msg, proof)
    }
}

/// Canonical domain-separated message signed by `SLH-DSA-SHAKE-192f` for `VAT3` validator admission.
pub fn validator_connect_v3_signing_bytes(
    vat_bytes: &[u8],
    server_challenge: &[u8; 32],
    tunnel_transcript_binding: &[u8; 64],
) -> Vec<u8> {
    let mut out = Vec::with_capacity(42 + 32 + 64 + vat_bytes.len());
    out.extend_from_slice(b"AETHEL_VALIDATOR_CONNECT_TRANSCRIPT_V3");
    out.extend_from_slice(server_challenge);
    out.extend_from_slice(tunnel_transcript_binding);
    out.extend_from_slice(&(vat_bytes.len() as u32).to_be_bytes());
    out.extend_from_slice(vat_bytes);
    out
}

/// Signs a `VAT3` connect token together with `(server_challenge, tunnel_transcript_binding)` under
/// the validator's dedicated pure-PQC `SLH-DSA-SHAKE-192f` key.
pub fn sign_validator_connect_v3(
    key: &SlhDsaShake192fKeypair,
    vat_bytes: &[u8],
    server_challenge: &[u8; 32],
    tunnel_transcript_binding: &[u8; 64],
) -> Result<Vec<u8>, &'static str> {
    if server_challenge == &[0u8; 32] || tunnel_transcript_binding == &[0u8; 64] {
        return Err("server_challenge and tunnel_transcript_binding must be non-zero");
    }
    let msg =
        validator_connect_v3_signing_bytes(vat_bytes, server_challenge, tunnel_transcript_binding);
    sign(key, ControlKind::ValidatorConnect, &msg)
}

/// Sign `bytes` under the pure-PQC default `SLH-DSA-SHAKE-192f` control-plane key.
pub fn sign(
    key: &SlhDsaShake192fKeypair,
    kind: ControlKind,
    bytes: &[u8],
) -> Result<Vec<u8>, &'static str> {
    key.sign_ctx(&mut rand::rngs::OsRng, kind.context(), bytes)
        .map(|sig| sig.bytes)
        .map_err(|_| "SLH control-plane signing failed")
}

/// Sign `bytes` under the hybrid bridge `SLH-DSA-SHA2-192f` control-plane key.
#[cfg(feature = "hybrid")]
pub fn sign_hybrid(
    key: &SlhDsaSha2_192fKeypair,
    kind: ControlKind,
    bytes: &[u8],
) -> Result<Vec<u8>, &'static str> {
    key.sign_ctx(&mut rand::rngs::OsRng, kind.context(), bytes)
        .map(|sig| sig.bytes)
        .map_err(|_| "SLH control-plane signing failed")
}

fn wrap_magic(magic: &[u8; 8], bytes: &[u8], proof: &[u8]) -> Result<Vec<u8>, &'static str> {
    if proof.len() != SIGNATURE_BYTES {
        return Err("invalid SLH proof length");
    }
    let len = u32::try_from(bytes.len()).map_err(|_| "control record is too large")?;
    Ok([magic.as_slice(), len.to_be_bytes().as_slice(), bytes, proof].concat())
}

/// A length-delimited pure-PQC (`AETSLH02`) proof around the existing signed value.
pub fn wrap(bytes: &[u8], proof: &[u8]) -> Result<Vec<u8>, &'static str> {
    wrap_magic(MAGIC_PQC, bytes, proof)
}

/// A length-delimited hybrid bridge (`AETSLH01`) proof around the existing signed value.
#[cfg(feature = "hybrid")]
pub fn wrap_hybrid(bytes: &[u8], proof: &[u8]) -> Result<Vec<u8>, &'static str> {
    wrap_magic(MAGIC_HYBRID, bytes, proof)
}

/// Decoded `(inner_bytes, Option<(profile, slh_proof)>)` returned by [`split_with_profile`].
pub type SplitControlProof<'a> = (&'a [u8], Option<(CryptoProfile, &'a [u8])>);

/// Split an optional `AETSLH02` (`PurePqc`) or `AETSLH01` (`Hybrid`) wrapper from `value`,
/// returning both the detected [`CryptoProfile`] and proof slice.
pub fn split_with_profile(value: &[u8]) -> Result<SplitControlProof<'_>, &'static str> {
    let (profile, body) = if let Some(b) = value.strip_prefix(MAGIC_PQC) {
        (CryptoProfile::PurePqc, b)
    } else if let Some(b) = value.strip_prefix(MAGIC_HYBRID) {
        #[cfg(feature = "hybrid")]
        {
            (CryptoProfile::Hybrid, b)
        }
        #[cfg(not(feature = "hybrid"))]
        {
            let _ = b;
            return Err("hybrid AETSLH01 control-plane proof is not compiled");
        }
    } else {
        return Ok((value, None));
    };
    let (prefix, rest) = body.split_at_checked(4).ok_or("truncated SLH header")?;
    let len = u32::from_be_bytes(prefix.try_into().map_err(|_| "invalid SLH header")?) as usize;
    let (bytes, proof) = rest.split_at_checked(len).ok_or("truncated SLH record")?;
    if proof.len() != SIGNATURE_BYTES {
        return Err("invalid SLH proof length");
    }
    Ok((bytes, Some((profile, proof))))
}

pub fn split(value: &[u8]) -> Result<(&[u8], Option<&[u8]>), &'static str> {
    let (bytes, opt) = split_with_profile(value)?;
    Ok((bytes, opt.map(|(_, p)| p)))
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn proof_is_bound_to_bytes_and_role() {
        let signer = SlhDsaShake192fKeypair::generate(&mut rand::rngs::OsRng).unwrap();
        let pk_bytes = signer.public_key().bytes;
        let key = ControlKey::from_bytes(pk_bytes.clone()).unwrap();
        assert_eq!(key.profile(), CryptoProfile::PurePqc);
        assert_eq!(key.algorithm(), SigAlgorithm::SlhDsaShake192f);
        assert_eq!(key.as_bytes(), pk_bytes.as_slice());
        let data = b"canonical record";
        let sig = sign(&signer, ControlKind::Registry, data).unwrap();
        let encoded = wrap(data, &sig).unwrap();
        let (body, proof) = split_with_profile(&encoded).unwrap();
        let (profile, proof) = proof.unwrap();
        assert_eq!(profile, CryptoProfile::PurePqc);
        key.verify(ControlKind::Registry, body, proof).unwrap();
        assert!(key.verify(ControlKind::Revocation, body, proof).is_err());
        assert!(key
            .verify(ControlKind::Registry, b"changed", proof)
            .is_err());
        assert!(split(&encoded[..encoded.len() - 1]).is_err());
    }

    #[cfg(feature = "hybrid")]
    #[test]
    fn hybrid_proof_roundtrips_and_does_not_cross_verify_as_pure_pqc() {
        let hybrid_signer = SlhDsaSha2_192fKeypair::generate(&mut rand::rngs::OsRng).unwrap();
        let hybrid_key =
            ControlKey::from_bytes_hybrid(hybrid_signer.public_key().bytes.clone()).unwrap();
        let pqc_key = ControlKey::from_bytes(hybrid_signer.public_key().bytes).unwrap();
        let data = b"hybrid bridge record";
        let sig = sign_hybrid(&hybrid_signer, ControlKind::ValidatorConnect, data).unwrap();
        let encoded = wrap_hybrid(data, &sig).unwrap();
        let (body, opt) = split_with_profile(&encoded).unwrap();
        let (profile, proof) = opt.unwrap();
        assert_eq!(profile, CryptoProfile::Hybrid);
        hybrid_key
            .verify(ControlKind::ValidatorConnect, body, proof)
            .unwrap();
        assert!(pqc_key
            .verify(ControlKind::ValidatorConnect, body, proof)
            .is_err());
    }
}
