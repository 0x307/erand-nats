//! Issuer side: the [`CredentialSigner`] signing-oracle trait (Q15), key-custody
//! implementations, and credential / revocation-list issuance.
//!
//! erand-nats' `issue_credential` needs an in-process `Identity`; there is no external-signer
//! hook, so an HSM-custodied governance key is impossible with the published crate alone. This
//! module closes that gap **in our layer**: issuance builds the credential struct itself, asks a
//! [`CredentialSigner`] to sign the canonical bytes (framed exactly like erand-nats), and
//! assembles a credential that the published `erand_nats::verify_credential` accepts (golden
//! test `tests/erand_interop.rs::golden_issuance_is_byte_identical_to_erand_nats`).

use std::fmt;
use std::path::Path;

use pqc_sig::fips204::MlDsa65Keypair;
use rand::rngs::OsRng;

use crate::acl::credential::{Credential, CREDENTIAL_VERSION, DEFAULT_TTL_MS};
use crate::acl::error::{CredentialError, RevocationError};
use crate::acl::permissions::Permissions;
use crate::acl::revocation::{
    RevocationList, RevokedKey, REVOCATION_LIST_VERSION_HYBRID, REVOCATION_LIST_VERSION_PQC,
};
use crate::acl::sigctx::{self, labels, Convention};
use witan::profile::CryptoProfile;

/// Signer failures.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SignerError {
    /// The backend does not implement signing (HSM stub).
    Unsupported(&'static str),
    /// Backend error.
    Backend(String),
    /// I/O or key-file problem.
    KeyFile(String),
}

impl fmt::Display for SignerError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Unsupported(w) => write!(f, "signer does not support: {w}"),
            Self::Backend(m) => write!(f, "signer backend error: {m}"),
            Self::KeyFile(m) => write!(f, "key file error: {m}"),
        }
    }
}

impl std::error::Error for SignerError {}

/// Signing oracle for the governance issuer's ML-DSA-65 key.
///
/// The private key never has to enter this process: an HSM/KMS implementation receives the
/// *already framed* message and returns the 3309-byte signature.
pub trait CredentialSigner: Send + Sync {
    /// Issuer node id written into credentials / revocation lists.
    fn node_id(&self) -> &str;
    /// Issuer key epoch written into credentials.
    fn key_epoch(&self) -> &str;
    /// Issuer ML-DSA-65 public key (1952 B).
    fn sig_public_key(&self) -> &[u8];
    /// Sign `message` as-is (FIPS 204 pure mode, **empty** context) — used for
    /// [`Convention::ErandLenPrefixed`] and [`Convention::WitanTagged`] framings.
    fn sign_framed(&self, message: &[u8]) -> Result<Vec<u8>, SignerError>;
    /// Sign `message` with a FIPS 204 context (≤ 255 B) — used for `AETHEL_*` structures.
    fn sign_with_fips_context(&self, ctx: &[u8], message: &[u8]) -> Result<Vec<u8>, SignerError>;
}

/// In-memory key (tests, staging, the file implementation's inner type).
pub struct InMemoryIssuer {
    keypair: MlDsa65Keypair,
    node_id: String,
    key_epoch: String,
    pk: Vec<u8>,
}

impl fmt::Debug for InMemoryIssuer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("InMemoryIssuer")
            .field("node_id", &self.node_id)
            .field("key_epoch", &self.key_epoch)
            .finish_non_exhaustive()
    }
}

impl InMemoryIssuer {
    /// Fresh random key.
    pub fn generate(
        node_id: impl Into<String>,
        key_epoch: impl Into<String>,
    ) -> Result<Self, SignerError> {
        let kp = MlDsa65Keypair::generate(&mut OsRng)
            .map_err(|e| SignerError::Backend(format!("keygen: {e}")))?;
        Ok(Self::from_keypair(kp, node_id.into(), key_epoch.into()))
    }

    /// From the 32-byte ML-DSA-65 seed (what `erand_nats::Identity::from_seeds` takes as
    /// `sig_seed`; deterministic signatures make credentials issued from the same seed
    /// byte-identical).
    pub fn from_seed(
        seed: &[u8],
        node_id: impl Into<String>,
        key_epoch: impl Into<String>,
    ) -> Result<Self, SignerError> {
        let kp = MlDsa65Keypair::from_secret_key_bytes(seed)
            .map_err(|e| SignerError::KeyFile(format!("seed: {e}")))?;
        Ok(Self::from_keypair(kp, node_id.into(), key_epoch.into()))
    }

    fn from_keypair(keypair: MlDsa65Keypair, node_id: String, key_epoch: String) -> Self {
        let pk = keypair.public_key().bytes.clone();
        Self {
            keypair,
            node_id,
            key_epoch,
            pk,
        }
    }
}

impl CredentialSigner for InMemoryIssuer {
    fn node_id(&self) -> &str {
        &self.node_id
    }
    fn key_epoch(&self) -> &str {
        &self.key_epoch
    }
    fn sig_public_key(&self) -> &[u8] {
        &self.pk
    }
    fn sign_framed(&self, message: &[u8]) -> Result<Vec<u8>, SignerError> {
        self.keypair
            .sign_ctx(&mut OsRng, &[], message)
            .map(|s| s.bytes)
            .map_err(|e| SignerError::Backend(e.to_string()))
    }
    fn sign_with_fips_context(&self, ctx: &[u8], message: &[u8]) -> Result<Vec<u8>, SignerError> {
        self.keypair
            .sign_ctx(&mut OsRng, ctx, message)
            .map(|s| s.bytes)
            .map_err(|e| SignerError::Backend(e.to_string()))
    }
}

/// Key held in a file: 64 hex characters (the 32-byte ML-DSA-65 seed), surrounding whitespace
/// ignored. The file should be readable only by the issuer service account.
#[derive(Debug)]
pub struct FileIssuer(InMemoryIssuer);

impl FileIssuer {
    /// Load the seed from `path`.
    pub fn load(
        path: impl AsRef<Path>,
        node_id: impl Into<String>,
        key_epoch: impl Into<String>,
    ) -> Result<Self, SignerError> {
        let text = std::fs::read_to_string(path.as_ref())
            .map_err(|e| SignerError::KeyFile(format!("{}: {e}", path.as_ref().display())))?;
        let seed = hex::decode(text.trim())
            .map_err(|e| SignerError::KeyFile(format!("seed is not hex: {e}")))?;
        Ok(Self(InMemoryIssuer::from_seed(&seed, node_id, key_epoch)?))
    }
}

impl CredentialSigner for FileIssuer {
    fn node_id(&self) -> &str {
        self.0.node_id()
    }
    fn key_epoch(&self) -> &str {
        self.0.key_epoch()
    }
    fn sig_public_key(&self) -> &[u8] {
        self.0.sig_public_key()
    }
    fn sign_framed(&self, message: &[u8]) -> Result<Vec<u8>, SignerError> {
        self.0.sign_framed(message)
    }
    fn sign_with_fips_context(&self, ctx: &[u8], message: &[u8]) -> Result<Vec<u8>, SignerError> {
        self.0.sign_with_fips_context(ctx, message)
    }
}

/// HSM/KMS placeholder (SG-0.4 plan, SG-6.1 ceremony). It carries the **public** identity of the
/// governance issuer (so verifiers and tests can be wired) but refuses every signing request:
/// a deployment replaces it by a PKCS#11/KMS-backed implementation of [`CredentialSigner`].
#[derive(Debug, Clone)]
pub struct HsmStubSigner {
    node_id: String,
    key_epoch: String,
    pk: Vec<u8>,
}

impl HsmStubSigner {
    /// Describe the HSM-resident issuer by its public data.
    pub fn new(node_id: impl Into<String>, key_epoch: impl Into<String>, pk: Vec<u8>) -> Self {
        Self {
            node_id: node_id.into(),
            key_epoch: key_epoch.into(),
            pk,
        }
    }
}

impl CredentialSigner for HsmStubSigner {
    fn node_id(&self) -> &str {
        &self.node_id
    }
    fn key_epoch(&self) -> &str {
        &self.key_epoch
    }
    fn sig_public_key(&self) -> &[u8] {
        &self.pk
    }
    fn sign_framed(&self, _message: &[u8]) -> Result<Vec<u8>, SignerError> {
        Err(SignerError::Unsupported(
            "HSM backend is not implemented (stub)",
        ))
    }
    fn sign_with_fips_context(&self, _ctx: &[u8], _message: &[u8]) -> Result<Vec<u8>, SignerError> {
        Err(SignerError::Unsupported(
            "HSM backend is not implemented (stub)",
        ))
    }
}

/// Issue a credential naming `(subject_node_id, subject_sig_public_key)` — the **witan** node
/// and key — with `permissions`, valid for `ttl_ms` (default [`DEFAULT_TTL_MS`] = 900 s).
///
/// Like `erand_nats::issue_credential` the `key_epoch` written into the credential is the
/// signer's own [`CredentialSigner::key_epoch`] (byte-identical output, golden-tested). Use
/// [`issue_credential_with_epoch`] to name the **subject's** key epoch explicitly (WP5 rotation).
pub fn issue_credential(
    signer: &dyn CredentialSigner,
    subject_node_id: &str,
    subject_sig_public_key: &[u8],
    permissions: Permissions,
    now_ms: u64,
    ttl_ms: u64,
) -> Result<Credential, CredentialError> {
    issue_credential_with_epoch(
        signer,
        signer.key_epoch(),
        subject_node_id,
        subject_sig_public_key,
        permissions,
        now_ms,
        ttl_ms,
    )
}

/// [`issue_credential`] with an explicit `key_epoch` (the epoch label the subject's frames carry).
pub fn issue_credential_with_epoch(
    signer: &dyn CredentialSigner,
    key_epoch: &str,
    subject_node_id: &str,
    subject_sig_public_key: &[u8],
    permissions: Permissions,
    now_ms: u64,
    ttl_ms: u64,
) -> Result<Credential, CredentialError> {
    let mut cred = Credential {
        version: CREDENTIAL_VERSION,
        subject_node_id: subject_node_id.to_string(),
        subject_sig_public_key: subject_sig_public_key.to_vec(),
        issuer_node_id: signer.node_id().to_string(),
        issuer_sig_public_key: signer.sig_public_key().to_vec(),
        issued_at_ms: now_ms,
        expires_at_ms: now_ms.saturating_add(ttl_ms),
        key_epoch: key_epoch.to_string(),
        permissions,
        signature: Vec::new(),
    };
    let framed = sigctx::erand_frame(labels::ERAND_CREDENTIAL, &cred.signing_bytes());
    cred.signature = signer
        .sign_framed(&framed)
        .map_err(|e| CredentialError::Signing(e.to_string()))?;
    Ok(cred)
}

/// [`issue_credential`] with the default 900 s TTL.
pub fn issue_credential_default_ttl(
    signer: &dyn CredentialSigner,
    subject_node_id: &str,
    subject_sig_public_key: &[u8],
    permissions: Permissions,
    now_ms: u64,
) -> Result<Credential, CredentialError> {
    issue_credential(
        signer,
        subject_node_id,
        subject_sig_public_key,
        permissions,
        now_ms,
        DEFAULT_TTL_MS,
    )
}

/// Issue a signed `PurePqc` (v2) revocation list. `entries` are sorted and de-duplicated.
pub fn issue_revocation_list(
    signer: &dyn CredentialSigner,
    network: &str,
    serial: u64,
    issued_at_ms: u64,
    next_update_ms: u64,
    entries: Vec<RevokedKey>,
) -> Result<RevocationList, RevocationError> {
    issue_revocation_list_with_profile(
        CryptoProfile::PurePqc,
        signer,
        network,
        serial,
        issued_at_ms,
        next_update_ms,
        entries,
    )
}

/// Issue a signed revocation list for the selected [`CryptoProfile`] (`v2` `PurePqc` or `v1` `Hybrid`).
pub fn issue_revocation_list_with_profile(
    profile: CryptoProfile,
    signer: &dyn CredentialSigner,
    network: &str,
    serial: u64,
    issued_at_ms: u64,
    next_update_ms: u64,
    mut entries: Vec<RevokedKey>,
) -> Result<RevocationList, RevocationError> {
    let version = match profile {
        CryptoProfile::PurePqc => REVOCATION_LIST_VERSION_PQC,
        CryptoProfile::Hybrid => REVOCATION_LIST_VERSION_HYBRID,
    };
    entries.sort_by(|a, b| (&a.node_id, a.sig_pk_digest).cmp(&(&b.node_id, b.sig_pk_digest)));
    entries.dedup_by(|a, b| a.node_id == b.node_id && a.sig_pk_digest == b.sig_pk_digest);
    let mut list = RevocationList {
        version,
        network: network.to_string(),
        serial,
        issued_at_ms,
        next_update_ms,
        issuer_node_id: signer.node_id().to_string(),
        entries,
        signature: Vec::new(),
    };
    list.signature = signer
        .sign_with_fips_context(labels::AETHEL_REVOCATION_LIST, &list.signing_bytes())
        .map_err(|e| RevocationError::Signing(e.to_string()))?;
    Ok(list)
}

/// Generic helper: sign with any [`Convention`] through a [`CredentialSigner`] (used by the
/// crypto-agility tests).
pub fn sign_with_convention(
    signer: &dyn CredentialSigner,
    convention: Convention,
    ctx: &[u8],
    msg: &[u8],
) -> Result<Vec<u8>, SignerError> {
    match convention {
        Convention::Fips204Context => signer.sign_with_fips_context(ctx, msg),
        other => {
            let (m, _) = sigctx::frame(other, ctx, msg)
                .ok_or_else(|| SignerError::Backend("context longer than 255 bytes".into()))?;
            signer.sign_framed(&m)
        }
    }
}
