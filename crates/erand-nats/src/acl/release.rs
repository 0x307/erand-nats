//! WP-P1b C-12 (doc 10 §6.3, decision Q-4): the **release manifest** and its 2-of-3 ML-DSA-65
//! release-manager signatures.
//!
//! ```text
//! release-manifest.json      canonical JSON ([`ReleaseManifest`]): release, network, git, validity,
//!                            toolchain, every component / binary / image digest, nats-server
//! release-manifest.json.sig  {"v":1,"manifest_sha256":…,"signatures":[{key_id, signer, sig_hex}, …]}
//! release-key.pub            the TRUST ROOT {"v":1,"threshold":2,"dev":false,"keys":[3 release managers]}
//! ```
//! A signature is ML-DSA-65 under the FIPS 204 context `AETHEL_RELEASE_MANIFEST_V1`
//! ([`crate::acl::sigctx::labels::AETHEL_RELEASE_MANIFEST`]) over the **exact canonical manifest bytes**;
//! a `key_id` is `hex(SHA-256(public key))`.
//!
//! # [`verify_release`] — no override anywhere
//! * the manifest is canonical (`serde` re-serialisation reproduces the file byte for byte: sorted
//!   keys, no duplicates, no unknown fields, ≤ 256 KiB);
//! * the trust root names ≤ 8 distinct keys, `threshold ≥ 2` (a 1-of-N root is refused),
//!   `threshold ≤ keys`, every `key_id` matches its key; `"dev": true` roots exist **only** for the
//!   dev profile ([`ReleaseError::DevTrustRootInProduction`] otherwise);
//! * the signature file binds the manifest digest; **every** signature must come from a key of the
//!   trust root (an unknown signer is an error, not ignored), no signer twice, every signature must
//!   verify, and at least `threshold` distinct valid signers are required;
//! * the manifest names the expected network and is inside `created ≤ now + skew` /
//!   `now < expires`.
//!
//! The caller then pins each component: [`VerifiedRelease::check_component`].

use std::collections::BTreeMap;

use pqc_sig::fips204::MlDsa65Keypair;
use serde::{Deserialize, Serialize};
#[cfg(feature = "hybrid")]
use witan::profile::sha256_concat;
use witan::profile::{sha3_512_concat, CryptoProfile};

use crate::acl::credential::{SIG_LEN, SIG_PK_LEN};
use crate::acl::sigctx::{self, labels, Convention};

/// Pure-PQC release manifest schema version (`SHA3-512` 128-hex digests, default).
pub const MANIFEST_VERSION_PQC: u32 = 2;
/// Hybrid bridge release manifest schema version (`SHA-256` 64-hex digests).
pub const MANIFEST_VERSION_HYBRID: u32 = 1;
/// Default release manifest schema version (`PurePqc` v2).
pub const MANIFEST_VERSION: u32 = MANIFEST_VERSION_PQC;
pub const MAX_MANIFEST_BYTES: usize = 256 * 1024;
pub const MAX_SIG_FILE_BYTES: usize = 64 * 1024;
pub const MAX_TRUST_BYTES: usize = 32 * 1024;
pub const MAX_ENTRIES: usize = 512;
pub const MIN_THRESHOLD: usize = 2;
pub const MAX_TRUST_KEYS: usize = 8;
/// Clock skew tolerated for `created_at_ms`.
pub const SKEW_MS: u64 = 5 * 60 * 1000;

/// Why a release was refused. Every variant is fatal (exit 2 in `aethel-node`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ReleaseError {
    TooLarge(&'static str),
    Malformed(String),
    /// The manifest file is not the canonical serialisation of what it parses to.
    NonCanonical,
    ManifestInvalid(String),
    TrustInvalid(String),
    /// A `"dev": true` trust root outside the dev profile.
    DevTrustRootInProduction,
    /// Fewer than `need` distinct valid release-manager signatures.
    Insufficient {
        valid: usize,
        need: usize,
    },
    /// A signature by a key that is not in the trust root.
    UnknownSigner(String),
    DuplicateSigner(String),
    BadSignature(String),
    /// The signature file is for another manifest.
    ManifestDigestMismatch,
    WrongNetwork {
        manifest: String,
        expected: String,
    },
    Expired,
    NotYetValid,
    /// A pinned component hash is not the manifest's.
    ComponentNotInManifest(String),
}

impl std::fmt::Display for ReleaseError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::TooLarge(w) => write!(f, "{w} is too large"),
            Self::Malformed(m) => write!(f, "malformed: {m}"),
            Self::NonCanonical => f.write_str("release manifest is not canonical JSON"),
            Self::ManifestInvalid(m) => write!(f, "invalid release manifest: {m}"),
            Self::TrustInvalid(m) => write!(f, "invalid release trust root: {m}"),
            Self::DevTrustRootInProduction => {
                f.write_str("a dev release trust root is refused outside the dev profile")
            }
            Self::Insufficient { valid, need } => write!(
                f,
                "release manifest has {valid} valid release-manager signature(s), {need} required"
            ),
            Self::UnknownSigner(k) => write!(f, "signature by unknown release key {k}"),
            Self::DuplicateSigner(k) => write!(f, "release key {k} signed twice"),
            Self::BadSignature(k) => write!(f, "release signature of {k} does not verify"),
            Self::ManifestDigestMismatch => {
                f.write_str("signature file is bound to another manifest")
            }
            Self::WrongNetwork { manifest, expected } => {
                write!(
                    f,
                    "release is for network `{manifest}`, this node is `{expected}`"
                )
            }
            Self::Expired => f.write_str("release manifest expired"),
            Self::NotYetValid => f.write_str("release manifest is not valid yet"),
            Self::ComponentNotInManifest(c) => {
                write!(
                    f,
                    "component `{c}` is not in the signed release manifest (hash mismatch)"
                )
            }
        }
    }
}

impl std::error::Error for ReleaseError {}

fn mal(e: impl std::fmt::Display) -> ReleaseError {
    ReleaseError::Malformed(e.to_string())
}

// ───────────────────────────── manifest ─────────────────────────────

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ComponentEntry {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sha3_512: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sha256: Option<String>,
    #[serde(rename = "crate")]
    pub krate: String,
}

impl ComponentEntry {
    pub fn pqc(sha3_512: impl Into<String>, krate: impl Into<String>) -> Self {
        Self {
            sha3_512: Some(sha3_512.into()),
            sha256: None,
            krate: krate.into(),
        }
    }

    pub fn digest_for_version(&self, v: u32) -> Option<&str> {
        match v {
            MANIFEST_VERSION_PQC if self.sha256.is_none() => self.sha3_512.as_deref(),
            #[cfg(feature = "hybrid")]
            MANIFEST_VERSION_HYBRID if self.sha3_512.is_none() => self.sha256.as_deref(),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NatsServerEntry {
    pub version: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sha3_512: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sha256: Option<String>,
}

impl NatsServerEntry {
    pub fn pqc(version: impl Into<String>, sha3_512: impl Into<String>) -> Self {
        Self {
            version: version.into(),
            sha3_512: Some(sha3_512.into()),
            sha256: None,
        }
    }

    pub fn digest_for_version(&self, v: u32) -> Option<&str> {
        match v {
            MANIFEST_VERSION_PQC if self.sha256.is_none() => self.sha3_512.as_deref(),
            #[cfg(feature = "hybrid")]
            MANIFEST_VERSION_HYBRID if self.sha3_512.is_none() => self.sha256.as_deref(),
            _ => None,
        }
    }
}

/// The release manifest (field and map order = canonical order).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReleaseManifest {
    pub v: u32,
    pub release: String,
    pub network: String,
    pub git: String,
    pub created_at_ms: u64,
    pub expires_at_ms: u64,
    pub toolchain: String,
    pub components: BTreeMap<String, ComponentEntry>,
    pub binaries: BTreeMap<String, String>,
    /// Image digests (`sha3-512:…` in v2 `PurePqc`, `sha256:…` in v1 `Hybrid`).
    pub images: BTreeMap<String, String>,
    pub nats_server: NatsServerEntry,
}

fn is_lower_hex_len(s: &str, expected_len: usize) -> bool {
    s.len() == expected_len
        && s.bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

fn is_digest_for_version(s: &str, v: u32) -> bool {
    match v {
        MANIFEST_VERSION_PQC => is_lower_hex_len(s, 128),
        #[cfg(feature = "hybrid")]
        MANIFEST_VERSION_HYBRID => is_lower_hex_len(s, 64),
        _ => false,
    }
}

fn is_image_digest_for_version(s: &str, v: u32) -> bool {
    match v {
        MANIFEST_VERSION_PQC => s
            .strip_prefix("sha3-512:")
            .is_some_and(|h| is_lower_hex_len(h, 128)),
        #[cfg(feature = "hybrid")]
        MANIFEST_VERSION_HYBRID => s
            .strip_prefix("sha256:")
            .is_some_and(|h| is_lower_hex_len(h, 64)),
        _ => false,
    }
}

fn is_name(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 96
        && !s.starts_with('.')
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
}

fn is_label(s: &str, max: usize) -> bool {
    !s.is_empty() && s.len() <= max && !s.chars().any(char::is_control)
}

impl ReleaseManifest {
    /// The bytes that are signed and published.
    pub fn canonical_bytes(&self) -> Vec<u8> {
        serde_json::to_vec(self).unwrap_or_default()
    }

    /// Structural validation (digests, names, counts, validity order).
    pub fn validate(&self) -> Result<(), ReleaseError> {
        let bad = |m: &str| Err(ReleaseError::ManifestInvalid(m.into()));
        let valid_v = self.v == MANIFEST_VERSION_PQC
            || (cfg!(feature = "hybrid") && self.v == MANIFEST_VERSION_HYBRID);
        if !valid_v {
            return bad("unsupported version");
        }
        if !is_label(&self.release, 64)
            || !is_label(&self.git, 64)
            || !is_label(&self.toolchain, 64)
        {
            return bad("release / git / toolchain labels");
        }
        if !is_name(&self.network) {
            return bad("network");
        }
        if self.expires_at_ms <= self.created_at_ms {
            return bad("expires_at_ms must be after created_at_ms");
        }
        if self.components.is_empty()
            || self.components.len() + self.binaries.len() + self.images.len() > MAX_ENTRIES
        {
            return bad("component / binary / image count");
        }
        for (n, c) in &self.components {
            let ok_digest = c
                .digest_for_version(self.v)
                .is_some_and(|d| is_digest_for_version(d, self.v));
            if !is_name(n) || !ok_digest || !is_label(&c.krate, 96) {
                return bad("component entry");
            }
        }
        for (n, h) in &self.binaries {
            if !is_name(n) || !is_digest_for_version(h, self.v) {
                return bad("binary entry");
            }
        }
        for (n, d) in &self.images {
            if !is_name(n) || !is_image_digest_for_version(d, self.v) {
                return bad("image entry");
            }
        }
        let ok_nats = self
            .nats_server
            .digest_for_version(self.v)
            .is_some_and(|d| is_digest_for_version(d, self.v));
        if !is_label(&self.nats_server.version, 32) || !ok_nats {
            return bad("nats_server entry");
        }
        Ok(())
    }

    /// Strict parse of a manifest file: size, schema, **canonical bytes**, structure.
    pub fn parse(bytes: &[u8]) -> Result<Self, ReleaseError> {
        if bytes.len() > MAX_MANIFEST_BYTES {
            return Err(ReleaseError::TooLarge("release manifest"));
        }
        let m: ReleaseManifest = serde_json::from_slice(bytes).map_err(mal)?;
        if m.canonical_bytes() != bytes {
            return Err(ReleaseError::NonCanonical);
        }
        m.validate()?;
        Ok(m)
    }
}

// ───────────────────────────── trust root / signatures ─────────────────────────────

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TrustKey {
    pub key_id: String,
    pub name: String,
    pub sig_public_key_hex: String,
}

/// `release-key.pub`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TrustRoot {
    pub v: u32,
    pub threshold: u32,
    /// Dev trust roots (keys generated on the dev host) are accepted by the dev profile only.
    #[serde(default)]
    pub dev: bool,
    pub keys: Vec<TrustKey>,
}

/// Pure-PQC `hex(SHA3-512(public key))` (128 hex chars, default).
pub fn key_id(pk: &[u8]) -> String {
    key_id_for_version(pk, MANIFEST_VERSION_PQC)
}

/// Version-dispatched `key_id` (`SHA3-512` 128-hex for v2 `PurePqc`, `SHA-256` 64-hex for v1 `Hybrid`).
pub fn key_id_for_version(pk: &[u8], v: u32) -> String {
    match v {
        #[cfg(feature = "hybrid")]
        MANIFEST_VERSION_HYBRID => hex::encode(sha256_concat(&[pk])),
        _ => hex::encode(sha3_512_concat(&[pk])),
    }
}

fn manifest_digest_for_version(manifest_bytes: &[u8], v: u32) -> String {
    match v {
        #[cfg(feature = "hybrid")]
        MANIFEST_VERSION_HYBRID => hex::encode(sha256_concat(&[manifest_bytes])),
        _ => hex::encode(sha3_512_concat(&[manifest_bytes])),
    }
}

impl TrustRoot {
    pub fn parse(bytes: &[u8]) -> Result<Self, ReleaseError> {
        if bytes.len() > MAX_TRUST_BYTES {
            return Err(ReleaseError::TooLarge("release trust root"));
        }
        let t: TrustRoot = serde_json::from_slice(bytes).map_err(mal)?;
        t.validate()?;
        Ok(t)
    }

    fn validate(&self) -> Result<(), ReleaseError> {
        let bad = |m: &str| Err(ReleaseError::TrustInvalid(m.into()));
        let valid_v = self.v == MANIFEST_VERSION_PQC
            || (cfg!(feature = "hybrid") && self.v == MANIFEST_VERSION_HYBRID);
        if !valid_v {
            return bad("unsupported version");
        }
        let (t, n) = (self.threshold as usize, self.keys.len());
        if t < MIN_THRESHOLD {
            return bad(
                "threshold must be at least 2 (a single release manager must never suffice)",
            );
        }
        if n > MAX_TRUST_KEYS || t > n {
            return bad("threshold exceeds the number of keys, or more than 8 keys");
        }
        let mut seen = std::collections::BTreeSet::new();
        for k in &self.keys {
            let pk = hex::decode(&k.sig_public_key_hex)
                .map_err(|_| ReleaseError::TrustInvalid("public key is not hex".into()))?;
            if pk.len() != SIG_PK_LEN
                || key_id_for_version(&pk, self.v) != k.key_id
                || !is_label(&k.name, 64)
            {
                return bad(
                    "a key is malformed or its key_id does not match the public key digest",
                );
            }
            if !seen.insert(k.key_id.clone()) {
                return bad("duplicate key");
            }
        }
        Ok(())
    }

    fn key(&self, id: &str) -> Option<&TrustKey> {
        self.keys.iter().find(|k| k.key_id == id)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SigEntry {
    pub key_id: String,
    pub signer: String,
    pub sig_hex: String,
}

/// `release-manifest.json.sig` (`v: 2` `PurePqc` `manifest_sha3_512` default; `v: 1` `Hybrid` `manifest_sha256`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SigFile {
    pub v: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub manifest_sha3_512: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub manifest_sha256: Option<String>,
    pub signatures: Vec<SigEntry>,
}

impl SigFile {
    pub fn manifest_digest(&self) -> Option<&str> {
        match self.v {
            MANIFEST_VERSION_PQC if self.manifest_sha256.is_none() => {
                self.manifest_sha3_512.as_deref()
            }
            #[cfg(feature = "hybrid")]
            MANIFEST_VERSION_HYBRID if self.manifest_sha3_512.is_none() => {
                self.manifest_sha256.as_deref()
            }
            _ => None,
        }
    }

    pub fn parse(bytes: &[u8]) -> Result<Self, ReleaseError> {
        if bytes.len() > MAX_SIG_FILE_BYTES {
            return Err(ReleaseError::TooLarge("release signature file"));
        }
        let s: SigFile = serde_json::from_slice(bytes).map_err(mal)?;
        let ok_digest = s
            .manifest_digest()
            .is_some_and(|d| is_digest_for_version(d, s.v));
        if !ok_digest || s.signatures.len() > MAX_TRUST_KEYS {
            return Err(mal("signature file header"));
        }
        Ok(s)
    }

    pub fn to_bytes(&self) -> Vec<u8> {
        let mut b = serde_json::to_vec_pretty(self).unwrap_or_default();
        b.push(b'\n');
        b
    }
}

/// The `PurePqc` (v2) trust-root entry of a release manager's 32-byte ML-DSA-65 seed.
pub fn trust_key_from_seed(seed: &[u8], name: &str) -> Result<TrustKey, String> {
    trust_key_from_seed_with_profile(CryptoProfile::PurePqc, seed, name)
}

/// Profile-dispatched trust-root entry of a release manager's 32-byte ML-DSA-65 seed.
pub fn trust_key_from_seed_with_profile(
    profile: CryptoProfile,
    seed: &[u8],
    name: &str,
) -> Result<TrustKey, String> {
    let v = match profile {
        CryptoProfile::PurePqc => MANIFEST_VERSION_PQC,
        CryptoProfile::Hybrid => MANIFEST_VERSION_HYBRID,
    };
    let kp = MlDsa65Keypair::from_secret_key_bytes(seed).map_err(|e| format!("seed: {e}"))?;
    let pk = kp.public_key().bytes.clone();
    Ok(TrustKey {
        key_id: key_id_for_version(&pk, v),
        name: name.to_string(),
        sig_public_key_hex: hex::encode(pk),
    })
}

/// `PurePqc` (v2) `release-key.pub` bytes for `keys` (validated: threshold ≥ 2, ≤ 8 distinct keys).
pub fn trust_root_bytes(
    keys: Vec<TrustKey>,
    threshold: u32,
    dev: bool,
) -> Result<Vec<u8>, ReleaseError> {
    let t = TrustRoot {
        v: MANIFEST_VERSION_PQC,
        threshold,
        dev,
        keys,
    };
    t.validate()?;
    let mut b = serde_json::to_vec_pretty(&t).map_err(mal)?;
    b.push(b'\n');
    Ok(b)
}

/// A release manager signs the canonical manifest bytes offline (matching the manifest's `v`).
pub fn sign_manifest(manifest_bytes: &[u8], seed: &[u8], signer: &str) -> Result<SigFile, String> {
    let m = ReleaseManifest::parse(manifest_bytes).map_err(|e| e.to_string())?;
    let kp = MlDsa65Keypair::from_secret_key_bytes(seed).map_err(|e| format!("seed: {e}"))?;
    let pk = kp.public_key().bytes.clone();
    let sig = sigctx::sign(
        &kp,
        Convention::Fips204Context,
        labels::AETHEL_RELEASE_MANIFEST,
        manifest_bytes,
    )?;
    let digest = manifest_digest_for_version(manifest_bytes, m.v);
    let (manifest_sha3_512, manifest_sha256) = if m.v == MANIFEST_VERSION_PQC {
        (Some(digest), None)
    } else {
        (None, Some(digest))
    };
    Ok(SigFile {
        v: m.v,
        manifest_sha3_512,
        manifest_sha256,
        signatures: vec![SigEntry {
            key_id: key_id_for_version(&pk, m.v),
            signer: signer.to_string(),
            sig_hex: hex::encode(sig),
        }],
    })
}

/// Merge partial signature files (same manifest digest; a key once) into the published file.
pub fn combine(
    manifest_bytes: &[u8],
    partials: &[SigFile],
    trust: &[u8],
    now_ms: u64,
) -> Result<Vec<u8>, ReleaseError> {
    let m = ReleaseManifest::parse(manifest_bytes)?;
    let digest = manifest_digest_for_version(manifest_bytes, m.v);
    let (manifest_sha3_512, manifest_sha256) = if m.v == MANIFEST_VERSION_PQC {
        (Some(digest.clone()), None)
    } else {
        (None, Some(digest.clone()))
    };
    let mut out = SigFile {
        v: m.v,
        manifest_sha3_512,
        manifest_sha256,
        signatures: Vec::new(),
    };
    for p in partials {
        if p.v != m.v || p.manifest_digest() != Some(digest.as_str()) {
            return Err(ReleaseError::ManifestDigestMismatch);
        }
        for s in &p.signatures {
            if out.signatures.iter().any(|e| e.key_id == s.key_id) {
                return Err(ReleaseError::DuplicateSigner(s.key_id.clone()));
            }
            out.signatures.push(s.clone());
        }
    }
    out.signatures.sort_by(|a, b| a.key_id.cmp(&b.key_id));
    let bytes = out.to_bytes();
    verify_release(manifest_bytes, &bytes, trust, &m.network, now_ms, true)?;
    Ok(bytes)
}

// ───────────────────────────── verification ─────────────────────────────

/// A release that passed [`verify_release`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedRelease {
    pub manifest: ReleaseManifest,
    /// Names of the release managers whose signatures verified.
    pub signers: Vec<String>,
    pub dev_trust_root: bool,
}

impl VerifiedRelease {
    /// `digest_hex` (lower-case `SHA3-512` for v2 `PurePqc`, `SHA-256` for v1 `Hybrid`) must equal
    /// the manifest's entry for component `name`.
    pub fn check_component(&self, name: &str, digest_hex: &str) -> Result<(), ReleaseError> {
        match self.manifest.components.get(name) {
            Some(c) if c.digest_for_version(self.manifest.v) == Some(digest_hex) => Ok(()),
            _ => Err(ReleaseError::ComponentNotInManifest(name.to_string())),
        }
    }
}

/// See the module docs. `allow_dev_trust_root` is `true` only for the dev profile.
pub fn verify_release(
    manifest_bytes: &[u8],
    sig_bytes: &[u8],
    trust_bytes: &[u8],
    expect_network: &str,
    now_ms: u64,
    allow_dev_trust_root: bool,
) -> Result<VerifiedRelease, ReleaseError> {
    let trust = TrustRoot::parse(trust_bytes)?;
    if trust.dev && !allow_dev_trust_root {
        return Err(ReleaseError::DevTrustRootInProduction);
    }
    let manifest = ReleaseManifest::parse(manifest_bytes)?;
    let sf = SigFile::parse(sig_bytes)?;
    if trust.v != manifest.v || sf.v != manifest.v {
        return Err(ReleaseError::ManifestDigestMismatch);
    }
    if sf.manifest_digest()
        != Some(manifest_digest_for_version(manifest_bytes, manifest.v).as_str())
    {
        return Err(ReleaseError::ManifestDigestMismatch);
    }
    let mut signers: Vec<String> = Vec::new();
    let mut seen = std::collections::BTreeSet::new();
    for s in &sf.signatures {
        let k = trust
            .key(&s.key_id)
            .ok_or_else(|| ReleaseError::UnknownSigner(s.key_id.clone()))?;
        if !seen.insert(s.key_id.clone()) {
            return Err(ReleaseError::DuplicateSigner(s.key_id.clone()));
        }
        let pk = hex::decode(&k.sig_public_key_hex).map_err(|_| mal("trust key"))?;
        let sig =
            hex::decode(&s.sig_hex).map_err(|_| ReleaseError::BadSignature(s.key_id.clone()))?;
        if sig.len() != SIG_LEN
            || !sigctx::verify(
                &pk,
                Convention::Fips204Context,
                labels::AETHEL_RELEASE_MANIFEST,
                manifest_bytes,
                &sig,
            )
        {
            return Err(ReleaseError::BadSignature(s.key_id.clone()));
        }
        signers.push(k.name.clone());
    }
    let need = trust.threshold as usize;
    if signers.len() < need {
        return Err(ReleaseError::Insufficient {
            valid: signers.len(),
            need,
        });
    }
    if manifest.network != expect_network {
        return Err(ReleaseError::WrongNetwork {
            manifest: manifest.network.clone(),
            expected: expect_network.to_string(),
        });
    }
    if manifest.created_at_ms > now_ms.saturating_add(SKEW_MS) {
        return Err(ReleaseError::NotYetValid);
    }
    if now_ms >= manifest.expires_at_ms {
        return Err(ReleaseError::Expired);
    }
    Ok(VerifiedRelease {
        manifest,
        signers,
        dev_trust_root: trust.dev,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    const NOW: u64 = 1_800_000_000_000;

    fn manifest(network: &str) -> ReleaseManifest {
        let h = |c: char| c.to_string().repeat(128);
        ReleaseManifest {
            v: MANIFEST_VERSION_PQC,
            release: "v0.3.0".into(),
            network: network.into(),
            git: "abcdef0".into(),
            created_at_ms: NOW - 1_000,
            expires_at_ms: NOW + 86_400_000,
            toolchain: "1.97.0".into(),
            components: BTreeMap::from([
                (
                    "witan.wasm".into(),
                    ComponentEntry::pqc(h('a'), "witan 0.3.0"),
                ),
                (
                    "erand_nats.wasm".into(),
                    ComponentEntry::pqc(h('b'), "erand-nats 0.2.0"),
                ),
            ]),
            binaries: BTreeMap::from([("aethel-node".into(), h('c'))]),
            images: BTreeMap::new(),
            nats_server: NatsServerEntry::pqc("2.15.1", h('d')),
        }
    }

    struct Rm {
        seed: [u8; 32],
        name: String,
    }

    fn managers(n: usize) -> Vec<Rm> {
        (0..n)
            .map(|i| {
                let mut seed = [0u8; 32];
                rand::RngCore::fill_bytes(&mut rand::rngs::OsRng, &mut seed);
                Rm {
                    seed,
                    name: format!("rm-{i}"),
                }
            })
            .collect()
    }

    fn trust(rms: &[Rm], threshold: u32, dev: bool) -> Vec<u8> {
        let keys = rms
            .iter()
            .map(|r| {
                let pk = MlDsa65Keypair::from_secret_key_bytes(&r.seed)
                    .unwrap()
                    .public_key()
                    .bytes
                    .clone();
                TrustKey {
                    key_id: key_id(&pk),
                    name: r.name.clone(),
                    sig_public_key_hex: hex::encode(pk),
                }
            })
            .collect();
        serde_json::to_vec(&TrustRoot {
            v: MANIFEST_VERSION_PQC,
            threshold,
            dev,
            keys,
        })
        .unwrap()
    }

    fn sign(m: &[u8], r: &Rm) -> SigFile {
        sign_manifest(m, &r.seed, &r.name).unwrap()
    }

    fn sigs(m: &[u8], who: &[&Rm]) -> Vec<u8> {
        let parts: Vec<SigFile> = who.iter().map(|r| sign(m, r)).collect();
        let mut out = SigFile {
            v: MANIFEST_VERSION_PQC,
            manifest_sha3_512: Some(hex::encode(sha3_512_concat(&[m]))),
            manifest_sha256: None,
            signatures: vec![],
        };
        for p in parts {
            out.signatures.extend(p.signatures);
        }
        out.to_bytes()
    }

    #[test]
    fn two_of_three_verifies_and_pins_components() {
        let rms = managers(3);
        let m = manifest("testnet").canonical_bytes();
        let t = trust(&rms, 2, false);
        let s = sigs(&m, &[&rms[0], &rms[2]]);
        let v = verify_release(&m, &s, &t, "testnet", NOW, false).unwrap();
        assert_eq!(v.signers, vec!["rm-0", "rm-2"]);
        assert!(v.check_component("witan.wasm", &"a".repeat(128)).is_ok());
        assert_eq!(
            v.check_component("witan.wasm", &"f".repeat(128)),
            Err(ReleaseError::ComponentNotInManifest("witan.wasm".into()))
        );
        assert!(v.check_component("other.wasm", &"a".repeat(128)).is_err());
        // all three also fine
        assert!(verify_release(
            &m,
            &sigs(&m, &[&rms[0], &rms[1], &rms[2]]),
            &t,
            "testnet",
            NOW,
            false
        )
        .is_ok());
        // combine produces exactly what verify accepts
        let c = combine(&m, &[sign(&m, &rms[1]), sign(&m, &rms[0])], &t, NOW).unwrap();
        assert!(verify_release(&m, &c, &t, "testnet", NOW, false).is_ok());
    }

    #[test]
    fn refusals() {
        let rms = managers(3);
        let outsider = managers(1).remove(0);
        let m = manifest("testnet").canonical_bytes();
        let t = trust(&rms, 2, false);
        let v = |m: &[u8], s: &[u8], t: &[u8], net: &str, now: u64, dev: bool| {
            verify_release(m, s, t, net, now, dev)
        };
        // one signature is not enough
        assert_eq!(
            v(&m, &sigs(&m, &[&rms[0]]), &t, "testnet", NOW, false).unwrap_err(),
            ReleaseError::Insufficient { valid: 1, need: 2 }
        );
        // an unknown signer, even next to two valid ones
        assert!(matches!(
            v(
                &m,
                &sigs(&m, &[&rms[0], &rms[1], &outsider]),
                &t,
                "testnet",
                NOW,
                false
            ),
            Err(ReleaseError::UnknownSigner(_))
        ));
        // the same signer twice does not count twice
        assert!(matches!(
            v(
                &m,
                &sigs(&m, &[&rms[0], &rms[0]]),
                &t,
                "testnet",
                NOW,
                false
            ),
            Err(ReleaseError::DuplicateSigner(_))
        ));
        // a bad signature (flipped bit), a signature over other bytes
        let mut sf = SigFile::parse(&sigs(&m, &[&rms[0], &rms[1]])).unwrap();
        let mut b = hex::decode(&sf.signatures[0].sig_hex).unwrap();
        b[3] ^= 1;
        sf.signatures[0].sig_hex = hex::encode(b);
        assert!(matches!(
            v(&m, &sf.to_bytes(), &t, "testnet", NOW, false),
            Err(ReleaseError::BadSignature(_))
        ));
        // tampered manifest: still canonical, but the signature file is bound to another digest
        let mut m2 = manifest("testnet");
        m2.git = "deadbee".into();
        assert_eq!(
            v(
                &m2.canonical_bytes(),
                &sigs(&m, &[&rms[0], &rms[1]]),
                &t,
                "testnet",
                NOW,
                false
            )
            .unwrap_err(),
            ReleaseError::ManifestDigestMismatch
        );
        // non-canonical manifest bytes (whitespace) are refused even if they parse
        let pretty = serde_json::to_vec_pretty(&manifest("testnet")).unwrap();
        assert_eq!(
            ReleaseManifest::parse(&pretty).unwrap_err(),
            ReleaseError::NonCanonical
        );
        // network / validity
        let s = sigs(&m, &[&rms[0], &rms[1]]);
        assert!(matches!(
            v(&m, &s, &t, "othernet", NOW, false),
            Err(ReleaseError::WrongNetwork { .. })
        ));
        assert_eq!(
            v(&m, &s, &t, "testnet", NOW + 2 * 86_400_000, false).unwrap_err(),
            ReleaseError::Expired
        );
        assert_eq!(
            v(&m, &s, &t, "testnet", NOW - 3_600_000, false).unwrap_err(),
            ReleaseError::NotYetValid
        );
        // the dev trust root only with the dev profile
        let dev = trust(&rms, 2, true);
        assert_eq!(
            v(&m, &s, &dev, "testnet", NOW, false).unwrap_err(),
            ReleaseError::DevTrustRootInProduction
        );
        assert!(
            v(&m, &s, &dev, "testnet", NOW, true)
                .unwrap()
                .dev_trust_root
        );
        // a 1-of-N root, threshold above the key count, duplicate keys, a wrong key id
        assert!(matches!(
            v(&m, &s, &trust(&rms, 1, false), "testnet", NOW, false),
            Err(ReleaseError::TrustInvalid(_))
        ));
        assert!(matches!(
            v(&m, &s, &trust(&rms, 4, false), "testnet", NOW, false),
            Err(ReleaseError::TrustInvalid(_))
        ));
        let mut tr: TrustRoot = serde_json::from_slice(&t).unwrap();
        tr.keys[1] = tr.keys[0].clone();
        assert!(matches!(
            v(
                &m,
                &s,
                &serde_json::to_vec(&tr).unwrap(),
                "testnet",
                NOW,
                false
            ),
            Err(ReleaseError::TrustInvalid(_))
        ));
        let mut tr: TrustRoot = serde_json::from_slice(&t).unwrap();
        tr.keys[0].key_id = "0".repeat(128);
        assert!(matches!(
            v(
                &m,
                &s,
                &serde_json::to_vec(&tr).unwrap(),
                "testnet",
                NOW,
                false
            ),
            Err(ReleaseError::TrustInvalid(_))
        ));
        // size bounds / garbage
        assert!(matches!(
            ReleaseManifest::parse(&vec![b' '; MAX_MANIFEST_BYTES + 1]),
            Err(ReleaseError::TooLarge(_))
        ));
        assert!(v(b"", b"", b"", "testnet", NOW, true).is_err());
        // combine refuses a set that aethel-node would refuse
        assert!(combine(&m, &[sign(&m, &rms[0])], &t, NOW).is_err());
        assert!(matches!(
            combine(&m, &[sign(&m, &rms[0]), sign(&m, &rms[0])], &t, NOW),
            Err(ReleaseError::DuplicateSigner(_))
        ));
    }

    #[test]
    fn manifest_structure_is_validated() {
        let mut m = manifest("testnet");
        m.components
            .insert("bad name".into(), ComponentEntry::pqc("a".repeat(128), "x"));
        assert!(m.validate().is_err());
        let mut m = manifest("testnet");
        m.components.get_mut("witan.wasm").unwrap().sha3_512 = Some("A".repeat(128));
        assert!(m.validate().is_err());
        let mut m = manifest("testnet");
        m.images.insert("aethel-node".into(), "latest".into());
        assert!(m.validate().is_err());
        m.images.insert(
            "aethel-node".into(),
            format!("sha3-512:{}", "e".repeat(128)),
        );
        assert!(m.validate().is_ok());
        let mut m = manifest("testnet");
        m.expires_at_ms = m.created_at_ms;
        assert!(m.validate().is_err());
        let mut m = manifest("testnet");
        m.components.clear();
        assert!(m.validate().is_err());
    }
}
