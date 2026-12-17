//! Signed revocation list with a monotonic serial, and the fail-closed [`RevocationState`].
//!
//! Formats (`AETHEL_REVOCATION_LIST_V1` FIPS 204 context convention, `ML-DSA-65` by a trusted
//! **revocation signer** — never by a credential issuer; the signer key is supplied by verifier):
//! * **v2 (`PurePqc` default)**: `64`-byte `SHA3-512` key digest + optional full `1952`-byte
//!   `ML-DSA-65` `SigPublicKey` for direct key-equality matching without intermediate hashing.
//! * **v1 (`Hybrid` bridge, `#[cfg(feature = "hybrid")]`)**: legacy `32`-byte `SHA-256` key digest.

use std::collections::{HashMap, HashSet};

use pqc_sig::types::{SigAlgorithm, SigPublicKey};
#[cfg(feature = "hybrid")]
use witan::profile::sha256_concat;
use witan::profile::{sha3_512_concat, CryptoDigest, CryptoProfile};
use witan::secure::AdmissionError;

use crate::acl::codec::{put_bytes, put_str, put_u64, Reader};
use crate::acl::credential::{
    TrustedIssuer, CLOCK_SKEW_TOLERANCE_MS, MAX_ID_BYTES, SIG_LEN, SIG_PK_LEN,
};
use crate::acl::error::{CodecError, RevocationError};
use crate::acl::sigctx::{labels, verify, Convention};

/// Pure-PQC revocation list wire version (`SHA3-512` + optional full `SigPublicKey`).
pub const REVOCATION_LIST_VERSION_PQC: u8 = 2;
/// Hybrid bridge revocation list wire version (`SHA-256`).
pub const REVOCATION_LIST_VERSION_HYBRID: u8 = 1;
/// Default revocation list wire version (`PurePqc` v2).
pub const REVOCATION_LIST_VERSION: u8 = REVOCATION_LIST_VERSION_PQC;
/// Maximum entries per list.
pub const MAX_REVOCATION_ENTRIES: usize = 4096;
/// Upper bound of an encoded list (4096 entries with embedded 1952B keys fits within 10 MiB).
pub const MAX_REVOCATION_LIST_BYTES: usize = 10 * 1024 * 1024;

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct FullKeyId {
    algorithm: SigAlgorithm,
    bytes: Vec<u8>,
}

impl From<&SigPublicKey> for FullKeyId {
    fn from(pk: &SigPublicKey) -> Self {
        Self {
            algorithm: pk.algorithm,
            bytes: pk.bytes.clone(),
        }
    }
}

/// One revoked `(node, witan key)` pair.
#[derive(Debug, Clone, PartialEq)]
pub struct RevokedKey {
    pub node_id: String,
    /// Cryptographic digest (`SHA3-512` in `PurePqc` v2, `SHA-256` in `Hybrid` v1) of the
    /// witan `ML-DSA-65` public key.
    pub sig_pk_digest: CryptoDigest,
    /// Optional full `ML-DSA-65` public key (`1952` bytes) carried in v2 `PurePqc` lists for
    /// direct key-equality matching without intermediate hashing.
    pub sig_public_key: Option<SigPublicKey>,
    pub revoked_at_ms: u64,
}

impl Eq for RevokedKey {}

impl RevokedKey {
    /// Construct a `PurePqc` v2 revoked-key entry carrying BOTH the full `1952`-byte `ML-DSA-65`
    /// `SigPublicKey` and its `64`-byte `SHA3-512` digest.
    pub fn from_public_key(
        node_id: impl Into<String>,
        sig_public_key: &[u8],
        revoked_at_ms: u64,
    ) -> Self {
        let digest = sha3_512_concat(&[sig_public_key]);
        let pk = (sig_public_key.len() == SIG_PK_LEN)
            .then(|| SigPublicKey::new(SigAlgorithm::MlDsa65, sig_public_key.to_vec()));
        Self {
            node_id: node_id.into(),
            sig_pk_digest: CryptoDigest::Sha3_512(digest),
            sig_public_key: pk,
            revoked_at_ms,
        }
    }

    /// Construct a revoked-key entry from a precomputed [`CryptoDigest`] (`[u8; 64]` or `[u8; 32]`).
    pub fn from_digest(
        node_id: impl Into<String>,
        sig_pk_digest: impl Into<CryptoDigest>,
        revoked_at_ms: u64,
    ) -> Self {
        Self {
            node_id: node_id.into(),
            sig_pk_digest: sig_pk_digest.into(),
            sig_public_key: None,
            revoked_at_ms,
        }
    }

    /// Construct a `Hybrid` v1 revoked-key entry (`32`-byte `SHA-256` digest).
    #[cfg(feature = "hybrid")]
    pub fn from_public_key_hybrid(
        node_id: impl Into<String>,
        sig_public_key: &[u8],
        revoked_at_ms: u64,
    ) -> Self {
        Self {
            node_id: node_id.into(),
            sig_pk_digest: CryptoDigest::Sha256(sha256_concat(&[sig_public_key])),
            sig_public_key: None,
            revoked_at_ms,
        }
    }
}

/// A signed revocation list.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RevocationList {
    pub version: u8,
    pub network: String,
    pub serial: u64,
    pub issued_at_ms: u64,
    /// The list must be replaced by this time; afterwards the state is stale (fail closed).
    pub next_update_ms: u64,
    pub issuer_node_id: String,
    pub entries: Vec<RevokedKey>,
    pub signature: Vec<u8>,
}

impl RevocationList {
    /// Returns the [`CryptoProfile`] of this revocation list (`PurePqc` for v2, `Hybrid` for v1).
    pub fn profile(&self) -> CryptoProfile {
        if self.version == REVOCATION_LIST_VERSION_HYBRID {
            CryptoProfile::Hybrid
        } else {
            CryptoProfile::PurePqc
        }
    }

    fn encode_fields(&self, out: &mut Vec<u8>) {
        out.push(self.version);
        put_str(out, &self.network);
        put_u64(out, self.serial);
        put_u64(out, self.issued_at_ms);
        put_u64(out, self.next_update_ms);
        put_str(out, &self.issuer_node_id);
        put_u64(out, self.entries.len() as u64);
        for e in &self.entries {
            put_str(out, &e.node_id);
            if self.version == REVOCATION_LIST_VERSION_PQC {
                let d64: [u8; 64] = match (&e.sig_pk_digest, &e.sig_public_key) {
                    (CryptoDigest::Sha3_512(d), _) => *d,
                    (_, Some(pk)) => sha3_512_concat(&[&pk.bytes]),
                    (CryptoDigest::Sha256(d32), None) => {
                        let mut wide = [0u8; 64];
                        wide[..32].copy_from_slice(d32);
                        wide
                    }
                };
                out.extend_from_slice(&d64);
                match &e.sig_public_key {
                    Some(pk) if pk.bytes.len() == SIG_PK_LEN => {
                        out.push(1);
                        out.extend_from_slice(&pk.bytes);
                    }
                    _ => out.push(0),
                }
            } else {
                out.extend_from_slice(&e.sig_pk_digest.as_bytes()[..32]);
            }
            put_u64(out, e.revoked_at_ms);
        }
    }

    /// Signed bytes (everything except the signature).
    pub fn signing_bytes(&self) -> Vec<u8> {
        let mut out = Vec::new();
        self.encode_fields(&mut out);
        out
    }

    /// Canonical encoding.
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::new();
        self.encode_fields(&mut out);
        put_bytes(&mut out, &self.signature);
        out
    }

    /// Strict decode (does not verify the signature).
    pub fn decode(bytes: &[u8]) -> Result<Self, CodecError> {
        if bytes.len() > MAX_REVOCATION_LIST_BYTES {
            return Err(CodecError::TooLarge);
        }
        let mut r = Reader::new(bytes);
        let version = r.u8()?;
        let is_pqc = match version {
            REVOCATION_LIST_VERSION_PQC => true,
            #[cfg(feature = "hybrid")]
            REVOCATION_LIST_VERSION_HYBRID => false,
            other => return Err(CodecError::UnsupportedVersion(other)),
        };
        let network = r.string(MAX_ID_BYTES)?;
        let serial = r.u64()?;
        let issued_at_ms = r.u64()?;
        let next_update_ms = r.u64()?;
        let issuer_node_id = r.string(MAX_ID_BYTES)?;
        let n = r.u64()?;
        let min_entry = if is_pqc { 8 + 64 + 1 + 8 } else { 8 + 32 + 8 };
        if n > MAX_REVOCATION_ENTRIES as u64 || n.saturating_mul(min_entry) > r.remaining() as u64 {
            return Err(CodecError::LengthExceeded);
        }
        let mut entries: Vec<RevokedKey> = Vec::with_capacity(n as usize);
        for _ in 0..n {
            let node_id = r.string(MAX_ID_BYTES)?;
            let (sig_pk_digest, sig_public_key) = if is_pqc {
                let d64 = r.array::<64>()?;
                let has_pk = r.u8()?;
                let pk = match has_pk {
                    0 => None,
                    1 => {
                        let pk_bytes = r.array::<SIG_PK_LEN>()?.to_vec();
                        if sha3_512_concat(&[&pk_bytes]) != d64 {
                            return Err(CodecError::InvalidTag);
                        }
                        Some(SigPublicKey::new(SigAlgorithm::MlDsa65, pk_bytes))
                    }
                    _ => return Err(CodecError::InvalidTag),
                };
                (CryptoDigest::Sha3_512(d64), pk)
            } else {
                (CryptoDigest::Sha256(r.array::<32>()?), None)
            };
            let revoked_at_ms = r.u64()?;
            let e = RevokedKey {
                node_id,
                sig_pk_digest,
                sig_public_key,
                revoked_at_ms,
            };
            if let Some(prev) = entries.last() {
                // strictly increasing ⇒ canonical order and no duplicates
                if (&prev.node_id, prev.sig_pk_digest) >= (&e.node_id, e.sig_pk_digest) {
                    return Err(CodecError::InvalidTag);
                }
            }
            entries.push(e);
        }
        let signature = r.bytes(SIG_LEN)?;
        r.finish()?;
        if signature.len() != SIG_LEN {
            return Err(CodecError::InvalidSize);
        }
        Ok(Self {
            version,
            network,
            serial,
            issued_at_ms,
            next_update_ms,
            issuer_node_id,
            entries,
            signature,
        })
    }

    /// Cryptographic digest of `encode()` (`SHA3-512` for v2 `PurePqc`, `SHA-256` for v1 `Hybrid`).
    pub fn digest(&self) -> CryptoDigest {
        let encoded = self.encode();
        if self.version == REVOCATION_LIST_VERSION_HYBRID {
            #[cfg(feature = "hybrid")]
            {
                return CryptoDigest::Sha256(sha256_concat(&[&encoded]));
            }
        }
        CryptoDigest::Sha3_512(sha3_512_concat(&[&encoded]))
    }

    /// Verify the signature against `issuer_pk`.
    pub fn verify_signature(&self, issuer_pk: &[u8]) -> bool {
        verify(
            issuer_pk,
            Convention::Fips204Context,
            labels::AETHEL_REVOCATION_LIST,
            &self.signing_bytes(),
            &self.signature,
        )
    }
}

/// Freshness policy of the applied list.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RevocationPolicy {
    /// Maximum age of `issued_at_ms` regardless of `next_update_ms`.
    pub max_age_ms: u64,
    /// Require every new list to contain all previously revoked entries.
    pub require_cumulative: bool,
    /// Clock-skew tolerance when judging `issued_at_ms`.
    pub clock_skew_ms: u64,
}

impl Default for RevocationPolicy {
    fn default() -> Self {
        Self {
            max_age_ms: 15 * 60 * 1000,
            require_cumulative: true,
            clock_skew_ms: CLOCK_SKEW_TOLERANCE_MS,
        }
    }
}

#[derive(Debug, Clone)]
struct Applied {
    serial: u64,
    digest: CryptoDigest,
    issued_at_ms: u64,
    next_update_ms: u64,
    /// Canonical primary entries `(node_id, primary_digest)` for cumulativeness checking.
    canonical_entries: HashSet<(String, CryptoDigest)>,
    /// `(node_id, full SigPublicKey) → revoked_at_ms` for direct key-equality matching.
    revoked_pks: HashMap<(String, FullKeyId), u64>,
    /// `(node_id, key digest) → revoked_at_ms` (needed for as-of admission & digest-only frames).
    revoked_digests: HashMap<(String, CryptoDigest), u64>,
}

/// Outcome of [`RevocationState::apply`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ApplyOutcome {
    /// The list replaced the previous state.
    Applied { serial: u64, entries: usize },
    /// The identical list was already applied (freshness is **not** extended).
    AlreadyApplied,
}

/// Fail-closed revocation state matching full [`SigPublicKey`] bytes directly as well as
/// `SHA3-512` (`PurePqc`) and optional `SHA-256` (`Hybrid`) key digests.
#[derive(Debug, Clone, Default)]
pub struct RevocationState {
    applied: Option<Applied>,
    /// Sticky full-public-key revocations ingested directly (e.g. from `aethel-auth`).
    direct_revoked_pks: HashMap<FullKeyId, u64>,
    /// Sticky key-digest revocations (`SHA3-512` and optional `SHA-256`).
    direct_revoked_digests: HashMap<CryptoDigest, u64>,
}

impl RevocationState {
    /// Empty state: **unavailable** until the first list is applied.
    pub fn new() -> Self {
        Self::default()
    }

    /// Records a sticky full [`SigPublicKey`] revocation directly (retaining the earliest
    /// `revoked_at_ms` timestamp if already present), also indexing its `SHA3-512` (and optional
    /// `SHA-256`) digest so frame-digest admission sees the revocation immediately.
    pub fn record_revoked_public_key(&mut self, pk: SigPublicKey, revoked_at_ms: u64) {
        let d64 = CryptoDigest::Sha3_512(sha3_512_concat(&[&pk.bytes]));
        self.record_revoked_key_digest(d64, revoked_at_ms);
        #[cfg(feature = "hybrid")]
        {
            let d32 = CryptoDigest::Sha256(sha256_concat(&[&pk.bytes]));
            self.record_revoked_key_digest(d32, revoked_at_ms);
        }
        self.direct_revoked_pks
            .entry(FullKeyId::from(&pk))
            .and_modify(|cur| *cur = (*cur).min(revoked_at_ms))
            .or_insert(revoked_at_ms);
    }

    /// Records a sticky key-digest revocation directly (`[u8; 64]`, `[u8; 32]`, or [`CryptoDigest`]).
    pub fn record_revoked_key_digest(
        &mut self,
        sig_pk_digest: impl Into<CryptoDigest>,
        revoked_at_ms: u64,
    ) {
        self.direct_revoked_digests
            .entry(sig_pk_digest.into())
            .and_modify(|cur| *cur = (*cur).min(revoked_at_ms))
            .or_insert(revoked_at_ms);
    }

    /// Compatibility alias for [`RevocationState::record_revoked_key_digest`].
    pub fn record_revoked_key_hash(
        &mut self,
        sig_pk_digest: impl Into<CryptoDigest>,
        revoked_at_ms: u64,
    ) {
        self.record_revoked_key_digest(sig_pk_digest, revoked_at_ms);
    }

    /// Serial of the applied list, if any.
    pub fn serial(&self) -> Option<u64> {
        self.applied.as_ref().map(|a| a.serial)
    }

    /// `issued_at_ms` of the applied list, if any (age metric; read-only).
    pub fn issued_at_ms(&self) -> Option<u64> {
        self.applied.as_ref().map(|a| a.issued_at_ms)
    }

    /// Verify and apply `list` while enforcing the active [`CryptoProfile`] policy.
    pub fn apply_with_profile(
        &mut self,
        list: &RevocationList,
        trusted: &[TrustedIssuer],
        now_ms: u64,
        policy: &RevocationPolicy,
        crypto_profile: CryptoProfile,
        accept_hybrid_bridge: bool,
    ) -> Result<ApplyOutcome, RevocationError> {
        if !crypto_profile.accepts(list.profile(), accept_hybrid_bridge) {
            return Err(RevocationError::Malformed(CodecError::UnsupportedVersion(
                list.version,
            )));
        }
        self.apply(list, trusted, now_ms, policy)
    }

    /// Verify and apply `list` (signature by one of `trusted` — the **revocation signers** — with
    /// a matching node id, monotonic serial, freshness, optional cumulativeness).
    pub fn apply(
        &mut self,
        list: &RevocationList,
        trusted: &[TrustedIssuer],
        now_ms: u64,
        policy: &RevocationPolicy,
    ) -> Result<ApplyOutcome, RevocationError> {
        let mut candidates = trusted
            .iter()
            .filter(|t| t.node_id == list.issuer_node_id)
            .peekable();
        if candidates.peek().is_none() {
            return Err(RevocationError::UntrustedIssuer);
        }
        if !candidates.any(|t| list.verify_signature(&t.sig_public_key)) {
            return Err(RevocationError::SignatureInvalid);
        }
        if list.issued_at_ms > now_ms.saturating_add(policy.clock_skew_ms)
            || list.next_update_ms < now_ms
            || list.next_update_ms < list.issued_at_ms
            || now_ms > list.issued_at_ms.saturating_add(policy.max_age_ms)
        {
            return Err(RevocationError::NotFresh);
        }
        let digest = list.digest();
        let mut canonical_entries = HashSet::with_capacity(list.entries.len());
        let mut revoked_pks = HashMap::new();
        let mut revoked_digests = HashMap::with_capacity(list.entries.len() * 2);
        for e in &list.entries {
            canonical_entries.insert((e.node_id.clone(), e.sig_pk_digest));
            revoked_digests.insert((e.node_id.clone(), e.sig_pk_digest), e.revoked_at_ms);
            if let Some(pk) = &e.sig_public_key {
                revoked_pks.insert((e.node_id.clone(), FullKeyId::from(pk)), e.revoked_at_ms);
                let d64 = CryptoDigest::Sha3_512(sha3_512_concat(&[&pk.bytes]));
                revoked_digests.insert((e.node_id.clone(), d64), e.revoked_at_ms);
                #[cfg(feature = "hybrid")]
                {
                    let d32 = CryptoDigest::Sha256(sha256_concat(&[&pk.bytes]));
                    revoked_digests.insert((e.node_id.clone(), d32), e.revoked_at_ms);
                }
            }
        }
        if let Some(cur) = &self.applied {
            if list.serial < cur.serial {
                return Err(RevocationError::SerialRollback {
                    current: cur.serial,
                    offered: list.serial,
                });
            }
            if list.serial == cur.serial {
                return if digest == cur.digest {
                    Ok(ApplyOutcome::AlreadyApplied)
                } else {
                    Err(RevocationError::SerialConflict(list.serial))
                };
            }
            if policy.require_cumulative
                && !cur.canonical_entries.iter().all(|(nid, d)| {
                    canonical_entries.contains(&(nid.clone(), *d))
                        || revoked_digests.contains_key(&(nid.clone(), *d))
                })
            {
                return Err(RevocationError::NotCumulative);
            }
        }
        self.applied = Some(Applied {
            serial: list.serial,
            digest,
            issued_at_ms: list.issued_at_ms,
            next_update_ms: list.next_update_ms,
            canonical_entries,
            revoked_pks,
            revoked_digests,
        });
        Ok(ApplyOutcome::Applied {
            serial: list.serial,
            entries: list.entries.len(),
        })
    }

    /// Is the state usable at `now_ms`? `Err(Unavailable)` = never loaded, `Err(RevocationStale)`
    /// = past `next_update_ms` / `max_age`.
    pub fn ensure_fresh(
        &self,
        now_ms: u64,
        policy: &RevocationPolicy,
    ) -> Result<(), AdmissionError> {
        let a = self.applied.as_ref().ok_or(AdmissionError::Unavailable)?;
        if now_ms > a.next_update_ms || now_ms > a.issued_at_ms.saturating_add(policy.max_age_ms) {
            return Err(AdmissionError::RevocationStale);
        }
        Ok(())
    }

    /// Direct full-public-key revocation check for `(node_id, pk)` (also checking `SHA3-512` and
    /// optional `SHA-256` digests for digest-only list entries). Fails closed if unloaded or stale.
    pub fn is_public_key_revoked(
        &self,
        node_id: &str,
        pk: &SigPublicKey,
        now_ms: u64,
        policy: &RevocationPolicy,
    ) -> Result<bool, AdmissionError> {
        Ok(self
            .public_key_revoked_at(node_id, pk, now_ms, policy)?
            .is_some())
    }

    /// Earliest `revoked_at_ms` for `(node_id, full SigPublicKey)` (`None` = not revoked).
    pub fn public_key_revoked_at(
        &self,
        node_id: &str,
        pk: &SigPublicKey,
        now_ms: u64,
        policy: &RevocationPolicy,
    ) -> Result<Option<u64>, AdmissionError> {
        self.ensure_fresh(now_ms, policy)?;
        let a = self.applied.as_ref().ok_or(AdmissionError::Unavailable)?;
        let fk = FullKeyId::from(pk);
        let d64 = CryptoDigest::Sha3_512(sha3_512_concat(&[&pk.bytes]));
        let mut earliest: Option<u64> = None;
        let mut fold = |t: Option<u64>| {
            if let Some(v) = t {
                earliest = Some(earliest.map_or(v, |cur| cur.min(v)));
            }
        };
        fold(self.direct_revoked_pks.get(&fk).copied());
        fold(a.revoked_pks.get(&(node_id.to_string(), fk)).copied());
        fold(self.direct_revoked_digests.get(&d64).copied());
        fold(a.revoked_digests.get(&(node_id.to_string(), d64)).copied());
        #[cfg(feature = "hybrid")]
        {
            let d32 = CryptoDigest::Sha256(sha256_concat(&[&pk.bytes]));
            fold(self.direct_revoked_digests.get(&d32).copied());
            fold(a.revoked_digests.get(&(node_id.to_string(), d32)).copied());
        }
        Ok(earliest)
    }

    /// Direct full-public-key revocation check across *any* node identifier (used by `aethel-auth`).
    /// Fails closed if unloaded or stale.
    pub fn is_public_key_revoked_any_node(
        &self,
        pk: &SigPublicKey,
        now_ms: u64,
        policy: &RevocationPolicy,
    ) -> Result<bool, AdmissionError> {
        self.ensure_fresh(now_ms, policy)?;
        let a = self.applied.as_ref().ok_or(AdmissionError::Unavailable)?;
        let fk = FullKeyId::from(pk);
        if self.direct_revoked_pks.contains_key(&fk) || a.revoked_pks.keys().any(|(_, k)| k == &fk)
        {
            return Ok(true);
        }
        let d64 = CryptoDigest::Sha3_512(sha3_512_concat(&[&pk.bytes]));
        if self.direct_revoked_digests.contains_key(&d64)
            || a.revoked_digests.keys().any(|(_, d)| d == &d64)
        {
            return Ok(true);
        }
        #[cfg(feature = "hybrid")]
        {
            let d32 = CryptoDigest::Sha256(sha256_concat(&[&pk.bytes]));
            if self.direct_revoked_digests.contains_key(&d32)
                || a.revoked_digests.keys().any(|(_, d)| d == &d32)
            {
                return Ok(true);
            }
        }
        Ok(false)
    }

    /// `Ok(true)` = revoked by key digest. Errors exactly as [`RevocationState::ensure_fresh`].
    pub fn is_revoked(
        &self,
        node_id: &str,
        sig_pk_digest: impl Into<CryptoDigest>,
        now_ms: u64,
        policy: &RevocationPolicy,
    ) -> Result<bool, AdmissionError> {
        let d = sig_pk_digest.into();
        self.ensure_fresh(now_ms, policy)?;
        let a = self.applied.as_ref().ok_or(AdmissionError::Unavailable)?;
        Ok(self.direct_revoked_digests.contains_key(&d)
            || a.revoked_digests.contains_key(&(node_id.to_string(), d)))
    }

    /// Checks whether `sig_pk_digest` is revoked under *any* node identifier. Fails closed if
    /// the revocation state is unloaded or stale.
    pub fn is_key_revoked_any_node(
        &self,
        sig_pk_digest: impl Into<CryptoDigest>,
        now_ms: u64,
        policy: &RevocationPolicy,
    ) -> Result<bool, AdmissionError> {
        let d = sig_pk_digest.into();
        self.ensure_fresh(now_ms, policy)?;
        let a = self.applied.as_ref().ok_or(AdmissionError::Unavailable)?;
        Ok(self.direct_revoked_digests.contains_key(&d)
            || a.revoked_digests.keys().any(|(_, h)| *h == d))
    }

    /// Compatibility alias for [`RevocationState::is_key_revoked_any_node`].
    pub fn is_key_hash_revoked_any_node(
        &self,
        sig_pk_digest: impl Into<CryptoDigest>,
        now_ms: u64,
        policy: &RevocationPolicy,
    ) -> Result<bool, AdmissionError> {
        self.is_key_revoked_any_node(sig_pk_digest, now_ms, policy)
    }

    /// WP6: the `revoked_at_ms` of `(node_id, key_digest)` on the applied list or direct
    /// revocation (`None` = not revoked). Errors exactly as [`RevocationState::ensure_fresh`].
    pub fn revoked_at(
        &self,
        node_id: &str,
        sig_pk_digest: impl Into<CryptoDigest>,
        now_ms: u64,
        policy: &RevocationPolicy,
    ) -> Result<Option<u64>, AdmissionError> {
        let d = sig_pk_digest.into();
        self.ensure_fresh(now_ms, policy)?;
        let a = self.applied.as_ref().ok_or(AdmissionError::Unavailable)?;
        let from_list = a.revoked_digests.get(&(node_id.to_string(), d)).copied();
        let from_direct = self.direct_revoked_digests.get(&d).copied();
        Ok(match (from_list, from_direct) {
            (Some(x), Some(y)) => Some(x.min(y)),
            (Some(x), None) => Some(x),
            (None, Some(y)) => Some(y),
            (None, None) => None,
        })
    }
}
