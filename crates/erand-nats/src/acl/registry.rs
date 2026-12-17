//! [`CredentialRegistry`]: the registry-backed [`AdmissionPolicy`] supporting [`CryptoProfile::PurePqc`]
//! (`SHA3-512` 64-byte digests + direct `SigPublicKey` revocation matching, default) and
//! opt-in [`CryptoProfile::Hybrid`] (`SHA-256` 32-byte transitional bridge).

use std::cmp::Ordering;
use std::collections::HashMap;
use std::fmt;
use std::sync::{Arc, Mutex, RwLock};

use pqc_certs::transparency::{
    ClientLogVerifier, ConsistencyProof, InclusionProof, KeyLogEvent, KeyLogEventKind,
    SignedTreeHead,
};
use pqc_sig::types::{SigAlgorithm, SigPublicKey};
use witan::profile::{CryptoDigest, CryptoProfile};
use witan::secure::{AdmissionError, AdmissionPolicy, AsOfQuery, HistoricalAdmission};

use crate::acl::anchor::{validate_trust_sets, TrustConfigError};
use crate::acl::credential::{
    verify_credential, Credential, TrustedIssuer, CLOCK_SKEW_TOLERANCE_MS,
};
use crate::acl::error::{CredentialError, RegisterError, RevocationError};
use crate::acl::key_epoch;
use crate::acl::peer_record::{decode_announcement, AnnounceError, KeyGeneration, PeerRecord};
use crate::acl::revocation::{ApplyOutcome, RevocationList, RevocationPolicy, RevocationState};

/// Rotation grace of the old `key_epoch` (doc 07 §4.5 / doc 08 §5.3): 300 s.
pub const DEFAULT_ROTATION_GRACE_MS: u64 = 300_000;
/// Maximum retained credentials per node.
pub const MAX_CREDENTIALS_PER_NODE: usize = 8;
/// WP6: how long a registered credential stays available for **as-of** (historical) admission
/// after it expired (default 7 days; see [`CredentialRegistry::set_history_limits`]).
pub const DEFAULT_HISTORY_RETENTION_MS: u64 = 7 * 24 * 60 * 60 * 1000;
/// WP6: maximum number of credentials kept for as-of admission.
pub const DEFAULT_HISTORY_MAX_ENTRIES: usize = 16_384;

/// Millisecond wall clock used by [`AdmissionPolicy::admitted_nodes`] (which has no `now`).
pub type Clock = Arc<dyn Fn() -> u64 + Send + Sync>;

/// Wall clock from `SystemTime`.
pub fn system_clock() -> Clock {
    Arc::new(|| {
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_millis() as u64)
            .unwrap_or(0)
    })
}

/// Registry configuration.
#[derive(Debug, Clone)]
pub struct RegistryConfig {
    /// Trusted **credential issuers** (node id **and** key). Credentials only.
    pub trusted_issuers: Vec<TrustedIssuer>,
    /// Trusted **revocation signers** (node id **and** key). Revocation lists only.
    pub trusted_revocation_signers: Vec<TrustedIssuer>,
    /// How long a superseded `key_epoch` stays admissible.
    pub rotation_grace_ms: u64,
    /// Freshness / cumulativeness policy of the revocation list.
    pub revocation: RevocationPolicy,
    /// Active cryptographic profile (`PurePqc` `SHA3-512` default vs `Hybrid` `SHA-256` bridge).
    pub crypto_profile: CryptoProfile,
    /// When `crypto_profile == CryptoProfile::PurePqc`, whether `Hybrid` (`SHA-256` v1) frames,
    /// tokens, and revocation lists are also accepted during rolling migration.
    pub accept_hybrid_bridge: bool,
}

impl RegistryConfig {
    /// Defaults (`PurePqc`, `accept_hybrid_bridge = false`, 300 s grace, 15 min revocation age,
    /// cumulative lists). Validated when the registry is built ([`CredentialRegistry::new`]).
    pub fn new(
        credential_issuers: Vec<TrustedIssuer>,
        revocation_signers: Vec<TrustedIssuer>,
    ) -> Self {
        Self {
            trusted_issuers: credential_issuers,
            trusted_revocation_signers: revocation_signers,
            rotation_grace_ms: DEFAULT_ROTATION_GRACE_MS,
            revocation: RevocationPolicy::default(),
            crypto_profile: CryptoProfile::PurePqc,
            accept_hybrid_bridge: false,
        }
    }

    /// Select the active [`CryptoProfile`].
    pub fn with_crypto_profile(mut self, profile: CryptoProfile) -> Self {
        self.crypto_profile = profile;
        self
    }

    /// Opt in to accepting `Hybrid` (`SHA-256` v1) wire artifacts while running `PurePqc`.
    pub fn with_accept_hybrid_bridge(mut self, accept: bool) -> Self {
        self.accept_hybrid_bridge = accept;
        self
    }

    /// Both sets non-empty, well formed and disjoint (key **and** node id).
    pub fn validate(&self) -> Result<(), TrustConfigError> {
        validate_trust_sets(&self.trusted_issuers, &self.trusted_revocation_signers)
    }
}

#[derive(Debug, Clone)]
struct Entry {
    credential: Credential,
    subject_pk: SigPublicKey,
    digest_pqc: CryptoDigest,
    #[cfg(feature = "hybrid")]
    digest_hybrid: CryptoDigest,
    key_digest_pqc: CryptoDigest,
    #[cfg(feature = "hybrid")]
    key_digest_hybrid: CryptoDigest,
    first_seen_ms: u64,
    /// When a newer `key_epoch` took over (grace is measured from here).
    superseded_at_ms: Option<u64>,
}

impl Entry {
    fn from_credential(
        credential: Credential,
        first_seen_ms: u64,
        superseded_at_ms: Option<u64>,
    ) -> Self {
        let subject_pk = credential.subject_sig_pk();
        let digest_pqc = credential.digest_for(CryptoProfile::PurePqc);
        #[cfg(feature = "hybrid")]
        let digest_hybrid = credential.digest_for(CryptoProfile::Hybrid);
        let key_digest_pqc = credential.subject_key_digest_for(CryptoProfile::PurePqc);
        #[cfg(feature = "hybrid")]
        let key_digest_hybrid = credential.subject_key_digest_for(CryptoProfile::Hybrid);
        Self {
            credential,
            subject_pk,
            digest_pqc,
            #[cfg(feature = "hybrid")]
            digest_hybrid,
            key_digest_pqc,
            #[cfg(feature = "hybrid")]
            key_digest_hybrid,
            first_seen_ms,
            superseded_at_ms,
        }
    }

    fn digest_for(&self, profile: CryptoProfile) -> CryptoDigest {
        match profile {
            CryptoProfile::PurePqc => self.digest_pqc,
            CryptoProfile::Hybrid => {
                #[cfg(feature = "hybrid")]
                {
                    self.digest_hybrid
                }
                #[cfg(not(feature = "hybrid"))]
                {
                    self.digest_pqc
                }
            }
        }
    }

    fn key_digest_for(&self, profile: CryptoProfile) -> CryptoDigest {
        match profile {
            CryptoProfile::PurePqc => self.key_digest_pqc,
            CryptoProfile::Hybrid => {
                #[cfg(feature = "hybrid")]
                {
                    self.key_digest_hybrid
                }
                #[cfg(not(feature = "hybrid"))]
                {
                    self.key_digest_pqc
                }
            }
        }
    }

    fn matches_digest(&self, d: &CryptoDigest) -> bool {
        if &self.digest_pqc == d {
            return true;
        }
        #[cfg(feature = "hybrid")]
        if &self.digest_hybrid == d {
            return true;
        }
        false
    }

    fn matches_key_digest(&self, d: &CryptoDigest) -> bool {
        if &self.key_digest_pqc == d {
            return true;
        }
        #[cfg(feature = "hybrid")]
        if &self.key_digest_hybrid == d {
            return true;
        }
        false
    }
}

#[derive(Debug)]
struct Inner {
    cfg: RegistryConfig,
    nodes: HashMap<String, Vec<Entry>>,
    by_digest: HashMap<CryptoDigest, String>,
    revocation: RevocationState,
    /// WP6: every successfully registered credential by digest, kept past expiry/pruning so
    /// frames replayed from JetStream can be admitted **as of their creation time**.
    history: HashMap<CryptoDigest, Credential>,
    history_retention_ms: u64,
    history_max_entries: usize,
}

/// Registry-backed admission policy. See the module documentation.
#[derive(Clone)]
pub struct CredentialRegistry {
    inner: Arc<RwLock<Inner>>,
    clock: Clock,
    /// `node_id → (first_seen_ms, last_seen_ms)`; kept outside the `RwLock` so the read-locked
    /// admission path can touch `last_seen`.
    peers: Arc<Mutex<HashMap<String, (u64, u64)>>>,
}

impl fmt::Debug for CredentialRegistry {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CredentialRegistry").finish_non_exhaustive()
    }
}

impl CredentialRegistry {
    /// New registry with the system clock. The revocation state starts **unavailable**.
    /// Fails closed on an invalid trust configuration ([`RegistryConfig::validate`]).
    pub fn new(cfg: RegistryConfig) -> Result<Self, TrustConfigError> {
        Self::with_clock(cfg, system_clock())
    }

    /// New registry with an injected clock (tests). Fails closed like [`CredentialRegistry::new`].
    pub fn with_clock(cfg: RegistryConfig, clock: Clock) -> Result<Self, TrustConfigError> {
        cfg.validate()?;
        Ok(Self {
            inner: Arc::new(RwLock::new(Inner {
                cfg,
                nodes: HashMap::new(),
                by_digest: HashMap::new(),
                revocation: RevocationState::new(),
                history: HashMap::new(),
                history_retention_ms: DEFAULT_HISTORY_RETENTION_MS,
                history_max_entries: DEFAULT_HISTORY_MAX_ENTRIES,
            })),
            clock,
            peers: Arc::new(Mutex::new(HashMap::new())),
        })
    }

    /// WP6: remember a credential for as-of admission (bounded; oldest-expiring evicted first).
    fn remember(g: &mut Inner, cred: &Credential, now_ms: u64) {
        let retention = g.history_retention_ms;
        let cap = g.history_max_entries;
        let d_pqc = cred.digest_for(CryptoProfile::PurePqc);
        g.history.insert(d_pqc, cred.clone());
        #[cfg(feature = "hybrid")]
        let d_hyb = {
            let d = cred.digest_for(CryptoProfile::Hybrid);
            g.history.insert(d, cred.clone());
            d
        };
        g.history
            .retain(|_, c| c.expires_at_ms.saturating_add(retention) >= now_ms);
        #[cfg(feature = "hybrid")]
        let eff_cap = cap.saturating_mul(2);
        #[cfg(not(feature = "hybrid"))]
        let eff_cap = cap;
        while g.history.len() > eff_cap {
            let victim = g
                .history
                .iter()
                .filter(|(d, _)| {
                    if **d == d_pqc {
                        return false;
                    }
                    #[cfg(feature = "hybrid")]
                    if **d == d_hyb {
                        return false;
                    }
                    true
                })
                .min_by_key(|(_, c)| c.expires_at_ms)
                .map(|(d, _)| *d);
            match victim {
                Some(v) => {
                    g.history.remove(&v);
                }
                None => break,
            }
        }
    }

    /// WP6: add a **historical** credential to the as-of history **without** admitting it live.
    pub fn archive_credential(
        &self,
        cred: Credential,
        now_ms: u64,
    ) -> Result<CryptoDigest, RegisterError> {
        let mut g = self.inner.write().map_err(|_| RegisterError::Unavailable)?;
        verify_credential(&cred, cred.issued_at_ms, &g.cfg.trusted_issuers)?;
        let digest = cred.digest_for(g.cfg.crypto_profile);
        Self::remember(&mut g, &cred, now_ms);
        Ok(digest)
    }

    /// Tune the as-of history (retention after expiry, maximum number of credentials).
    pub fn set_history_limits(&self, retention_ms: u64, max_entries: usize) {
        if let Ok(mut g) = self.inner.write() {
            g.history_retention_ms = retention_ms;
            g.history_max_entries = max_entries.max(1);
        }
    }

    /// Number of distinct credentials retained for as-of admission (counted under the active profile).
    pub fn history_len(&self) -> usize {
        self.inner
            .read()
            .map(|g| {
                let target = g.cfg.crypto_profile;
                g.history.keys().filter(|d| d.profile() == target).count()
            })
            .unwrap_or(0)
    }

    fn touch(&self, node_id: &str, now_ms: u64, first: bool) {
        if let Ok(mut p) = self.peers.lock() {
            let e = p.entry(node_id.to_string()).or_insert((now_ms, now_ms));
            if first {
                e.0 = e.0.min(now_ms);
            }
            e.1 = e.1.max(now_ms);
        }
    }

    /// The [`PeerRecord`] of `node_id` at `now_ms`.
    pub fn peer_record(&self, node_id: &str, now_ms: u64) -> Option<PeerRecord> {
        let g = self.inner.read().ok()?;
        let entries = g.nodes.get(node_id)?;
        let grace = g.cfg.rotation_grace_ms;
        let profile = g.cfg.crypto_profile;
        let gen = |e: &Entry| {
            KeyGeneration::of(
                &e.credential,
                e.digest_for(profile),
                e.key_digest_for(profile),
            )
        };
        let current = entries
            .iter()
            .filter(|e| e.superseded_at_ms.is_none())
            .max_by_key(|e| (e.credential.issued_at_ms, e.digest_pqc))
            .or_else(|| {
                entries
                    .iter()
                    .max_by_key(|e| (e.credential.issued_at_ms, e.digest_pqc))
            })?;
        let previous = entries
            .iter()
            .filter(|e| {
                e.subject_pk != current.subject_pk
                    && e.superseded_at_ms
                        .is_some_and(|t| now_ms <= t.saturating_add(grace))
            })
            .max_by_key(|e| (e.credential.issued_at_ms, e.digest_pqc));
        let (first, last) = self
            .peers
            .lock()
            .ok()
            .and_then(|p| p.get(node_id).copied())
            .unwrap_or((current.first_seen_ms, current.first_seen_ms));
        Some(PeerRecord {
            node_id: node_id.to_string(),
            current: gen(current),
            previous: previous.map(gen),
            previous_accepted_until_ms: previous
                .and_then(|e| e.superseded_at_ms)
                .map(|t| t.saturating_add(grace)),
            first_seen_ms: first,
            last_seen_ms: last,
        })
    }

    /// All peer records (sorted by node id).
    pub fn peer_records(&self, now_ms: u64) -> Vec<PeerRecord> {
        let ids: Vec<String> = match self.inner.read() {
            Ok(g) => g.nodes.keys().cloned().collect(),
            Err(_) => return Vec::new(),
        };
        let mut v: Vec<PeerRecord> = ids
            .iter()
            .filter_map(|id| self.peer_record(id, now_ms))
            .collect();
        v.sort_by(|a, b| a.node_id.cmp(&b.node_id));
        v
    }

    /// **Retire** superseded generations whose grace is over and credentials that expired beyond
    /// the skew + grace horizon. Returns the number of removed credentials.
    pub fn prune(&self, now_ms: u64) -> usize {
        let Ok(mut g) = self.inner.write() else {
            return 0;
        };
        let grace = g.cfg.rotation_grace_ms;
        let horizon = CLOCK_SKEW_TOLERANCE_MS.saturating_add(grace);
        let mut removed_count = 0usize;
        let mut removed_digests: Vec<CryptoDigest> = Vec::new();
        for entries in g.nodes.values_mut() {
            entries.retain(|e| {
                let retired = e
                    .superseded_at_ms
                    .is_some_and(|t| now_ms > t.saturating_add(grace));
                let dead = e.credential.expires_at_ms.saturating_add(horizon) < now_ms;
                if retired || dead {
                    removed_count += 1;
                    removed_digests.push(e.digest_pqc);
                    #[cfg(feature = "hybrid")]
                    removed_digests.push(e.digest_hybrid);
                }
                !(retired || dead)
            });
        }
        g.nodes.retain(|_, v| !v.is_empty());
        for d in &removed_digests {
            g.by_digest.remove(d);
        }
        removed_count
    }

    /// Ingest a **credential announcement** (`peer_record::encode_announcement`) that arrived as a
    /// verified frame from `sender_node_id` signed with the key `sender_key_digest`.
    pub fn ingest_announcement(
        &self,
        sender_node_id: &str,
        sender_key_digest: &CryptoDigest,
        body: &[u8],
        now_ms: u64,
    ) -> Result<CryptoDigest, AnnounceError> {
        let cred = decode_announcement(body).map_err(AnnounceError::Malformed)?;
        if cred.subject_node_id != sender_node_id {
            return Err(AnnounceError::SubjectMismatch);
        }
        {
            let g = self
                .inner
                .read()
                .map_err(|_| AnnounceError::Register(RegisterError::Unavailable))?;
            if !g
                .cfg
                .crypto_profile
                .accepts(sender_key_digest.profile(), g.cfg.accept_hybrid_bridge)
            {
                return Err(AnnounceError::SenderNotAdmitted);
            }
            let admitted = g.nodes.get(sender_node_id).is_some_and(|es| {
                es.iter().any(|e| {
                    e.matches_key_digest(sender_key_digest)
                        && Self::check_entry(&g, e, now_ms).is_ok()
                })
            });
            if !admitted {
                return Err(AnnounceError::SenderNotAdmitted);
            }
        }
        self.register(cred, now_ms).map_err(AnnounceError::Register)
    }

    /// The current `(credential issuers, revocation signers)` trust sets.
    pub fn trusted_sets(&self) -> (Vec<TrustedIssuer>, Vec<TrustedIssuer>) {
        match self.inner.read() {
            Ok(g) => (
                g.cfg.trusted_issuers.clone(),
                g.cfg.trusted_revocation_signers.clone(),
            ),
            Err(_) => (Vec::new(), Vec::new()),
        }
    }

    /// Replace **both** trust sets atomically.
    pub fn set_trust_sets(
        &self,
        issuers: Vec<TrustedIssuer>,
        revocation_signers: Vec<TrustedIssuer>,
    ) -> Result<(), RegisterError> {
        validate_trust_sets(&issuers, &revocation_signers).map_err(RegisterError::TrustConfig)?;
        let mut g = self.inner.write().map_err(|_| RegisterError::Unavailable)?;
        g.cfg.trusted_issuers = issuers;
        g.cfg.trusted_revocation_signers = revocation_signers;
        Ok(())
    }

    /// Replace the trusted **credential-issuer** set.
    pub fn set_trusted_issuers(&self, issuers: Vec<TrustedIssuer>) -> Result<(), RegisterError> {
        let mut g = self.inner.write().map_err(|_| RegisterError::Unavailable)?;
        validate_trust_sets(&issuers, &g.cfg.trusted_revocation_signers)
            .map_err(RegisterError::TrustConfig)?;
        g.cfg.trusted_issuers = issuers;
        Ok(())
    }

    /// Replace the trusted **revocation-signer** set.
    pub fn set_trusted_revocation_signers(
        &self,
        signers: Vec<TrustedIssuer>,
    ) -> Result<(), RegisterError> {
        let mut g = self.inner.write().map_err(|_| RegisterError::Unavailable)?;
        validate_trust_sets(&g.cfg.trusted_issuers, &signers)
            .map_err(RegisterError::TrustConfig)?;
        g.cfg.trusted_revocation_signers = signers;
        Ok(())
    }

    /// Decode, verify and register a credential; returns its digest for the active [`CryptoProfile`].
    pub fn register_credential(
        &self,
        bytes: &[u8],
        now_ms: u64,
    ) -> Result<CryptoDigest, RegisterError> {
        let cred = Credential::decode(bytes).map_err(CredentialError::from)?;
        self.register(cred, now_ms)
    }

    /// Verify and register an already decoded credential.
    pub fn register(&self, cred: Credential, now_ms: u64) -> Result<CryptoDigest, RegisterError> {
        let mut g = self.inner.write().map_err(|_| RegisterError::Unavailable)?;
        verify_credential(&cred, now_ms, &g.cfg.trusted_issuers)?;
        let subject_pk = cred.subject_sig_pk();
        match g.revocation.is_public_key_revoked(
            &cred.subject_node_id,
            &subject_pk,
            now_ms,
            &g.cfg.revocation,
        ) {
            Ok(false) => {}
            Ok(true) => return Err(CredentialError::Revoked.into()),
            Err(_) => return Err(CredentialError::RevocationUnavailable.into()),
        }
        let active_profile = g.cfg.crypto_profile;
        let ret_digest = cred.digest_for(active_profile);
        let d_pqc = cred.digest_for(CryptoProfile::PurePqc);
        #[cfg(feature = "hybrid")]
        let d_hyb = cred.digest_for(CryptoProfile::Hybrid);
        let node_id = cred.subject_node_id.clone();
        let grace = g.cfg.rotation_grace_ms;

        Self::remember(&mut g, &cred, now_ms);
        let entries = g.nodes.entry(node_id.clone()).or_default();
        if entries.iter().any(|e| e.digest_pqc == d_pqc) {
            return Ok(ret_digest); // idempotent
        }
        if entries
            .iter()
            .any(|e| e.credential.key_epoch == cred.key_epoch && e.subject_pk != subject_pk)
        {
            return Err(RegisterError::KeyConflict);
        }
        let mut superseded_at_ms = None;
        for e in entries.iter_mut() {
            if e.credential.key_epoch == cred.key_epoch {
                continue;
            }
            let newer = match key_epoch::compare(&cred.key_epoch, &e.credential.key_epoch) {
                Some(Ordering::Greater) => true,
                Some(_) => false,
                None => e.credential.issued_at_ms <= cred.issued_at_ms,
            };
            if newer {
                e.superseded_at_ms.get_or_insert(now_ms);
            } else {
                superseded_at_ms =
                    Some(superseded_at_ms.map_or(e.first_seen_ms, |s: u64| s.min(e.first_seen_ms)));
            }
        }
        entries.push(Entry::from_credential(cred, now_ms, superseded_at_ms));
        let horizon = CLOCK_SKEW_TOLERANCE_MS.saturating_add(grace);
        let mut removed: Vec<CryptoDigest> = Vec::new();
        entries.retain(|e| {
            let keep = e.credential.expires_at_ms.saturating_add(horizon) >= now_ms;
            if !keep {
                removed.push(e.digest_pqc);
                #[cfg(feature = "hybrid")]
                removed.push(e.digest_hybrid);
            }
            keep
        });
        while entries.len() > MAX_CREDENTIALS_PER_NODE {
            if let Some((i, _)) = entries
                .iter()
                .enumerate()
                .filter(|(_, e)| e.digest_pqc != d_pqc)
                .min_by_key(|(_, e)| e.first_seen_ms)
            {
                let victim = entries.remove(i);
                removed.push(victim.digest_pqc);
                #[cfg(feature = "hybrid")]
                removed.push(victim.digest_hybrid);
            } else {
                break;
            }
        }
        for d in removed {
            g.by_digest.remove(&d);
        }
        g.by_digest.insert(d_pqc, node_id.clone());
        #[cfg(feature = "hybrid")]
        g.by_digest.insert(d_hyb, node_id.clone());
        drop(g);
        self.touch(&node_id, now_ms, true);
        Ok(ret_digest)
    }

    /// Verify and apply a signed revocation list (monotonic serial, fresh, cumulative, and
    /// matching the active [`CryptoProfile`] / `accept_hybrid_bridge` policy).
    pub fn apply_revocation_list(
        &self,
        list: &RevocationList,
        now_ms: u64,
    ) -> Result<ApplyOutcome, RevocationError> {
        let mut g = self
            .inner
            .write()
            .map_err(|_| RevocationError::Signing("registry lock poisoned".into()))?;
        let trusted = g.cfg.trusted_revocation_signers.clone();
        let policy = g.cfg.revocation;
        let profile = g.cfg.crypto_profile;
        let bridge = g.cfg.accept_hybrid_bridge;
        g.revocation
            .apply_with_profile(list, &trusted, now_ms, &policy, profile, bridge)
    }

    /// Decode and apply a revocation list.
    pub fn apply_revocation_bytes(
        &self,
        bytes: &[u8],
        now_ms: u64,
    ) -> Result<ApplyOutcome, RevocationError> {
        let list = RevocationList::decode(bytes)?;
        self.apply_revocation_list(&list, now_ms)
    }

    /// Verify and apply an [`aethel_auth::Revocation`] statement, recording the full `1952`-byte
    /// `ML-DSA-65` [`SigPublicKey`] directly (as well as its `SHA3-512` and optional `SHA-256`
    /// digests) so revoking a key in `aethel-auth` immediately revokes it everywhere.
    pub fn apply_aethel_revocation(
        &self,
        revocation: &aethel_auth::Revocation,
        expected_audience: &[u8],
    ) -> Result<(), aethel_auth::AuthError> {
        let mut g = self.inner.write().map_err(|_| {
            aethel_auth::AuthError::Store(aethel_auth::StoreError("registry lock poisoned".into()))
        })?;
        let authority_keys: Vec<Vec<u8>> = g
            .cfg
            .trusted_revocation_signers
            .iter()
            .map(|t| t.sig_public_key.clone())
            .collect();
        aethel_auth::verify_revocation(revocation, expected_audience, &authority_keys, false)?;
        // The subject may be named in its longer hybrid form. Lookups use the
        // ML-DSA part, so record that.
        let pk = SigPublicKey::new(
            SigAlgorithm::MlDsa65,
            aethel_auth::ml_dsa_half(&revocation.subject_key).to_vec(),
        );
        g.revocation
            .record_revoked_public_key(pk, revocation.issued_at.saturating_mul(1000));
        Ok(())
    }

    /// Verifies a witnessed append-only Key Transparency event (`ValidatorEnroll`,
    /// `ValidatorRotate`, `ValidatorRecover`, or `ValidatorRevoke`) against `log_verifier`
    /// (enforcing authority `DualPublicKey`, witness quorum, consistency from the client's prior
    /// `SignedTreeHead`, and Merkle inclusion) before registering or revoking validator credentials.
    /// Fails closed on rolled-back or split-view tree heads.
    #[allow(clippy::too_many_arguments)]
    pub fn verify_and_apply_transparency_event(
        &self,
        log_verifier: &mut ClientLogVerifier,
        sth: &SignedTreeHead,
        consistency_from_prior: Option<&ConsistencyProof>,
        event: &KeyLogEvent,
        inclusion: &InclusionProof,
        credential_for_enroll_or_rotate: Option<Credential>,
        now_ms: u64,
    ) -> Result<Option<CryptoDigest>, String> {
        log_verifier
            .update_checkpoint(sth.clone(), consistency_from_prior)
            .map_err(|e| format!("key transparency STH rejected: {e}"))?;
        log_verifier
            .verify_event_inclusion(event, inclusion)
            .map_err(|e| format!("key transparency inclusion rejected: {e}"))?;

        match &event.kind {
            KeyLogEventKind::ValidatorEnroll {
                validator_id,
                dual_public_key,
                ..
            }
            | KeyLogEventKind::ValidatorRotate {
                validator_id,
                new_dual_public_key: dual_public_key,
                ..
            }
            | KeyLogEventKind::ValidatorRecover {
                validator_id,
                new_dual_public_key: dual_public_key,
                ..
            } => {
                let cred = credential_for_enroll_or_rotate.ok_or_else(|| {
                    "ValidatorEnroll/Rotate/Recover KeyLogEvent requires matching governance Credential"
                        .to_string()
                })?;
                if &cred.subject_node_id != validator_id {
                    return Err(format!(
                        "Credential subject_node_id '{}' does not match logged validator_id '{validator_id}'",
                        cred.subject_node_id
                    ));
                }
                if cred.subject_sig_public_key != dual_public_key.lattice.bytes {
                    return Err(
                        "Credential ML-DSA-65 subject key does not match logged DualPublicKey"
                            .to_string(),
                    );
                }
                let digest = self
                    .register(cred, now_ms)
                    .map_err(|e| format!("credential registration failed: {e:?}"))?;
                Ok(Some(digest))
            }
            KeyLogEventKind::ValidatorRevoke {
                validator_id,
                revoked_digest,
                ..
            } => {
                let mut g = self
                    .inner
                    .write()
                    .map_err(|_| "registry lock poisoned".to_string())?;
                let mut revoked_any = false;
                if let Some(entries) = g.nodes.get(validator_id).cloned() {
                    for e in entries {
                        if e.key_digest_pqc.as_bytes() == revoked_digest.raw_bytes()
                            || e.digest_pqc.as_bytes() == revoked_digest.raw_bytes()
                        {
                            g.revocation
                                .record_revoked_public_key(e.subject_pk, event.timestamp);
                            revoked_any = true;
                        }
                    }
                }
                if !revoked_any {
                    return Err(format!(
                        "ValidatorRevoke event for '{validator_id}' matched no active registered key/credential digest"
                    ));
                }
                Ok(None)
            }
            KeyLogEventKind::SentinelPin { .. } => Err(
                "SentinelPin KeyLogEvent cannot be applied to validator CredentialRegistry"
                    .to_string(),
            ),
        }
    }

    /// Serial of the applied revocation list.
    pub fn revocation_serial(&self) -> Option<u64> {
        self.inner.read().ok().and_then(|g| g.revocation.serial())
    }

    /// `issued_at_ms` of the applied revocation list.
    pub fn revocation_issued_at_ms(&self) -> Option<u64> {
        self.inner
            .read()
            .ok()
            .and_then(|g| g.revocation.issued_at_ms())
    }

    /// Is the revocation state usable at `now_ms`?
    pub fn ensure_revocation_fresh(&self, now_ms: u64) -> Result<(), AdmissionError> {
        let g = self.inner.read().map_err(|_| AdmissionError::Unavailable)?;
        g.revocation.ensure_fresh(now_ms, &g.cfg.revocation)
    }

    /// Number of live-registered credentials (all nodes, all generations).
    pub fn credential_count(&self) -> usize {
        self.inner
            .read()
            .map(|g| g.nodes.values().map(Vec::len).sum())
            .unwrap_or(0)
    }

    /// Look a registered credential up by its digest (enforcing the configured [`CryptoProfile`] policy).
    pub fn credential_by_digest(&self, digest: &CryptoDigest) -> Option<Credential> {
        let g = self.inner.read().ok()?;
        if !g
            .cfg
            .crypto_profile
            .accepts(digest.profile(), g.cfg.accept_hybrid_bridge)
        {
            return None;
        }
        let node = g.by_digest.get(digest)?;
        g.nodes
            .get(node)?
            .iter()
            .find(|e| e.matches_digest(digest))
            .map(|e| e.credential.clone())
    }

    /// Full admission check **without** a frame (used by Auth Callout and Sentinel LocalAuth).
    pub fn check_credential_for_connect(
        &self,
        digest: &CryptoDigest,
        now_ms: u64,
    ) -> Result<Credential, AdmissionError> {
        let g = self.inner.read().map_err(|_| AdmissionError::Unavailable)?;
        if !g
            .cfg
            .crypto_profile
            .accepts(digest.profile(), g.cfg.accept_hybrid_bridge)
        {
            return Err(AdmissionError::CredentialDigestMismatch);
        }
        g.revocation.ensure_fresh(now_ms, &g.cfg.revocation)?;
        let node = g.by_digest.get(digest).ok_or(AdmissionError::NotAdmitted)?;
        let entry = g
            .nodes
            .get(node)
            .and_then(|v| v.iter().find(|e| e.matches_digest(digest)))
            .ok_or(AdmissionError::NotAdmitted)?;
        Self::check_entry(&g, entry, now_ms)?;
        Ok(entry.credential.clone())
    }

    /// Steps 6–9 (everything that depends only on the entry).
    fn check_entry(g: &Inner, e: &Entry, now_ms: u64) -> Result<(), AdmissionError> {
        if let Some(t) = e.superseded_at_ms {
            if now_ms > t.saturating_add(g.cfg.rotation_grace_ms) {
                return Err(AdmissionError::KeyEpochSuperseded);
            }
        }
        let trusted = g.cfg.trusted_issuers.iter().any(|t| {
            t.node_id == e.credential.issuer_node_id
                && t.sig_public_key == e.credential.issuer_sig_public_key
        });
        if !trusted {
            return Err(AdmissionError::UntrustedIssuer);
        }
        if e.credential.issued_at_ms > now_ms.saturating_add(CLOCK_SKEW_TOLERANCE_MS) {
            return Err(AdmissionError::CredentialNotYetValid);
        }
        if e.credential
            .expires_at_ms
            .saturating_add(CLOCK_SKEW_TOLERANCE_MS)
            < now_ms
        {
            return Err(AdmissionError::CredentialExpired);
        }
        if g.revocation.is_public_key_revoked(
            &e.credential.subject_node_id,
            &e.subject_pk,
            now_ms,
            &g.cfg.revocation,
        )? {
            return Err(AdmissionError::Revoked);
        }
        Ok(())
    }
}

impl HistoricalAdmission for CredentialRegistry {
    fn admit_as_of(&self, q: &AsOfQuery<'_>) -> Result<(), AdmissionError> {
        let g = self.inner.read().map_err(|_| AdmissionError::Unavailable)?;
        let frame_profile = q.credential_digest.profile();
        if frame_profile != q.sig_pk_digest.profile()
            || !g
                .cfg
                .crypto_profile
                .accepts(frame_profile, g.cfg.accept_hybrid_bridge)
        {
            return Err(AdmissionError::CredentialDigestMismatch);
        }
        g.revocation.ensure_fresh(q.now_ms, &g.cfg.revocation)?;
        let cred = g
            .history
            .get(q.credential_digest)
            .ok_or(AdmissionError::NotAdmitted)?;
        if cred.subject_node_id != q.sender_node_id {
            return Err(AdmissionError::CredentialDigestMismatch);
        }
        let expected_key_digest = cred.subject_key_digest_for(frame_profile);
        if &expected_key_digest != q.sig_pk_digest {
            return Err(AdmissionError::KeyMismatch);
        }
        if cred.key_epoch != q.key_epoch {
            return Err(AdmissionError::KeyEpochMismatch);
        }
        let trusted = g.cfg.trusted_issuers.iter().any(|t| {
            t.node_id == cred.issuer_node_id && t.sig_public_key == cred.issuer_sig_public_key
        });
        if !trusted {
            return Err(AdmissionError::UntrustedIssuer);
        }
        if cred.issued_at_ms > q.created_at_ms.saturating_add(CLOCK_SKEW_TOLERANCE_MS) {
            return Err(AdmissionError::CredentialNotYetValid);
        }
        if cred.expires_at_ms.saturating_add(CLOCK_SKEW_TOLERANCE_MS) < q.created_at_ms {
            return Err(AdmissionError::CredentialExpired);
        }
        if let Some(revoked_at) = g.revocation.public_key_revoked_at(
            q.sender_node_id,
            &cred.subject_sig_pk(),
            q.now_ms,
            &g.cfg.revocation,
        )? {
            if revoked_at <= q.observed_at_ms {
                return Err(AdmissionError::Revoked);
            }
        }
        Ok(())
    }
}

impl AdmissionPolicy for CredentialRegistry {
    fn admit(
        &self,
        _sender_node_id: &str,
        _sig_pk_digest: &CryptoDigest,
        _key_epoch: &str,
        _now_ms: u64,
    ) -> Result<(), AdmissionError> {
        Err(AdmissionError::CredentialDigestMismatch)
    }

    fn admit_frame(
        &self,
        sender_node_id: &str,
        sig_pk_digest: &CryptoDigest,
        key_epoch: &str,
        credential_digest: &CryptoDigest,
        now_ms: u64,
    ) -> Result<(), AdmissionError> {
        let g = self.inner.read().map_err(|_| AdmissionError::Unavailable)?;
        let frame_profile = credential_digest.profile();
        if frame_profile != sig_pk_digest.profile()
            || !g
                .cfg
                .crypto_profile
                .accepts(frame_profile, g.cfg.accept_hybrid_bridge)
        {
            return Err(AdmissionError::CredentialDigestMismatch);
        }
        g.revocation.ensure_fresh(now_ms, &g.cfg.revocation)?;
        let entries = g
            .nodes
            .get(sender_node_id)
            .ok_or(AdmissionError::NotAdmitted)?;
        let entry = entries
            .iter()
            .find(|e| &e.digest_for(frame_profile) == credential_digest)
            .ok_or(AdmissionError::CredentialDigestMismatch)?;
        if &entry.key_digest_for(frame_profile) != sig_pk_digest {
            return Err(AdmissionError::KeyMismatch);
        }
        if entry.credential.key_epoch != key_epoch {
            return Err(AdmissionError::KeyEpochMismatch);
        }
        Self::check_entry(&g, entry, now_ms)?;
        drop(g);
        self.touch(sender_node_id, now_ms, false);
        Ok(())
    }

    fn admitted_nodes(&self) -> Vec<String> {
        let now = (self.clock)();
        let Ok(g) = self.inner.read() else {
            return Vec::new();
        };
        if g.revocation.ensure_fresh(now, &g.cfg.revocation).is_err() {
            return Vec::new();
        }
        let mut v: Vec<String> = g
            .nodes
            .iter()
            .filter(|(_, es)| es.iter().any(|e| Self::check_entry(&g, e, now).is_ok()))
            .map(|(k, _)| k.clone())
            .collect();
        v.sort();
        v
    }
}

impl aethel_auth::RevokedKeys for CredentialRegistry {
    /// Fail-closed `aethel-auth` revocation bridge matching full `ML-DSA-65` `SigPublicKey` bytes
    /// directly (plus `SHA3-512` and optional `SHA-256` digests).
    fn is_revoked(&self, key: aethel_auth::MlDsaHalf<'_>) -> bool {
        let public_key = key.as_bytes();
        let now = (self.clock)();
        let Ok(g) = self.inner.read() else {
            return true;
        };
        let pk = SigPublicKey::new(SigAlgorithm::MlDsa65, public_key.to_vec());
        g.revocation
            .is_public_key_revoked_any_node(&pk, now, &g.cfg.revocation)
            .unwrap_or(true)
    }
}
