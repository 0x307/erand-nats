//! Pure Post-Quantum Auth Callout decision engine (transport-independent).
//!
//! 7-stage fail-closed verification pipeline:
//! 1. Request `ML-DSA-65` JWT verification against `trusted_server_keys` & `iat` freshness.
//! 2. Source-IP token bucket (with CIDR overrides) + `vsa2|` `ML-DSA-65` Sentinel source-IP resolution.
//! 3. `VAT1` compact token parse + `(ip, credential_digest)` lockout check (before `ML-DSA` PoP verify).
//! 4. Credential lookup / embedded decoding.
//! 5. `CredentialRegistry` verification (key-bound trusted issuer, window, key-epoch grace, fail-closed revocation).
//! 6. Single-use `witan` `ML-DSA-65` Proof-of-Possession verification + bounded replay cache + per-node bucket.
//! 7. Scoped `ML-DSA-65` signed user & `authorization_response` JWT issuance.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};

use crate::acl::pop::{
    looks_like_compact_token, verify_pop, ParsedToken, PopContext, DEFAULT_POP_MAX_AGE_MS,
    KIND_BY_DIGEST,
};
use crate::acl::registry::CredentialRegistry;
use crate::acl::{Credential, Permissions};
use serde_json::{json, Value};
#[cfg(feature = "hybrid")]
use witan::profile::sha256_concat;
use witan::profile::{sha3_512_concat, CryptoDigest, CryptoProfile};
use witan::secure::AdmissionError;

use crate::callout::audit::{AuditEvent, AuditSink, Reason};
use crate::callout::jwt;
use crate::callout::limiter::{Decision, IpOverrides, Limiter, RateLimitConfig};
use crate::callout::request::AuthRequest;
use crate::callout::signer::IssuerSigner;
use crate::callout::source;

pub const MAX_TOKEN_HEX: usize = 64 * 1024;
pub const USER_MAX_PAYLOAD: i64 = 1_048_576;
const MAX_REPLAY_ENTRIES: usize = 200_000;

/// Pure Post-Quantum Callout configuration.
#[derive(Debug, Clone)]
pub struct CalloutConfig {
    /// Hex-encoded `1952`-byte `ML-DSA-65` public keys of trusted brokers allowed to sign auth requests.
    pub trusted_server_keys: Vec<String>,
    /// `aud` of the issued user JWT.
    pub target_account: String,
    /// Optional `nats.issuer_account`.
    pub issuer_account: Option<String>,
    /// Expected `VAT1` PoP audience (network identifier).
    pub audience: String,
    /// Maximum age of request JWT `iat` (ms).
    pub request_max_age_ms: u64,
    /// Maximum age of `VAT1` PoP (ms).
    pub pop_max_age_ms: u64,
    /// Require `VAT1` PoP to bind the broker `INFO` server nonce.
    pub require_server_nonce: bool,
    /// Allow legacy bearer credentials without `VAT1` PoP (default `false`).
    pub allow_legacy_tokens: bool,
    /// Hex-encoded `1952`-byte `ML-DSA-65` public keys of trusted `aethel-sentinel` instances (`vsa2|`).
    pub trusted_sentinel_keys: Vec<String>,
    /// Refuse connections without a verified Sentinel `vsa2|` source assertion.
    pub require_sentinel_assertion: bool,
    /// Maximum lifetime of issued user JWTs (ms).
    pub max_user_jwt_ttl_ms: u64,
    /// Always-denied publish / subscribe patterns appended to every issued user claim.
    pub extra_deny: Vec<String>,
    /// Active cryptographic profile (`PurePqc` `VAT2` `SHA3-512` default vs `Hybrid` `VAT1` `SHA-256`).
    pub crypto_profile: CryptoProfile,
    /// When `crypto_profile == CryptoProfile::PurePqc`, whether `Hybrid` (`VAT1` `SHA-256`)
    /// connect tokens are also accepted during rolling migration.
    pub accept_hybrid_bridge: bool,
    pub rate: RateLimitConfig,
    pub ip_overrides: IpOverrides,
}

impl CalloutConfig {
    pub fn new(
        trusted_server_keys: Vec<String>,
        target_account: impl Into<String>,
        audience: impl Into<String>,
    ) -> Self {
        Self {
            trusted_server_keys,
            target_account: target_account.into(),
            issuer_account: None,
            audience: audience.into(),
            request_max_age_ms: 30_000,
            pop_max_age_ms: DEFAULT_POP_MAX_AGE_MS,
            require_server_nonce: false,
            allow_legacy_tokens: false,
            trusted_sentinel_keys: Vec::new(),
            require_sentinel_assertion: false,
            max_user_jwt_ttl_ms: 900_000,
            extra_deny: std::iter::once("$SYS.>".to_string())
                .chain(
                    crate::acl::js::DESTRUCTIVE_JS_API
                        .iter()
                        .map(|s| s.to_string()),
                )
                .collect(),
            crypto_profile: CryptoProfile::PurePqc,
            accept_hybrid_bridge: false,
            rate: RateLimitConfig::default(),
            ip_overrides: IpOverrides::default(),
        }
    }
}

pub struct Callout<S: IssuerSigner> {
    cfg: CalloutConfig,
    signer: S,
    registry: CredentialRegistry,
    limiter: Limiter,
    replay: Mutex<HashMap<[u8; 64], u64>>,
    audit: Arc<dyn AuditSink>,
}

impl<S: IssuerSigner> std::fmt::Debug for Callout<S> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Callout")
            .field("issuer", &self.signer.public_key())
            .finish_non_exhaustive()
    }
}

struct Rejection {
    reason: Reason,
    detail: Option<String>,
    count_failure: bool,
}

impl Rejection {
    fn new(reason: Reason) -> Self {
        Self {
            reason,
            detail: None,
            count_failure: true,
        }
    }
    fn detail(mut self, d: impl Into<String>) -> Self {
        self.detail = Some(d.into());
        self
    }
    fn no_count(mut self) -> Self {
        self.count_failure = false;
        self
    }
}

fn admission_code(e: &AdmissionError) -> String {
    match e {
        AdmissionError::NotAdmitted => "not_admitted",
        AdmissionError::KeyMismatch => "key_mismatch",
        AdmissionError::KeyEpochMismatch => "key_epoch_mismatch",
        AdmissionError::Revoked => "revoked",
        AdmissionError::Unavailable => "revocation_unavailable",
        AdmissionError::CredentialDigestMismatch => "digest_mismatch",
        AdmissionError::CredentialExpired => "credential_expired",
        AdmissionError::CredentialNotYetValid => "credential_not_yet_valid",
        AdmissionError::UntrustedIssuer => "untrusted_issuer",
        AdmissionError::KeyEpochSuperseded => "key_epoch_superseded",
        AdmissionError::RevocationStale => "revocation_stale",
        _ => "other",
    }
    .to_string()
}

struct Accepted {
    user_jwt: String,
    credential: Credential,
    digest: CryptoDigest,
    kind: &'static str,
    expires_at_ms: u64,
}

impl<S: IssuerSigner> Callout<S> {
    pub fn new(
        cfg: CalloutConfig,
        signer: S,
        registry: CredentialRegistry,
        audit: Arc<dyn AuditSink>,
    ) -> Self {
        let limiter = Limiter::with_overrides(cfg.rate, cfg.ip_overrides.clone());
        Self {
            cfg,
            signer,
            registry,
            limiter,
            replay: Mutex::new(HashMap::new()),
            audit,
        }
    }

    pub fn registry(&self) -> &CredentialRegistry {
        &self.registry
    }

    pub fn limiter(&self) -> &Limiter {
        &self.limiter
    }

    pub fn issuer_public_key(&self) -> String {
        self.signer.public_key()
    }

    pub fn handle(&self, payload: &[u8], now_ms: u64) -> Option<String> {
        let mut ev = AuditEvent::new(now_ms);

        let decoded = match jwt::decode(payload) {
            Ok(d) => d,
            Err(_) => return self.drop_request(ev, Reason::RequestMalformed),
        };
        let iss = decoded
            .claims
            .get("iss")
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_string();
        if self.cfg.trusted_server_keys.is_empty() || !self.cfg.trusted_server_keys.contains(&iss) {
            return self.drop_request(ev, Reason::RequestUntrustedServer);
        }
        if decoded.verify(&iss).is_err() {
            return self.drop_request(ev, Reason::RequestBadSignature);
        }
        let iat_ms = decoded
            .claims
            .get("iat")
            .and_then(Value::as_u64)
            .map(|s| s.saturating_mul(1000));
        match iat_ms {
            Some(t) if now_ms.abs_diff(t) <= self.cfg.request_max_age_ms => {}
            _ => return self.drop_request(ev, Reason::RequestStale),
        }
        let mut req = match AuthRequest::from_claims(&decoded.claims) {
            Ok(r) => r,
            Err(_) => return self.drop_request(ev, Reason::RequestMalformed),
        };

        if let Err(reason) = self.resolve_source(&mut req, now_ms) {
            ev.client_ip = Some(req.client_ip.clone());
            ev.server_id = Some(req.server_id.clone());
            ev.decision = "reject";
            ev.reason = reason;
            let response = self.response(&req, now_ms, None);
            self.audit.record(&ev);
            return response;
        }
        ev.client_ip = Some(req.client_ip.clone());
        ev.server_id = Some(req.server_id.clone());

        let mut lock_digest: Option<CryptoDigest> = None;
        let outcome = self.decide(&req, now_ms, &mut ev, &mut lock_digest);
        let response = match outcome {
            Ok(acc) => {
                self.limiter.record_auth_success(
                    &req.client_ip,
                    &acc.digest,
                    &acc.credential.subject_node_id,
                    now_ms,
                );
                ev.decision = "accept";
                ev.reason = Reason::Accepted;
                ev.subject_node_id = Some(acc.credential.subject_node_id.clone());
                ev.issuer_node_id = Some(acc.credential.issuer_node_id.clone());
                ev.credential_digest = Some(hex::encode(acc.digest));
                ev.key_epoch = Some(acc.credential.key_epoch.clone());
                ev.token_kind = Some(acc.kind);
                ev.expires_at_ms = Some(acc.expires_at_ms);
                self.response(&req, now_ms, Some(&acc.user_jwt))
            }
            Err(rej) => {
                if rej.count_failure {
                    self.limiter
                        .record_auth_failure(&req.client_ip, lock_digest.as_ref(), now_ms);
                }
                ev.decision = "reject";
                ev.reason = rej.reason;
                ev.detail = rej.detail;
                self.response(&req, now_ms, None)
            }
        };
        if response.is_none() {
            ev.decision = "reject";
            ev.reason = Reason::Internal;
            ev.detail = Some("could not sign response".into());
        }
        self.audit.record(&ev);
        response
    }

    fn resolve_source(&self, req: &mut AuthRequest, now_ms: u64) -> Result<(), Reason> {
        if self.cfg.trusted_sentinel_keys.is_empty() {
            return Ok(());
        }
        let name = req.connect_name.as_deref().unwrap_or_default();
        if !source::looks_like_assertion(name) {
            return if self.cfg.require_sentinel_assertion {
                Err(Reason::SourceAssertionRequired)
            } else {
                Ok(())
            };
        }
        let token = req.auth_token.as_deref().unwrap_or_default();
        match source::verify_assertion(
            name,
            token,
            &self.cfg.trusted_sentinel_keys,
            now_ms,
            self.cfg.request_max_age_ms,
        ) {
            Ok(a) => {
                req.client_ip = a.ip;
                Ok(())
            }
            Err(_) => Err(Reason::SourceAssertionInvalid),
        }
    }

    fn drop_request(&self, mut ev: AuditEvent, reason: Reason) -> Option<String> {
        ev.decision = "drop";
        ev.reason = reason;
        self.audit.record(&ev);
        None
    }

    fn decide(
        &self,
        req: &AuthRequest,
        now_ms: u64,
        ev: &mut AuditEvent,
        lock_digest: &mut Option<CryptoDigest>,
    ) -> Result<Accepted, Rejection> {
        match self.limiter.check_ip(&req.client_ip, now_ms) {
            Decision::Allow => {}
            Decision::RateLimited => return Err(Rejection::new(Reason::RateLimitedIp).no_count()),
            Decision::LockedOut => return Err(Rejection::new(Reason::LockedOutIp).no_count()),
        }

        let parsed = self.parse_token(req);
        *lock_digest = parsed.as_ref().ok().map(|(_, d)| *d);
        if self
            .limiter
            .check_credential_lockout(&req.client_ip, lock_digest.as_ref(), now_ms)
            == Decision::LockedOut
        {
            return Err(Rejection::new(Reason::LockedOutCredential).no_count());
        }
        let (kind, _) = parsed?;

        let (credential, digest, token_kind): (Credential, CryptoDigest, &'static str) = match &kind
        {
            Kind::Compact(p) if p.kind == KIND_BY_DIGEST => {
                let d = p.digest.ok_or_else(|| Rejection::new(Reason::Internal))?;
                let c = self
                    .registry
                    .credential_by_digest(&d)
                    .ok_or_else(|| Rejection::new(Reason::UnknownCredential))?;
                (c, d, "by_digest")
            }
            Kind::Compact(p) => {
                let bytes = p
                    .credential_bytes
                    .as_deref()
                    .ok_or_else(|| Rejection::new(Reason::Internal))?;
                let c = Credential::decode(bytes)
                    .map_err(|e| Rejection::new(Reason::TokenMalformed).detail(e.to_string()))?;
                let d = bytes_digest_for_profile(p.profile, bytes)?;
                (c, d, "embedded")
            }
            Kind::Legacy(c) => (c.clone(), c.digest_for(self.cfg.crypto_profile), "legacy"),
        };
        ev.subject_node_id = Some(credential.subject_node_id.clone());
        ev.credential_digest = Some(hex::encode(digest));
        ev.token_kind = Some(token_kind);

        if token_kind != "by_digest" {
            self.registry
                .register(credential.clone(), now_ms)
                .map_err(|e| Rejection::new(Reason::CredentialRejected).detail(e.to_string()))?;
        }
        let credential = self
            .registry
            .check_credential_for_connect(&digest, now_ms)
            .map_err(|e| Rejection::new(Reason::CredentialRejected).detail(admission_code(&e)))?;

        if let Kind::Compact(p) = &kind {
            let sn = req.server_nonce.as_deref().map(str::as_bytes);
            let ctx = PopContext {
                audience: &self.cfg.audience,
                server_nonce: sn,
                require_server_nonce: self.cfg.require_server_nonce,
                now_ms,
                max_age_ms: self.cfg.pop_max_age_ms,
            };
            verify_pop(
                p,
                &digest,
                &credential.subject_node_id,
                &credential.subject_sig_public_key,
                &ctx,
            )
            .map_err(|e| Rejection::new(Reason::PopInvalid).detail(e.to_string()))?;

            let key = sha3_512_concat(&[digest.as_bytes(), &p.client_nonce]);
            let keep_until = p
                .issued_at_ms
                .saturating_add(self.cfg.pop_max_age_ms)
                .saturating_add(10_000);
            let mut g = self
                .replay
                .lock()
                .map_err(|_| Rejection::new(Reason::Internal).no_count())?;
            if g.len() >= MAX_REPLAY_ENTRIES / 2 {
                g.retain(|_, t| *t >= now_ms);
            }
            if g.len() >= MAX_REPLAY_ENTRIES {
                return Err(Rejection::new(Reason::Internal)
                    .detail("replay cache full")
                    .no_count());
            }
            if g.get(&key).is_some_and(|t| *t >= now_ms) {
                return Err(Rejection::new(Reason::PopReplay));
            }
            g.insert(key, keep_until);
        }

        match self.limiter.check_node(&credential.subject_node_id, now_ms) {
            Decision::Allow => {}
            Decision::RateLimited => return Err(Rejection::new(Reason::RateLimitedNode).no_count()),
            Decision::LockedOut => return Err(Rejection::new(Reason::LockedOutNode).no_count()),
        }

        let expires_at_ms = credential
            .expires_at_ms
            .min(now_ms.saturating_add(self.cfg.max_user_jwt_ttl_ms));
        let user_jwt = self
            .user_jwt(req, &credential, now_ms, expires_at_ms)
            .map_err(|e| Rejection::new(Reason::Internal).detail(e).no_count())?;
        Ok(Accepted {
            user_jwt,
            credential,
            digest,
            kind: token_kind,
            expires_at_ms,
        })
    }

    fn parse_token(&self, req: &AuthRequest) -> Result<(Kind, CryptoDigest), Rejection> {
        let hex_token = req
            .auth_token
            .as_deref()
            .ok_or_else(|| Rejection::new(Reason::TokenMalformed).detail("no auth_token"))?;
        if hex_token.len() > MAX_TOKEN_HEX {
            return Err(Rejection::new(Reason::TokenMalformed).detail("token too large"));
        }
        let token = hex::decode(hex_token)
            .map_err(|_| Rejection::new(Reason::TokenMalformed).detail("not hex"))?;
        if looks_like_compact_token(&token) {
            let p = ParsedToken::parse(&token)
                .map_err(|e| Rejection::new(Reason::TokenMalformed).detail(e.to_string()))?;
            if !self
                .cfg
                .crypto_profile
                .accepts(p.profile, self.cfg.accept_hybrid_bridge)
            {
                return Err(Rejection::new(Reason::TokenMalformed)
                    .detail("hybrid VAT1 token rejected by PurePqc policy"));
            }
            let d = if p.kind == KIND_BY_DIGEST {
                p.digest.ok_or_else(|| Rejection::new(Reason::Internal))?
            } else {
                let bytes = p
                    .credential_bytes
                    .as_deref()
                    .ok_or_else(|| Rejection::new(Reason::Internal))?;
                bytes_digest_for_profile(p.profile, bytes)?
            };
            Ok((Kind::Compact(p), d))
        } else if self.cfg.allow_legacy_tokens {
            let c = Credential::decode(&token)
                .map_err(|e| Rejection::new(Reason::TokenMalformed).detail(e.to_string()))?;
            let d = c.digest_for(self.cfg.crypto_profile);
            Ok((Kind::Legacy(c), d))
        } else {
            Err(Rejection::new(Reason::PopRequired)
                .detail("plain credential without proof of possession"))
        }
    }

    fn nats_perm(&self, allow: &[String], deny: &[String]) -> Value {
        if allow.is_empty() {
            return json!({ "deny": [">"] });
        }
        let mut d: Vec<String> = deny.to_vec();
        for x in &self.cfg.extra_deny {
            if !d.contains(x) {
                d.push(x.clone());
            }
        }
        json!({ "allow": allow, "deny": d })
    }

    fn user_jwt(
        &self,
        req: &AuthRequest,
        cred: &Credential,
        now_ms: u64,
        expires_at_ms: u64,
    ) -> Result<String, String> {
        let p: &Permissions = &cred.permissions;
        let mut nats = json!({
            "pub": self.nats_perm(&p.publish_allow, &p.publish_deny),
            "sub": self.nats_perm(&p.subscribe_allow, &p.subscribe_deny),
            "subs": -1,
            "data": -1,
            "payload": USER_MAX_PAYLOAD,
            "type": "user",
            "version": 2,
        });
        if let Some(n) = p.max_response_count {
            nats["resp"] = json!({ "max": n, "ttl": 0 });
        }
        if let Some(a) = &self.cfg.issuer_account {
            nats["issuer_account"] = json!(a);
        }
        let mut claims = json!({
            "iat": now_ms / 1000,
            "iss": self.signer.public_key(),
            "name": cred.subject_node_id,
            "sub": req.user_key,
            "aud": self.cfg.target_account,
            "exp": expires_at_ms.div_ceil(1000),
            "nats": nats,
        });
        claims["jti"] = json!(jti(&claims));
        jwt::encode(&self.signer, &claims).map_err(|e| e.to_string())
    }

    fn response(&self, req: &AuthRequest, now_ms: u64, user_jwt: Option<&str>) -> Option<String> {
        let nats = match user_jwt {
            Some(j) => json!({ "jwt": j, "type": "authorization_response", "version": 2 }),
            None => {
                json!({ "error": "authorization denied", "type": "authorization_response", "version": 2 })
            }
        };
        let mut claims = json!({
            "iat": now_ms / 1000,
            "iss": self.signer.public_key(),
            "sub": req.user_key,
            "aud": req.server_id,
            "nats": nats,
        });
        claims["jti"] = json!(jti(&claims));
        jwt::encode(&self.signer, &claims).ok()
    }
}

enum Kind {
    Compact(ParsedToken),
    Legacy(Credential),
}

fn bytes_digest_for_profile(
    profile: CryptoProfile,
    bytes: &[u8],
) -> Result<CryptoDigest, Rejection> {
    match profile {
        CryptoProfile::PurePqc => Ok(CryptoDigest::Sha3_512(sha3_512_concat(&[bytes]))),
        CryptoProfile::Hybrid => {
            #[cfg(feature = "hybrid")]
            {
                Ok(CryptoDigest::Sha256(sha256_concat(&[bytes])))
            }
            #[cfg(not(feature = "hybrid"))]
            {
                let _ = bytes;
                Err(Rejection::new(Reason::TokenMalformed)
                    .detail("hybrid VAT1 profile not compiled"))
            }
        }
    }
}

fn jti(claims: &Value) -> String {
    let h = sha3_512_concat(&[claims.to_string().as_bytes()]);
    hex::encode(&h[..16])
}
