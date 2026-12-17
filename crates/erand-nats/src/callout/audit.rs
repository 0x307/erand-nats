//! Structured audit events: one JSON line per decision. Secrets, raw tokens, and signatures are never logged.

use std::sync::Mutex;

use serde::Serialize;

/// Fixed decision reason codes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Reason {
    Accepted,
    RequestMalformed,
    RequestUntrustedServer,
    RequestBadSignature,
    RequestStale,
    SourceAssertionInvalid,
    SourceAssertionRequired,
    RateLimitedIp,
    LockedOutIp,
    LockedOutCredential,
    RateLimitedNode,
    LockedOutNode,
    TokenMalformed,
    PopRequired,
    UnknownCredential,
    CredentialRejected,
    PopInvalid,
    PopReplay,
    Internal,
}

impl Reason {
    pub const ALL: [Reason; 19] = [
        Reason::Accepted,
        Reason::RequestMalformed,
        Reason::RequestUntrustedServer,
        Reason::RequestBadSignature,
        Reason::RequestStale,
        Reason::SourceAssertionInvalid,
        Reason::SourceAssertionRequired,
        Reason::RateLimitedIp,
        Reason::LockedOutIp,
        Reason::LockedOutCredential,
        Reason::RateLimitedNode,
        Reason::LockedOutNode,
        Reason::TokenMalformed,
        Reason::PopRequired,
        Reason::UnknownCredential,
        Reason::CredentialRejected,
        Reason::PopInvalid,
        Reason::PopReplay,
        Reason::Internal,
    ];

    pub fn index(self) -> usize {
        self as usize
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Reason::Accepted => "accepted",
            Reason::RequestMalformed => "request_malformed",
            Reason::RequestUntrustedServer => "request_untrusted_server",
            Reason::RequestBadSignature => "request_bad_signature",
            Reason::RequestStale => "request_stale",
            Reason::SourceAssertionInvalid => "source_assertion_invalid",
            Reason::SourceAssertionRequired => "source_assertion_required",
            Reason::RateLimitedIp => "rate_limited_ip",
            Reason::LockedOutIp => "locked_out_ip",
            Reason::LockedOutCredential => "locked_out_credential",
            Reason::RateLimitedNode => "rate_limited_node",
            Reason::LockedOutNode => "locked_out_node",
            Reason::TokenMalformed => "token_malformed",
            Reason::PopRequired => "pop_required",
            Reason::UnknownCredential => "unknown_credential",
            Reason::CredentialRejected => "credential_rejected",
            Reason::PopInvalid => "pop_invalid",
            Reason::PopReplay => "pop_replay",
            Reason::Internal => "internal",
        }
    }
}

/// One structured audit record.
#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct AuditEvent {
    pub event: &'static str,
    pub ts_ms: u64,
    pub decision: &'static str,
    pub reason: Reason,
    pub detail: Option<String>,
    pub client_ip: Option<String>,
    pub server_id: Option<String>,
    pub subject_node_id: Option<String>,
    pub issuer_node_id: Option<String>,
    pub credential_digest: Option<String>,
    pub token_kind: Option<&'static str>,
    pub key_epoch: Option<String>,
    pub expires_at_ms: Option<u64>,
}

impl AuditEvent {
    pub(crate) fn new(ts_ms: u64) -> Self {
        Self {
            event: "auth_callout",
            ts_ms,
            decision: "reject",
            reason: Reason::Internal,
            detail: None,
            client_ip: None,
            server_id: None,
            subject_node_id: None,
            issuer_node_id: None,
            credential_digest: None,
            token_kind: None,
            key_epoch: None,
            expires_at_ms: None,
        }
    }
}

pub trait AuditSink: Send + Sync {
    fn record(&self, event: &AuditEvent);
}

#[derive(Debug, Default, Clone, Copy)]
pub struct NullSink;

impl AuditSink for NullSink {
    fn record(&self, _event: &AuditEvent) {}
}

#[derive(Debug, Default, Clone, Copy)]
pub struct JsonLineSink;

impl AuditSink for JsonLineSink {
    fn record(&self, event: &AuditEvent) {
        if let Ok(line) = serde_json::to_string(event) {
            eprintln!("{line}");
        }
    }
}

#[derive(Debug, Default)]
pub struct MemorySink(Mutex<Vec<AuditEvent>>);

impl MemorySink {
    pub fn events(&self) -> Vec<AuditEvent> {
        self.0.lock().map(|g| g.clone()).unwrap_or_default()
    }
}

impl AuditSink for MemorySink {
    fn record(&self, event: &AuditEvent) {
        if let Ok(mut g) = self.0.lock() {
            g.push(event.clone());
        }
    }
}
