//! Callout Prometheus text 0.0.4 metrics (`aethel_callout_*`).

use std::sync::atomic::{AtomicU64, Ordering::Relaxed};
use std::sync::Arc;

use crate::callout::audit::{AuditEvent, AuditSink, Reason};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DropReason {
    UntrustedServer,
    BadSignature,
    Stale,
    Malformed,
    InFlightShed,
}

impl DropReason {
    pub const ALL: [DropReason; 5] = [
        DropReason::UntrustedServer,
        DropReason::BadSignature,
        DropReason::Stale,
        DropReason::Malformed,
        DropReason::InFlightShed,
    ];
    pub fn as_str(self) -> &'static str {
        match self {
            DropReason::UntrustedServer => "untrusted_server",
            DropReason::BadSignature => "bad_signature",
            DropReason::Stale => "stale",
            DropReason::Malformed => "malformed",
            DropReason::InFlightShed => "in_flight_shed",
        }
    }
    fn of(r: Reason) -> DropReason {
        match r {
            Reason::RequestUntrustedServer => DropReason::UntrustedServer,
            Reason::RequestBadSignature => DropReason::BadSignature,
            Reason::RequestStale => DropReason::Stale,
            _ => DropReason::Malformed,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KvKind {
    Revocation,
    Credential,
    Announcement,
    Rejected,
    DeleteIgnored,
    InitialLoad,
    SetupFailed,
}

impl KvKind {
    pub const ALL: [KvKind; 7] = [
        KvKind::Revocation,
        KvKind::Credential,
        KvKind::Announcement,
        KvKind::Rejected,
        KvKind::DeleteIgnored,
        KvKind::InitialLoad,
        KvKind::SetupFailed,
    ];
    pub fn as_str(self) -> &'static str {
        match self {
            KvKind::Revocation => "revocation",
            KvKind::Credential => "credential",
            KvKind::Announcement => "announcement",
            KvKind::Rejected => "rejected",
            KvKind::DeleteIgnored => "delete_ignored",
            KvKind::InitialLoad => "initial_load",
            KvKind::SetupFailed => "setup_failed",
        }
    }
}

const N_REASONS: usize = Reason::ALL.len();

#[derive(Debug, Default)]
pub struct CalloutMetrics {
    accept: [AtomicU64; N_REASONS],
    reject: [AtomicU64; N_REASONS],
    dropped: [AtomicU64; DropReason::ALL.len()],
}

impl CalloutMetrics {
    pub fn new() -> Arc<Self> {
        Arc::new(Self::default())
    }

    pub fn record(&self, ev: &AuditEvent) {
        let i = ev.reason.index();
        match ev.decision {
            "accept" => {
                self.accept[i].fetch_add(1, Relaxed);
            }
            "drop" => self.drop_request(DropReason::of(ev.reason)),
            _ => {
                self.reject[i].fetch_add(1, Relaxed);
            }
        }
    }

    pub fn drop_request(&self, r: DropReason) {
        let i = DropReason::ALL.iter().position(|x| *x == r).unwrap_or(0);
        self.dropped[i].fetch_add(1, Relaxed);
    }

    pub fn decisions(&self, decision: &str, reason: Reason) -> u64 {
        let t = if decision == "accept" {
            &self.accept
        } else {
            &self.reject
        };
        t[reason.index()].load(Relaxed)
    }

    pub fn dropped(&self, r: DropReason) -> u64 {
        let i = DropReason::ALL.iter().position(|x| *x == r).unwrap_or(0);
        self.dropped[i].load(Relaxed)
    }
}

pub struct MetricsSink {
    inner: Arc<dyn AuditSink>,
    metrics: Arc<CalloutMetrics>,
}

impl std::fmt::Debug for MetricsSink {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("MetricsSink")
    }
}

impl MetricsSink {
    pub fn new(inner: Arc<dyn AuditSink>, metrics: Arc<CalloutMetrics>) -> Self {
        Self { inner, metrics }
    }
}

impl AuditSink for MetricsSink {
    fn record(&self, event: &AuditEvent) {
        self.metrics.record(event);
        self.inner.record(event);
    }
}

#[derive(Debug, Clone, Default)]
pub struct Gauges {
    pub now_ms: u64,
    pub revocation_issued_at_ms: Option<u64>,
    pub revocation_serial: Option<u64>,
    pub registry_size: u64,
    pub kv_sync: [u64; KvKind::ALL.len()],
}

fn header(o: &mut String, name: &str, help: &str, typ: &str) {
    o.push_str("# HELP ");
    o.push_str(name);
    o.push(' ');
    o.push_str(help);
    o.push_str("\n# TYPE ");
    o.push_str(name);
    o.push(' ');
    o.push_str(typ);
    o.push('\n');
}

pub fn render(m: &CalloutMetrics, g: &Gauges) -> String {
    let mut o = String::with_capacity(8192);
    header(
        &mut o,
        "aethel_callout_decisions_total",
        "Auth Callout decisions by decision and fixed reason code.",
        "counter",
    );
    for r in Reason::ALL {
        let a = m.accept[r.index()].load(Relaxed);
        if r == Reason::Accepted {
            o.push_str(&format!(
                "aethel_callout_decisions_total{{decision=\"accept\",reason=\"{}\"}} {a}\n",
                r.as_str()
            ));
        }
        if matches!(
            r,
            Reason::Accepted
                | Reason::RequestMalformed
                | Reason::RequestUntrustedServer
                | Reason::RequestBadSignature
                | Reason::RequestStale
        ) {
            continue;
        }
        o.push_str(&format!(
            "aethel_callout_decisions_total{{decision=\"reject\",reason=\"{}\"}} {}\n",
            r.as_str(),
            m.reject[r.index()].load(Relaxed)
        ));
    }
    header(
        &mut o,
        "aethel_callout_requests_dropped_total",
        "Authorization requests that got no response.",
        "counter",
    );
    for r in DropReason::ALL {
        o.push_str(&format!(
            "aethel_callout_requests_dropped_total{{reason=\"{}\"}} {}\n",
            r.as_str(),
            m.dropped(r)
        ));
    }
    if let Some(t) = g.revocation_issued_at_ms {
        header(
            &mut o,
            "aethel_callout_revocation_list_age_seconds",
            "Age of the applied revocation list (now - issued_at).",
            "gauge",
        );
        o.push_str(&format!(
            "aethel_callout_revocation_list_age_seconds {}\n",
            g.now_ms.saturating_sub(t) / 1000
        ));
    }
    if let Some(s) = g.revocation_serial {
        header(
            &mut o,
            "aethel_callout_revocation_list_serial",
            "Serial of the applied revocation list.",
            "gauge",
        );
        o.push_str(&format!("aethel_callout_revocation_list_serial {s}\n"));
    }
    header(
        &mut o,
        "aethel_callout_kv_sync_total",
        "KV feed events by kind.",
        "counter",
    );
    for (k, v) in KvKind::ALL.iter().zip(g.kv_sync) {
        o.push_str(&format!(
            "aethel_callout_kv_sync_total{{kind=\"{}\"}} {v}\n",
            k.as_str()
        ));
    }
    header(
        &mut o,
        "aethel_callout_registry_size",
        "Live-registered credentials.",
        "gauge",
    );
    o.push_str(&format!(
        "aethel_callout_registry_size {}\n",
        g.registry_size
    ));
    o
}
