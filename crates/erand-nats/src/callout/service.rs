//! Pure-`tokio` loopback NATS `$SYS.REQ.USER.AUTH` wire service and `/metrics` `/healthz` `/readyz`
//! routes (zero `async-nats` / `rustls` / `ring` / `nkeys` classical dependencies).

use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use crate::acl::registry::CredentialRegistry;
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::TcpStream;
use tokio::sync::Mutex;
use witan::secure::AdmissionError;

use crate::callout::engine::Callout;
use crate::callout::http::Routes;
use crate::callout::obs::{render, CalloutMetrics, DropReason, Gauges, KvKind};
use crate::callout::signer::IssuerSigner;

pub const AUTH_REQUEST_SUBJECT: &str = "$SYS.REQ.USER.AUTH";

#[derive(Debug)]
pub struct ServiceError(pub String);

impl std::fmt::Display for ServiceError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for ServiceError {}

pub fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

#[derive(Debug, Clone, Default)]
pub struct ServiceHooks {
    pub subscribed: Arc<AtomicBool>,
    pub metrics: Option<Arc<CalloutMetrics>>,
}

/// Connects over isolated loopback TCP to a local NATS broker, subscribes to `$SYS.REQ.USER.AUTH`,
/// evaluates each request on `spawn_blocking` bounded by `max_in_flight`, and publishes signed replies.
pub async fn run_loopback<S: IssuerSigner + 'static>(
    callout: Arc<Callout<S>>,
    broker_addr: SocketAddr,
    auth_user: Option<(&str, &str)>,
    max_in_flight: usize,
    hooks: ServiceHooks,
) -> Result<(), ServiceError> {
    if !broker_addr.ip().is_loopback() {
        return Err(ServiceError(
            "run_loopback requires a loopback broker address (127.0.0.1 / ::1)".into(),
        ));
    }
    let tcp = TcpStream::connect(broker_addr)
        .await
        .map_err(|e| ServiceError(format!("connect {broker_addr}: {e}")))?;
    let (rd, wr) = tcp.into_split();
    let mut reader = BufReader::new(rd);
    let writer = Arc::new(Mutex::new(wr));

    let mut info_line = String::new();
    reader
        .read_line(&mut info_line)
        .await
        .map_err(|e| ServiceError(format!("read INFO: {e}")))?;
    if !info_line.starts_with("INFO ") {
        return Err(ServiceError("broker did not greet with INFO".into()));
    }

    let connect_json = match auth_user {
        Some((u, p)) => serde_json::json!({
            "verbose": false, "pedantic": false, "protocol": 1, "user": u, "pass": p
        }),
        None => serde_json::json!({ "verbose": false, "pedantic": false, "protocol": 1 }),
    };
    {
        let mut w = writer.lock().await;
        w.write_all(
            format!("CONNECT {connect_json}\r\nSUB {AUTH_REQUEST_SUBJECT} 1\r\n").as_bytes(),
        )
        .await
        .map_err(|e| ServiceError(format!("write CONNECT/SUB: {e}")))?;
        w.flush()
            .await
            .map_err(|e| ServiceError(format!("flush: {e}")))?;
    }
    hooks.subscribed.store(true, Ordering::SeqCst);

    let permits = Arc::new(tokio::sync::Semaphore::new(max_in_flight.max(1)));
    let mut line = String::new();
    loop {
        line.clear();
        let n = reader
            .read_line(&mut line)
            .await
            .map_err(|e| ServiceError(format!("read control line: {e}")))?;
        if n == 0 {
            break;
        }
        let trimmed = line.trim_end_matches(['\r', '\n']);
        if trimmed == "PING" {
            let mut w = writer.lock().await;
            let _ = w.write_all(b"PONG\r\n").await;
            continue;
        }
        if let Some(rest) = trimmed.strip_prefix("MSG ") {
            let parts: Vec<&str> = rest.split_whitespace().collect();
            let (reply, len_str) = match parts.as_slice() {
                [_subj, _sid, reply, len] => (Some((*reply).to_string()), *len),
                [_subj, _sid, len] => (None, *len),
                _ => return Err(ServiceError("malformed MSG line".into())),
            };
            let len: usize = len_str
                .parse()
                .map_err(|_| ServiceError("bad MSG byte count".into()))?;
            if len > crate::callout::jwt::MAX_JWT_BYTES {
                return Err(ServiceError("MSG exceeds MAX_JWT_BYTES".into()));
            }
            let mut payload = vec![0u8; len];
            reader
                .read_exact(&mut payload)
                .await
                .map_err(|e| ServiceError(format!("read MSG payload: {e}")))?;
            let mut crlf = [0u8; 2];
            reader
                .read_exact(&mut crlf)
                .await
                .map_err(|e| ServiceError(format!("read MSG CRLF: {e}")))?;

            let Some(reply_subj) = reply else {
                continue;
            };
            let Ok(permit) = permits.clone().try_acquire_owned() else {
                if let Some(m) = &hooks.metrics {
                    m.drop_request(DropReason::InFlightShed);
                }
                continue;
            };
            let callout = callout.clone();
            let writer = writer.clone();
            tokio::spawn(async move {
                let now = now_ms();
                let resp = tokio::task::spawn_blocking(move || callout.handle(&payload, now))
                    .await
                    .ok()
                    .flatten();
                if let Some(r) = resp {
                    let bytes = r.into_bytes();
                    let mut w = writer.lock().await;
                    let _ = w
                        .write_all(format!("PUB {reply_subj} {}\r\n", bytes.len()).as_bytes())
                        .await;
                    let _ = w.write_all(&bytes).await;
                    let _ = w.write_all(b"\r\n").await;
                    let _ = w.flush().await;
                }
                drop(permit);
            });
        }
    }
    hooks.subscribed.store(false, Ordering::SeqCst);
    Ok(())
}

/// Live `/metrics`, `/healthz`, `/readyz` routes for the callout daemon.
#[derive(Clone)]
pub struct CalloutRoutes {
    pub metrics: Arc<CalloutMetrics>,
    pub registry: CredentialRegistry,
    pub subscribed: Arc<AtomicBool>,
    pub require_fresh_revocation: bool,
}

impl std::fmt::Debug for CalloutRoutes {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("CalloutRoutes")
    }
}

impl CalloutRoutes {
    pub fn gauges(&self) -> Gauges {
        Gauges {
            now_ms: now_ms(),
            revocation_issued_at_ms: self.registry.revocation_issued_at_ms(),
            revocation_serial: self.registry.revocation_serial(),
            registry_size: self.registry.credential_count() as u64,
            kv_sync: [0; KvKind::ALL.len()],
        }
    }
}

impl Routes for CalloutRoutes {
    async fn metrics(&self) -> String {
        render(&self.metrics, &self.gauges())
    }

    async fn ready(&self) -> Result<(), &'static str> {
        if !self.subscribed.load(Ordering::SeqCst) {
            return Err("not subscribed to $SYS.REQ.USER.AUTH");
        }
        if self.require_fresh_revocation {
            match self.registry.ensure_revocation_fresh(now_ms()) {
                Ok(()) => {}
                Err(AdmissionError::Unavailable) => return Err("revocation list not loaded"),
                Err(AdmissionError::RevocationStale) => return Err("revocation list is stale"),
                Err(_) => return Err("revocation check failed"),
            }
        }
        Ok(())
    }
}
