//! Component-local runtime state.
//!
//! WASM Component Model instances are single-threaded (WASI 0.2 has no
//! threading support), so a `std::sync::Mutex`-guarded global is a safe,
//! simple way to hold state across exported-function calls without
//! requiring the WIT interfaces themselves to carry a resource handle for
//! "the runtime instance" (there is exactly one, per component instance).

use std::collections::{HashMap, VecDeque};
use std::sync::{Mutex, OnceLock};

use crate::identity::Identity;
use crate::protocol::{Decoder, NatsMessage as CoreNatsMessage};
use crate::tunnel::{FrameReader, Tunnel};
use crate::{NatsRuntimeConfig, RevocationRegistry};

use crate::sock::TcpConn;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ConnStatus {
    Disconnected,
    Connecting,
    Connected,
    Draining,
}

impl ConnStatus {
    pub fn as_str(&self) -> &'static str {
        match self {
            ConnStatus::Disconnected => "disconnected",
            ConnStatus::Connecting => "connecting",
            ConnStatus::Connected => "connected",
            ConnStatus::Draining => "draining",
        }
    }
}

pub struct SubEntry {
    /// Retained for observability/future re-subscribe-on-reconnect logic
    /// (not yet implemented in this phase) — not currently read anywhere,
    /// hence `#[allow(dead_code)]` rather than removing it and losing the
    /// association between a subscription id and the pattern it was
    /// created for.
    #[allow(dead_code)]
    pub pattern: String,
    pub queue: VecDeque<CoreNatsMessage>,
}

pub struct ConnState {
    pub stream: TcpConn,
    pub decoder: Decoder,
    pub status: ConnStatus,
    pub next_sid: u64,
    pub inbox_prefix: String,
    pub subs: HashMap<u64, SubEntry>,
    /// The PQC AEAD Tunnel Mode session (architecture doc §5.3 Mode 2),
    /// if `require_pqc_tunnel` was set and `nats-connect` successfully
    /// established one via the in-band bootstrap exchange (see
    /// `docs/ARCHITECTURE.md` "IDR-ERN-8"). When `Some`, **every** byte
    /// written/read on `stream` after the bootstrap frame is
    /// sealed/opened through this tunnel — no plaintext NATS bytes are
    /// ever sent or accepted on the wire for this connection.
    pub tunnel: Option<Tunnel>,
    /// Incremental length-prefixed frame buffer for the tunnel-wrapped
    /// wire stream (only used when `tunnel.is_some()`).
    pub tunnel_read_buf: FrameReader,
}

#[derive(Default)]
pub struct State {
    pub identity: Option<Identity>,
    pub config: Option<NatsRuntimeConfig>,
    pub revocation: RevocationRegistry,
    pub conn: Option<ConnState>,
    pub pending_v3: Option<(ConnState, u64)>,
}

impl State {
    pub fn expire_pending_v3(&mut self) {
        if self.pending_v3.as_ref().is_some_and(|(_, deadline)| {
            crate::bindings::wasi::clocks::monotonic_clock::now() >= *deadline
        }) {
            self.pending_v3 = None;
        }
    }

    pub fn conn_status(&mut self) -> ConnStatus {
        self.expire_pending_v3();
        self.conn.as_ref().map(|c| c.status).unwrap_or_else(|| {
            if self.pending_v3.is_some() {
                ConnStatus::Connecting
            } else {
                ConnStatus::Disconnected
            }
        })
    }
}

static STATE: OnceLock<Mutex<State>> = OnceLock::new();

/// Access the singleton component state.
pub fn with_state<R>(f: impl FnOnce(&mut State) -> R) -> R {
    let lock = STATE.get_or_init(|| Mutex::new(State::default()));
    let mut guard = lock.lock().unwrap_or_else(|e| e.into_inner());
    f(&mut guard)
}
