//! `nats-transport` interface implementation — the erand-nats Runtime's
//! actual NATS client, speaking the wire protocol directly over
//! `wasi:sockets/tcp` via the synchronous [`crate::sock::TcpConn`]
//! wrapper. No `async-nats`/`tokio` dependency (per architecture doc §12
//! Q3 / security doc Open Risk #3) — and, per [`crate::sock`]'s module
//! docs, no async executor of any kind, having found during this
//! project's own integration testing that `wstd`'s reactor-per-`block_on`
//! design is incompatible with a socket that must stay open across many
//! independent exported-function calls.
//!
//! # PQC AEAD Tunnel Mode wiring (architecture doc §5.3 Mode 2, security
//! doc §3.2.3/§6.1 — see `docs/ARCHITECTURE.md` "IDR-ERN-8")
//!
//! When `NatsRuntimeConfig.require_pqc_tunnel` is `true` (the default),
//! `nats_connect` performs an in-band tunnel-key bootstrap **immediately**
//! after the TCP connection is established and **before** any NATS
//! protocol bytes (including the server's `INFO` greeting) are
//! read/written: it encapsulates to the pre-provisioned
//! `tunnel_peer_kem_public_key_json` peer public key, sends the resulting
//! KEM ciphertext as a single length-prefixed, deliberately-unsealed
//! bootstrap frame (a KEM ciphertext is safe to send in the clear — only
//! decapsulation with the peer's secret key recovers the shared secret),
//! and derives the ChaCha20-Poly1305 tunnel key via
//! [`crate::identity::derive_tunnel_key`]. From that point on,
//! **every** byte this connection sends or receives is sealed/opened
//! through [`crate::tunnel::Tunnel`] and length-framed via
//! [`crate::tunnel::frame`]/[`crate::tunnel::FrameReader`]
//! — the plaintext NATS wire protocol is fully opaque to anyone observing
//! the raw socket. If `require_pqc_tunnel` is `true` but no peer public
//! key is configured, `nats_connect` refuses to proceed (fail-closed —
//! it never silently falls back to cleartext).

use std::collections::VecDeque;

use pqc_kem::types::{KemAlgorithm, KemPublicKey};

use crate::offer::{Offer, OFFER_REQUEST_PREFACE_HYBRID, OFFER_REQUEST_PREFACE_PQC};
use crate::pin::PinnedSentinels;
use crate::protocol::{ConnectInfo, Decoder, Encoder, ServerEvent};
use crate::tunnel::{
    client_connect_bootstrap_with_profile, sentinel_node_id_for, FrameReader, Tunnel, TunnelLimits,
};
use witan::CryptoProfile;

use crate::bindings::exports::erend::nats::nats_transport::{
    ConsumerCheckpoint, Guest, NatsError, NatsMessage, StreamConfig, Vat3Binding,
};
use crate::net_util::{parse_ipv4_host_port, random_hex_suffix, strip_scheme};
use crate::sock::TcpConn;
use crate::state::{ConnState, ConnStatus, State, SubEntry};
use crate::Component;
use zeroize::{Zeroize, Zeroizing};

fn wall_clock_ms() -> u64 {
    let dt = crate::bindings::wasi::clocks::wall_clock::now();
    dt.seconds
        .saturating_mul(1000)
        .saturating_add((dt.nanoseconds / 1_000_000) as u64)
}

/// Read-wait budget for `nats-poll`, which is documented as non-blocking
/// — kept short so the guest never stalls the caller for long, while
/// still giving a real (bounded) chance to observe already-arrived bytes.
const POLL_READ_TIMEOUT_MS: u64 = 15;

/// Read-wait budget used for legitimately-blocking operations from the
/// caller's perspective: waiting for the initial `INFO` greeting and for
/// `nats-request` replies.
const BLOCKING_READ_TIMEOUT_MS: u64 = 200;

const READ_CHUNK_BYTES: usize = 8192;

/// Write `plaintext` on `conn`'s socket, sealing it through the PQC AEAD
/// tunnel (and length-framing the result) if one is active, or sending it
/// as raw NATS-protocol bytes otherwise. **Every** outbound write in this
/// module goes through this function once a `ConnState` exists — there is
/// no code path that writes raw NATS bytes directly to `conn.stream` when
/// `conn.tunnel.is_some()`.
fn conn_write(conn: &mut ConnState, plaintext: &[u8]) -> Result<(), String> {
    match conn.tunnel.as_mut() {
        Some(tunnel) => {
            let record = tunnel
                .seal_record(plaintext)
                .map_err(|e| format!("tunnel seal failed: {e}"))?;
            conn.stream.write_all(&record)
        }
        None => conn.stream.write_all(plaintext),
    }
}

/// Read whatever raw bytes are currently available (bounded by
/// `timeout_ms`) and feed decoded application bytes into `conn.decoder`.
/// When a tunnel is active, raw bytes are first accumulated into
/// `conn.tunnel_read_buf`, complete length-prefixed sealed frames are
/// extracted and opened, and only the resulting **plaintext** is ever
/// handed to the NATS decoder — the decoder never sees a sealed byte.
/// Returns `true` if any application bytes were fed to the decoder.
fn conn_try_read_once(conn: &mut ConnState, timeout_ms: u64) -> bool {
    let raw = match conn
        .stream
        .read_blocking_up_to(READ_CHUNK_BYTES, timeout_ms)
    {
        Ok(bytes) if !bytes.is_empty() => bytes,
        _ => return false,
    };

    if let Some(tunnel) = conn.tunnel.as_mut() {
        conn.tunnel_read_buf.feed(&raw);
        let mut any = false;
        while let Some(body) = conn.tunnel_read_buf.next_frame() {
            if let Ok(plain) = tunnel.open_record_body(&body) {
                conn.decoder.feed(&plain);
                any = true;
            }
        }
        any
    } else {
        conn.decoder.feed(&raw);
        true
    }
}

/// Drain and dispatch every fully-decoded event currently buffered in
/// `conn.decoder`, routing `MSG`/`HMSG` frames into the matching
/// subscription's queue (keyed by the `sid` string we generated at
/// `SUB` time) and replying to `PING` immediately.
fn drain_decoded_events(conn: &mut ConnState) {
    loop {
        match conn.decoder.next_event() {
            Ok(Some(ServerEvent::Info(_))) => { /* already handled at connect time */ }
            Ok(Some(ServerEvent::Ping)) => {
                let _ = conn_write(conn, Encoder::pong());
            }
            Ok(Some(ServerEvent::Pong)) => {}
            Ok(Some(ServerEvent::Ok)) => {}
            Ok(Some(ServerEvent::Err(_msg))) => {}
            Ok(Some(ServerEvent::Msg(m))) => {
                if let Ok(sid) = m.sid.parse::<u64>() {
                    if let Some(sub) = conn.subs.get_mut(&sid) {
                        sub.queue.push_back(m);
                    }
                }
            }
            Ok(None) => break,
            Err(_e) => break,
        }
    }
}

fn pump(conn: &mut ConnState, timeout_ms: u64) {
    conn_try_read_once(conn, timeout_ms);
    drain_decoded_events(conn);
}

fn core_msg_to_wit(m: crate::protocol::NatsMessage) -> NatsMessage {
    NatsMessage {
        subject: m.subject,
        payload: m.payload,
        headers: m.headers,
        sequence: None,
        reply_to: m.reply_to,
    }
}

fn open_connection(
    state: &State,
    cluster_urls: &[String],
    strict_v3: bool,
) -> Result<(ConnState, Option<Vat3Binding>), NatsError> {
    let url = cluster_urls
        .first()
        .ok_or_else(|| NatsError::ConnectFailed("no cluster-urls provided".to_string()))?;
    let bare = strip_scheme(url);
    let (ip, port) = parse_ipv4_host_port(bare)
        .map_err(|e| NatsError::ConnectFailed(format!("cluster url: {e}")))?;

    let require_tunnel = state
        .config
        .as_ref()
        .map(|c| c.require_pqc_tunnel)
        .unwrap_or(true);
    let peer_kem_json = state
        .config
        .as_ref()
        .and_then(|c| c.tunnel_peer_kem_public_key_json.clone());

    if (strict_v3 || require_tunnel) && peer_kem_json.is_none() {
        return Err(NatsError::ConnectFailed(
            "PQC AEAD Tunnel Mode is required (require_pqc_tunnel=true) but no \
             tunnel_peer_kem_public_key_json is configured; refusing to connect in \
             cleartext (fail-closed, architecture doc §5.3 Mode 2)"
                .to_string(),
        ));
    }

    let mut challenge = None;
    let stream = TcpConn::connect(ip, port)
        .map_err(|e| NatsError::ConnectFailed(format!("tcp connect failed: {e}")))?;

    // --- Unified VST2 / VFS2 PQC AEAD Tunnel bootstrap -------
    // Must happen before any NATS protocol byte (including the
    // server's INFO greeting) is sent/read, so that 100% of the
    // NATS wire byte stream is tunnel-wrapped using the exact
    // wire protocol spoken by `aethel-sentinel`.
    let tunnel: Option<Tunnel> = if let Some(peer_json) = peer_kem_json {
        let _identity = state.identity.as_ref().ok_or_else(|| {
            NatsError::ConnectFailed(
                "erand-nats-bridge::init must be called before nats-connect".to_string(),
            )
        })?;
        let peer_pub: KemPublicKey = serde_json::from_str(&peer_json).map_err(|e| {
            NatsError::ConnectFailed(format!("invalid tunnel_peer_kem_public_key_json: {e}"))
        })?;
        if peer_pub.algorithm != KemAlgorithm::MlKem768 {
            return Err(NatsError::ConnectFailed(format!(
                "expected ML-KEM-768 peer key, got {:?}",
                peer_pub.algorithm
            )));
        }

        let crypto_profile = state
            .config
            .as_ref()
            .map(|c| c.crypto_profile)
            .unwrap_or(CryptoProfile::PurePqc);
        let sentinel_sig_hex = state
            .config
            .as_ref()
            .and_then(|c| c.tunnel_sentinel_sig_public_key_hex.clone());
        let sentinel_slh_hex = state
            .config
            .as_ref()
            .and_then(|c| c.tunnel_sentinel_slh_public_key_hex.clone());
        let sentinel_node_id_cfg = state
            .config
            .as_ref()
            .and_then(|c| c.tunnel_sentinel_node_id.clone());

        if strict_v3
            && (crypto_profile != CryptoProfile::PurePqc
                || sentinel_sig_hex.is_none()
                || sentinel_slh_hex.is_none())
        {
            return Err(NatsError::ConnectFailed(
                "V3 requires pure PQC and a dual Sentinel pin".into(),
            ));
        }
        let (bootstrap, session) = if let Some(sig_hex) = sentinel_sig_hex {
            let sig_pk = hex::decode(sig_hex.trim()).map_err(|e| {
                NatsError::ConnectFailed(format!("invalid tunnel_sentinel_sig_public_key_hex: {e}"))
            })?;
            let expected_id = match sentinel_node_id_cfg {
                Some(id) => id,
                None => sentinel_node_id_for(crypto_profile, &peer_pub.bytes, &sig_pk)
                    .map_err(|e| NatsError::ConnectFailed(format!("sentinel id: {e}")))?,
            };
            let mut pins = PinnedSentinels::new();
            let require_dual = if let Some(slh_hex) = sentinel_slh_hex {
                let slh_pk = hex::decode(slh_hex.trim()).map_err(|e| {
                    NatsError::ConnectFailed(format!(
                        "invalid tunnel_sentinel_slh_public_key_hex: {e}"
                    ))
                })?;
                pins.pin_dual(&expected_id, peer_pub.bytes.clone(), sig_pk, slh_pk)
                    .map_err(|e| NatsError::ConnectFailed(format!("sentinel dual pin: {e}")))?;
                true
            } else {
                pins.pin(&expected_id, peer_pub.bytes.clone(), sig_pk)
                    .map_err(|e| NatsError::ConnectFailed(format!("sentinel pin: {e}")))?;
                false
            };

            let preface = match crypto_profile {
                CryptoProfile::PurePqc => OFFER_REQUEST_PREFACE_PQC,
                CryptoProfile::Hybrid => OFFER_REQUEST_PREFACE_HYBRID,
            };
            stream.write_all(preface).map_err(|e| {
                NatsError::ConnectFailed(format!("ephemeral offer request failed: {e}"))
            })?;
            let mut offer_reader = FrameReader::new();
            let mut offer_bytes = None;
            for _ in 0..100 {
                if let Ok(chunk) =
                    stream.read_blocking_up_to(READ_CHUNK_BYTES, BLOCKING_READ_TIMEOUT_MS)
                {
                    if !chunk.is_empty() {
                        offer_reader.feed(&chunk);
                        if let Some(frame) = offer_reader.next_frame() {
                            offer_bytes = Some(frame);
                            break;
                        }
                    }
                }
            }
            let offer_bytes = offer_bytes.ok_or_else(|| {
                NatsError::ConnectFailed("timed out awaiting ephemeral offer".to_string())
            })?;
            let offer = Offer::decode(&offer_bytes)
                .map_err(|e| NatsError::ConnectFailed(format!("offer decode: {e}")))?;
            let verified = if require_dual {
                offer.verify_require_dual(&pins, wall_clock_ms(), 30_000)
            } else {
                offer.verify(&pins, wall_clock_ms(), 30_000)
            }
            .map_err(|e| NatsError::ConnectFailed(format!("offer verify: {e}")))?;
            if strict_v3 {
                if !verified.dual_verified || verified.server_challenge == [0; 32] {
                    return Err(NatsError::AuthRejected(
                        "missing verified VFS3 challenge".into(),
                    ));
                }
                challenge = Some(verified.server_challenge);
            }
            client_connect_bootstrap_with_profile(
                verified.profile,
                &verified.ephemeral_mlkem_pk,
                Some(verified.offer_id),
                TunnelLimits::default(),
            )
            .map_err(|e| NatsError::ConnectFailed(format!("ephemeral bootstrap: {e}")))?
        } else {
            client_connect_bootstrap_with_profile(
                crypto_profile,
                &peer_pub.bytes,
                None,
                TunnelLimits::default(),
            )
            .map_err(|e| NatsError::ConnectFailed(format!("static bootstrap: {e}")))?
        };

        stream.write_all(&bootstrap).map_err(|e| {
            NatsError::ConnectFailed(format!("VST2 tunnel bootstrap send failed: {e}"))
        })?;
        Some(session)
    } else {
        None
    };

    let mut conn = ConnState {
        stream,
        decoder: Decoder::new(),
        status: ConnStatus::Connected,
        next_sid: 1,
        inbox_prefix: "_INBOX".to_owned(),
        subs: Default::default(),
        tunnel,
        tunnel_read_buf: FrameReader::new(),
    };

    let mut info = None;
    // ~150 * 200ms = 30s budget waiting for the greeting (see
    // IDR-ERN-9: debug-WASM PQC crypto can be slow, and the
    // bootstrap frame carrying INFO may arrive later than a
    // network-latency-only budget would assume).
    for _ in 0..150 {
        if conn_try_read_once(&mut conn, BLOCKING_READ_TIMEOUT_MS) {
            loop {
                match conn.decoder.next_event() {
                    Ok(Some(ServerEvent::Info(greeting))) => {
                        info = Some(greeting);
                        break;
                    }
                    Ok(Some(_)) => continue,
                    Ok(None) => break,
                    Err(e) => {
                        return Err(NatsError::ConnectFailed(format!(
                            "protocol error awaiting INFO: {e}"
                        )));
                    }
                }
            }
        }
        if info.is_some() {
            break;
        }
    }
    if info.is_none() {
        return Err(NatsError::ConnectFailed(
            "timed out waiting for server INFO greeting".to_string(),
        ));
    }

    let binding = if strict_v3 {
        let transcript = conn
            .tunnel
            .as_ref()
            .and_then(Tunnel::transcript_binding)
            .ok_or_else(|| NatsError::AuthRejected("missing VST3 transcript".into()))?;
        Some(Vat3Binding {
            server_challenge: challenge
                .ok_or_else(|| NatsError::AuthRejected("missing VFS3 challenge".into()))?
                .to_vec(),
            transcript: transcript.to_vec(),
            nats_nonce: info.and_then(|greeting| greeting.nonce),
        })
    } else {
        None
    };
    Ok((conn, binding))
}

fn send_connect(conn: &mut ConnState, credential: &[u8]) -> Result<(), NatsError> {
    let mut info = ConnectInfo::with_auth_token(hex::encode(credential));
    let encoded = Encoder::connect(&info);
    info.auth_token.zeroize();
    let bytes =
        Zeroizing::new(encoded.map_err(|_| NatsError::ConnectFailed("encode CONNECT".into()))?);
    conn_write(conn, &bytes).map_err(NatsError::ConnectFailed)
}

fn wait_admitted(conn: &mut ConnState, deadline: u64) -> Result<(), NatsError> {
    conn_write(conn, Encoder::ping()).map_err(NatsError::ConnectFailed)?;
    while crate::bindings::wasi::clocks::monotonic_clock::now() < deadline {
        match conn.decoder.next_event() {
            Ok(Some(ServerEvent::Pong)) => return Ok(()),
            Ok(Some(ServerEvent::Err(_))) | Err(_) => {
                return Err(NatsError::AuthRejected("V3 admission rejected".into()))
            }
            Ok(Some(ServerEvent::Ping)) => {
                conn_write(conn, Encoder::pong()).map_err(NatsError::ConnectFailed)?
            }
            Ok(Some(_)) => {}
            Ok(None) => {
                conn_try_read_once(conn, BLOCKING_READ_TIMEOUT_MS);
            }
        }
    }
    Err(NatsError::ConnectFailed(
        "V3 admission acknowledgement timed out".into(),
    ))
}

impl Guest for Component {
    fn nats_connect(credential_bytes: Vec<u8>, cluster_urls: Vec<String>) -> Result<(), NatsError> {
        let credential = Zeroizing::new(credential_bytes);
        crate::state::with_state(|state| {
            state.expire_pending_v3();
            if state.conn.is_some() || state.pending_v3.is_some() {
                return Err(NatsError::ConnectFailed("connection already active".into()));
            }
            let (mut conn, _) = open_connection(state, &cluster_urls, false)?;
            send_connect(&mut conn, &credential)?;
            state.conn = Some(conn);
            Ok(())
        })
    }

    fn nats_connect_v3_begin(cluster_urls: Vec<String>) -> Result<Vat3Binding, NatsError> {
        crate::state::with_state(|state| {
            state.expire_pending_v3();
            if state.conn.is_some() || state.pending_v3.is_some() {
                return Err(NatsError::ConnectFailed("connection already active".into()));
            }
            let (conn, binding) = open_connection(state, &cluster_urls, true)?;
            let binding =
                binding.ok_or_else(|| NatsError::AuthRejected("missing V3 binding".into()))?;
            let deadline = crate::bindings::wasi::clocks::monotonic_clock::now()
                .saturating_add(15_000_000_000);
            state.pending_v3 = Some((conn, deadline));
            Ok(binding)
        })
    }

    fn nats_connect_v3_finish(validator_id: String, proof: Vec<u8>) -> Result<(), NatsError> {
        let proof = Zeroizing::new(proof);
        crate::state::with_state(|state| {
            let (mut conn, deadline) = state.pending_v3.take().ok_or(NatsError::NotConnected)?;
            if crate::bindings::wasi::clocks::monotonic_clock::now() >= deadline {
                return Err(NatsError::AuthRejected("V3 signing window expired".into()));
            }
            if proof.is_empty() || proof.len() > 48 * 1024 {
                return Err(NatsError::InvalidInput("invalid V3 proof length".into()));
            }
            if validator_id.is_empty()
                || validator_id.len() > 128
                || !validator_id
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
            {
                return Err(NatsError::InvalidInput(
                    "invalid validator ID for request inbox".into(),
                ));
            }
            conn.inbox_prefix = crate::acl::js::inbox_prefix(&validator_id);
            send_connect(&mut conn, &proof)?;
            wait_admitted(&mut conn, deadline)?;
            state.conn = Some(conn);
            Ok(())
        })
    }

    fn nats_drain() -> Result<(), NatsError> {
        crate::state::with_state(|state| {
            if let Some(conn) = state.conn.as_mut() {
                conn.status = ConnStatus::Draining;
                for sid in conn.subs.keys().cloned().collect::<Vec<_>>() {
                    let frame = Encoder::unsubscribe(&sid.to_string());
                    let _ = conn_write(conn, &frame);
                }
            }
            state.conn = None;
            state.pending_v3 = None;
            Ok(())
        })
    }

    fn nats_disconnect() -> Result<(), NatsError> {
        crate::state::with_state(|state| {
            state.conn = None;
            state.pending_v3 = None;
            Ok(())
        })
    }

    fn nats_connection_state() -> String {
        crate::state::with_state(|state| state.conn_status().as_str().to_string())
    }

    fn nats_publish(
        subject: String,
        payload: Vec<u8>,
        headers: Vec<(String, String)>,
    ) -> Result<(), NatsError> {
        crate::state::with_state(|state| {
            let conn = state.conn.as_mut().ok_or(NatsError::NotConnected)?;
            let frame = Encoder::publish(&subject, None, &headers, &payload)
                .map_err(|e| NatsError::PublishFailed(e.to_string()))?;
            conn_write(conn, &frame).map_err(NatsError::PublishFailed)?;
            pump(conn, POLL_READ_TIMEOUT_MS);
            Ok(())
        })
    }

    fn nats_request(
        subject: String,
        payload: Vec<u8>,
        timeout_ms: u32,
    ) -> Result<NatsMessage, NatsError> {
        crate::state::with_state(|state| {
            let conn = state.conn.as_mut().ok_or(NatsError::NotConnected)?;

            let inbox = format!("{}.{}", conn.inbox_prefix, random_hex_suffix(16));
            let sid = conn.next_sid;
            conn.next_sid += 1;
            conn.subs.insert(
                sid,
                SubEntry {
                    pattern: inbox.clone(),
                    queue: VecDeque::new(),
                },
            );

            let sub_frame = Encoder::subscribe(&inbox, &sid.to_string())
                .map_err(|e| NatsError::SubscribeFailed(e.to_string()))?;
            conn_write(conn, &sub_frame).map_err(NatsError::SubscribeFailed)?;

            let pub_frame = Encoder::publish(&subject, Some(&inbox), &[], &payload)
                .map_err(|e| NatsError::PublishFailed(e.to_string()))?;
            conn_write(conn, &pub_frame).map_err(NatsError::PublishFailed)?;

            let deadline_polls = (timeout_ms as u64 / 20).max(1);
            let mut result = None;
            for _ in 0..deadline_polls {
                pump(conn, 20);
                if let Some(sub) = conn.subs.get_mut(&sid) {
                    if let Some(msg) = sub.queue.pop_front() {
                        result = Some(msg);
                        break;
                    }
                }
            }

            let unsub_frame = Encoder::unsubscribe(&sid.to_string());
            let _ = conn_write(conn, &unsub_frame);
            conn.subs.remove(&sid);

            match result {
                Some(msg) => Ok(core_msg_to_wit(msg)),
                None => Err(NatsError::PublishFailed("request timed out".to_string())),
            }
        })
    }

    fn nats_subscribe(subject_pattern: String) -> Result<u64, NatsError> {
        crate::state::with_state(|state| {
            let conn = state.conn.as_mut().ok_or(NatsError::NotConnected)?;
            let sid = conn.next_sid;
            conn.next_sid += 1;

            let frame = Encoder::subscribe(&subject_pattern, &sid.to_string())
                .map_err(|e| NatsError::SubscribeFailed(e.to_string()))?;
            conn_write(conn, &frame).map_err(NatsError::SubscribeFailed)?;

            conn.subs.insert(
                sid,
                SubEntry {
                    pattern: subject_pattern,
                    queue: VecDeque::new(),
                },
            );
            Ok(sid)
        })
    }

    fn nats_unsubscribe(subscription_id: u64) -> Result<(), NatsError> {
        crate::state::with_state(|state| {
            let conn = state.conn.as_mut().ok_or(NatsError::NotConnected)?;
            let frame = Encoder::unsubscribe(&subscription_id.to_string());
            conn_write(conn, &frame).map_err(NatsError::PublishFailed)?;
            conn.subs.remove(&subscription_id);
            Ok(())
        })
    }

    fn nats_poll(subscription_id: u64) -> Option<NatsMessage> {
        crate::state::with_state(|state| {
            let conn = state.conn.as_mut()?;
            {
                let sub = conn.subs.get_mut(&subscription_id)?;
                if let Some(msg) = sub.queue.pop_front() {
                    return Some(core_msg_to_wit(msg));
                }
            }
            pump(conn, POLL_READ_TIMEOUT_MS);
            conn.subs
                .get_mut(&subscription_id)
                .and_then(|sub| sub.queue.pop_front())
                .map(core_msg_to_wit)
        })
    }

    fn jetstream_create_stream(_config: StreamConfig) -> Result<(), NatsError> {
        Err(NatsError::NotImplemented(
            "JetStream is scoped to Phase 5 (see architecture doc §7.1 / plan doc 06-phase-5-jetstream-persistence.md); this phase's WIT signature is authoritative but the body is intentionally stubbed".to_string(),
        ))
    }

    fn jetstream_create_consumer(
        _stream_name: String,
        _consumer_name: String,
        _deliver_policy: String,
    ) -> Result<(), NatsError> {
        Err(NatsError::NotImplemented(
            "JetStream not implemented in this phase".to_string(),
        ))
    }

    fn jetstream_pull(
        _stream_name: String,
        _consumer_name: String,
        _batch: u32,
    ) -> Result<Vec<NatsMessage>, NatsError> {
        Err(NatsError::NotImplemented(
            "JetStream not implemented in this phase".to_string(),
        ))
    }

    fn jetstream_ack(_subject: String, _reply_to: String) -> Result<(), NatsError> {
        Err(NatsError::NotImplemented(
            "JetStream not implemented in this phase".to_string(),
        ))
    }

    fn jetstream_checkpoint(_consumer_name: String) -> Result<ConsumerCheckpoint, NatsError> {
        Err(NatsError::NotImplemented(
            "JetStream not implemented in this phase".to_string(),
        ))
    }

    fn kv_get(_bucket: String, _key: String) -> Result<Option<Vec<u8>>, NatsError> {
        Err(NatsError::NotImplemented(
            "JetStream KV not implemented in this phase".to_string(),
        ))
    }

    fn kv_put(_bucket: String, _key: String, _value: Vec<u8>) -> Result<u64, NatsError> {
        Err(NatsError::NotImplemented(
            "JetStream KV not implemented in this phase".to_string(),
        ))
    }

    fn nats_health_check() -> String {
        crate::state::with_state(|state| {
            let (status, sub_count, tunnel_active, tunnel_needs_rekey) = match state.conn.as_ref() {
                Some(conn) => (
                    conn.status.as_str(),
                    conn.subs.len(),
                    conn.tunnel.is_some(),
                    conn.tunnel
                        .as_ref()
                        .map(|t| t.needs_rekey())
                        .unwrap_or(false),
                ),
                None => (ConnStatus::Disconnected.as_str(), 0, false, false),
            };
            serde_json::json!({
                "connection_state": status,
                "subscription_count": sub_count,
                "pqc_tunnel_active": tunnel_active,
                "pqc_tunnel_needs_rekey": tunnel_needs_rekey,
                "jetstream_implemented": false,
            })
            .to_string()
        })
    }
}
