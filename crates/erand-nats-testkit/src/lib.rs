//! A minimal, in-process mock NATS server for erand-nats integration tests.
//!
//! This is **not** a production NATS server. It implements just enough of
//! the wire protocol (`INFO`, `CONNECT`, `PUB`/`HPUB`, `SUB`/`UNSUB`,
//! `PING`/`PONG`) to let the real `erand-nats` runtime (native or the
//! `wasm32-wasip2` component, driven through `wasmtime`) connect, publish,
//! subscribe, and receive fanned-out messages during tests — without
//! requiring a real `nats-server` binary or network access to a live
//! cluster.
//!
//! Auth: if constructed with [`MockNatsServer::start_with_auth_check`], the
//! provided closure is invoked with the raw `auth_token` string from each
//! client's `CONNECT` frame; returning `false` causes the server to send
//! `-ERR 'Authorization Violation'` and close the connection, matching
//! real `nats-server` Auth Callout rejection behavior closely enough for
//! integration tests of erand-nats's credential-based connect flow.
//!
//! ## PQC AEAD Tunnel Mode (architecture doc §5.3 Mode 2)
//!
//! [`MockNatsServer::start_with_tunnel`] stands this mock server in for
//! the "Sentinel/NATS-cluster-facing endpoint" role described in
//! architecture doc §4.4: it holds a PQC identity, and every accepted
//! connection begins with the same in-band tunnel-key bootstrap the real
//! `erand-nats` component performs (see `crates/erand-nats/src/transport.rs`
//! module docs and `docs/ARCHITECTURE.md` "IDR-ERN-8") — a client sends a
//! single, deliberately-unsealed, length-prefixed KEM-ciphertext frame;
//! this server decapsulates it with its own secret key, derives the same
//! ChaCha20-Poly1305 tunnel key, and from that point on seals/opens
//! **every** byte (including its own `INFO` greeting) through
//! [`erand_nats::tunnel::Tunnel`]. This lets integration tests prove
//! a genuinely encrypted wire round trip, not just exercise the primitives
//! in isolation.

use std::collections::HashMap;
use std::io::{ErrorKind, Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::mpsc::{channel, RecvTimeoutError, Sender};
use std::sync::{Arc, Mutex};
use std::thread::JoinHandle;
use std::time::Duration;

use erand_nats::credential::subject_matches;
use erand_nats::identity::Identity;
use erand_nats::protocol::{ConnectInfo, ServerInfo};
use erand_nats::tunnel::{FrameReader, Tunnel, TunnelLimits, STATIC_BOOTSTRAP_LEN};

pub mod metadata;
pub use metadata::{measure_broker_metadata_exposure, MetadataExposureReport};

type AuthCheck = Arc<dyn Fn(Option<&str>) -> bool + Send + Sync>;

struct ClientHandle {
    sender: Sender<Vec<u8>>,
    /// sid -> subject
    subs: HashMap<String, String>,
}

#[derive(Default)]
struct Broker {
    clients: HashMap<u64, ClientHandle>,
}

/// A running mock NATS server instance. Dropping this stops the server.
pub struct MockNatsServer {
    local_addr: SocketAddr,
    shutdown: Arc<AtomicBool>,
    accept_thread: Option<JoinHandle<()>>,
    /// Total number of `PUB`/`HPUB` frames the server has ever accepted
    /// (test-visibility helper).
    published_count: Arc<AtomicU64>,
}

impl MockNatsServer {
    /// Start a server on `bind_addr` (e.g. `"127.0.0.1:0"` for an
    /// OS-assigned port) that accepts all `CONNECT` auth tokens and does
    /// not require the PQC AEAD tunnel (plaintext NATS wire bytes).
    pub fn start(bind_addr: &str) -> std::io::Result<Self> {
        Self::start_with_options(bind_addr, |_token| true, None)
    }

    /// Start a server with a custom auth-token check, invoked once per
    /// incoming `CONNECT` with the token string (if any) supplied by the
    /// client. Returning `false` rejects the connection.
    pub fn start_with_auth_check(
        bind_addr: &str,
        auth_check: impl Fn(Option<&str>) -> bool + Send + Sync + 'static,
    ) -> std::io::Result<Self> {
        Self::start_with_options(bind_addr, auth_check, None)
    }

    /// Start a server that requires every incoming connection to perform
    /// the PQC AEAD Tunnel Mode bootstrap (see module docs) using
    /// `tunnel_identity`'s hybrid-KEM keypair before any NATS protocol
    /// bytes (including `INFO`) are exchanged. Accepts all `CONNECT` auth
    /// tokens once the tunnel is established.
    pub fn start_with_tunnel(bind_addr: &str, tunnel_identity: Identity) -> std::io::Result<Self> {
        Self::start_with_options(bind_addr, |_token| true, Some(tunnel_identity))
    }

    /// Full-control constructor combining an auth check and an optional
    /// required PQC tunnel identity.
    pub fn start_with_options(
        bind_addr: &str,
        auth_check: impl Fn(Option<&str>) -> bool + Send + Sync + 'static,
        tunnel_identity: Option<Identity>,
    ) -> std::io::Result<Self> {
        let listener = TcpListener::bind(bind_addr)?;
        listener.set_nonblocking(true)?;
        let local_addr = listener.local_addr()?;

        let shutdown = Arc::new(AtomicBool::new(false));
        let broker = Arc::new(Mutex::new(Broker::default()));
        let next_client_id = Arc::new(AtomicU64::new(1));
        let published_count = Arc::new(AtomicU64::new(0));
        let auth_check: AuthCheck = Arc::new(auth_check);
        let tunnel_identity: Option<Arc<Identity>> = tunnel_identity.map(Arc::new);

        let shutdown_clone = shutdown.clone();
        let published_count_for_server = published_count.clone();

        let accept_thread = std::thread::spawn(move || loop {
            if shutdown_clone.load(Ordering::Relaxed) {
                break;
            }
            match listener.accept() {
                Ok((stream, _peer)) => {
                    let broker = broker.clone();
                    let shutdown = shutdown_clone.clone();
                    let next_id = next_client_id.clone();
                    let published_count = published_count.clone();
                    let auth_check = auth_check.clone();
                    let tunnel_identity = tunnel_identity.clone();
                    std::thread::spawn(move || {
                        let id = next_id.fetch_add(1, Ordering::Relaxed);
                        handle_client(
                            id,
                            stream,
                            broker,
                            shutdown,
                            published_count,
                            auth_check,
                            tunnel_identity,
                        );
                    });
                }
                Err(ref e) if e.kind() == ErrorKind::WouldBlock => {
                    std::thread::sleep(Duration::from_millis(5));
                }
                Err(_) => break,
            }
        });

        Ok(Self {
            local_addr,
            shutdown,
            accept_thread: Some(accept_thread),
            published_count: published_count_for_server,
        })
    }

    pub fn local_addr(&self) -> SocketAddr {
        self.local_addr
    }

    pub fn addr_string(&self) -> String {
        self.local_addr.to_string()
    }

    pub fn published_count(&self) -> u64 {
        self.published_count.load(Ordering::Relaxed)
    }
}

impl Drop for MockNatsServer {
    fn drop(&mut self) {
        self.shutdown.store(true, Ordering::Relaxed);
        // Nudge the accept loop past its blocking accept() by connecting
        // once (best-effort; ignore errors since the test may already be
        // tearing down).
        let _ = TcpStream::connect_timeout(&self.local_addr, Duration::from_millis(50));
        if let Some(handle) = self.accept_thread.take() {
            let _ = handle.join();
        }
    }
}

/// A decoded client->server command line/frame.
enum ClientCommand {
    Connect(ConnectInfo),
    Pub {
        subject: String,
        reply_to: Option<String>,
        headers: Vec<(String, String)>,
        payload: Vec<u8>,
    },
    Sub {
        subject: String,
        sid: String,
    },
    Unsub {
        sid: String,
    },
    Ping,
    Pong,
}

/// Buffers raw bytes read from a client socket and yields decoded
/// [`ClientCommand`]s. Intentionally separate from
/// `erand_nats::protocol::Decoder`, which decodes the *server->client*
/// direction only (by design, since production erand-nats code is always a
/// NATS *client*, never a server) — this testkit plays the server role, so
/// it needs the opposite decode direction, kept local to test-support code
/// rather than added to the production codec's public surface.
struct ClientLineBuffer {
    buf: Vec<u8>,
}

impl ClientLineBuffer {
    fn new() -> Self {
        Self { buf: Vec::new() }
    }

    fn feed(&mut self, bytes: &[u8]) {
        self.buf.extend_from_slice(bytes);
    }

    fn next_command(&mut self) -> Result<Option<ClientCommand>, String> {
        let line_end = match find_crlf(&self.buf) {
            Some(pos) => pos,
            None => return Ok(None),
        };
        let control_str = std::str::from_utf8(&self.buf[..line_end])
            .map_err(|e| format!("client line not utf-8: {e}"))?
            .to_string();
        let (op, rest) = split_op(&control_str);
        let op_upper = op.to_ascii_uppercase();

        match op_upper.as_str() {
            "CONNECT" => {
                let info: ConnectInfo =
                    serde_json::from_str(rest.trim()).map_err(|e| format!("CONNECT json: {e}"))?;
                self.consume(line_end + 2);
                Ok(Some(ClientCommand::Connect(info)))
            }
            "PING" => {
                self.consume(line_end + 2);
                Ok(Some(ClientCommand::Ping))
            }
            "PONG" => {
                self.consume(line_end + 2);
                Ok(Some(ClientCommand::Pong))
            }
            "SUB" => {
                let fields: Vec<&str> = rest.split_whitespace().collect();
                if fields.len() != 2 {
                    return Err(format!("malformed SUB: {rest}"));
                }
                self.consume(line_end + 2);
                Ok(Some(ClientCommand::Sub {
                    subject: fields[0].to_string(),
                    sid: fields[1].to_string(),
                }))
            }
            "UNSUB" => {
                let fields: Vec<&str> = rest.split_whitespace().collect();
                if fields.is_empty() {
                    return Err(format!("malformed UNSUB: {rest}"));
                }
                self.consume(line_end + 2);
                Ok(Some(ClientCommand::Unsub {
                    sid: fields[0].to_string(),
                }))
            }
            "PUB" | "HPUB" => self.try_decode_pub(rest, line_end, op_upper == "HPUB"),
            other => Err(format!("unrecognized client operation: {other}")),
        }
    }

    fn try_decode_pub(
        &mut self,
        args: &str,
        line_end: usize,
        has_headers: bool,
    ) -> Result<Option<ClientCommand>, String> {
        let fields: Vec<&str> = args.split_whitespace().collect();

        let (subject, reply_to, header_len, total_len) = if has_headers {
            match fields.len() {
                2 => (
                    fields[0],
                    None,
                    parse_usize(fields[1])?,
                    parse_usize(fields[1])?,
                ),
                3 => (
                    fields[0],
                    None,
                    parse_usize(fields[1])?,
                    parse_usize(fields[2])?,
                ),
                4 => (
                    fields[0],
                    Some(fields[1]),
                    parse_usize(fields[2])?,
                    parse_usize(fields[3])?,
                ),
                _ => return Err(format!("malformed HPUB args: {args}")),
            }
        } else {
            match fields.len() {
                2 => (fields[0], None, 0usize, parse_usize(fields[1])?),
                3 => (fields[0], Some(fields[1]), 0usize, parse_usize(fields[2])?),
                _ => return Err(format!("malformed PUB args: {args}")),
            }
        };

        let payload_start = line_end + 2;
        let payload_end = payload_start + total_len;
        if self.buf.len() < payload_end + 2 {
            return Ok(None);
        }

        let full = &self.buf[payload_start..payload_end];
        let (headers, payload) = if has_headers {
            let hdr_bytes = &full[..header_len];
            let body = &full[header_len..];
            (decode_header_block(hdr_bytes)?, body.to_vec())
        } else {
            (Vec::new(), full.to_vec())
        };

        let cmd = ClientCommand::Pub {
            subject: subject.to_string(),
            reply_to: reply_to.map(|s| s.to_string()),
            headers,
            payload,
        };
        self.consume(payload_end + 2);
        Ok(Some(cmd))
    }

    fn consume(&mut self, n: usize) {
        self.buf.drain(..n);
    }
}

fn decode_header_block(block: &[u8]) -> Result<Vec<(String, String)>, String> {
    let text = std::str::from_utf8(block).map_err(|e| format!("header block not utf-8: {e}"))?;
    let mut lines = text.split("\r\n");
    let _status = lines.next(); // "NATS/1.0"
    let mut headers = Vec::new();
    for line in lines {
        if line.is_empty() {
            continue;
        }
        if let Some((k, v)) = line.split_once(':') {
            headers.push((k.trim().to_string(), v.trim().to_string()));
        }
    }
    Ok(headers)
}

fn parse_usize(s: &str) -> Result<usize, String> {
    s.parse::<usize>()
        .map_err(|e| format!("expected integer, got '{s}': {e}"))
}

fn find_crlf(buf: &[u8]) -> Option<usize> {
    buf.windows(2).position(|w| w == b"\r\n")
}

fn split_op(line: &str) -> (&str, &str) {
    match line.find(char::is_whitespace) {
        Some(idx) => (&line[..idx], line[idx..].trim_start()),
        None => (line, ""),
    }
}

/// Formats a server->client `MSG` (or `HMSG` if headers are present) frame.
fn format_msg_frame(
    subject: &str,
    sid: &str,
    reply_to: Option<&str>,
    headers: &[(String, String)],
    payload: &[u8],
) -> Vec<u8> {
    if headers.is_empty() {
        let mut out = Vec::new();
        out.extend_from_slice(b"MSG ");
        out.extend_from_slice(subject.as_bytes());
        out.push(b' ');
        out.extend_from_slice(sid.as_bytes());
        out.push(b' ');
        if let Some(r) = reply_to {
            out.extend_from_slice(r.as_bytes());
            out.push(b' ');
        }
        out.extend_from_slice(payload.len().to_string().as_bytes());
        out.extend_from_slice(b"\r\n");
        out.extend_from_slice(payload);
        out.extend_from_slice(b"\r\n");
        out
    } else {
        let mut header_block = Vec::new();
        header_block.extend_from_slice(b"NATS/1.0\r\n");
        for (k, v) in headers {
            header_block.extend_from_slice(k.as_bytes());
            header_block.extend_from_slice(b": ");
            header_block.extend_from_slice(v.as_bytes());
            header_block.extend_from_slice(b"\r\n");
        }
        header_block.extend_from_slice(b"\r\n");
        let total_len = header_block.len() + payload.len();

        let mut out = Vec::new();
        out.extend_from_slice(b"HMSG ");
        out.extend_from_slice(subject.as_bytes());
        out.push(b' ');
        out.extend_from_slice(sid.as_bytes());
        out.push(b' ');
        if let Some(r) = reply_to {
            out.extend_from_slice(r.as_bytes());
            out.push(b' ');
        }
        out.extend_from_slice(header_block.len().to_string().as_bytes());
        out.push(b' ');
        out.extend_from_slice(total_len.to_string().as_bytes());
        out.extend_from_slice(b"\r\n");
        out.extend_from_slice(&header_block);
        out.extend_from_slice(payload);
        out.extend_from_slice(b"\r\n");
        out
    }
}

/// Blocking-with-retries read of the fixed-size `VST2` static tunnel bootstrap frame (`1111` bytes)
/// that a client sends as the very first bytes on a tunnel-required connection.
fn read_tunnel_bootstrap_frame(
    read_stream: &mut TcpStream,
    shutdown: &AtomicBool,
) -> Result<[u8; STATIC_BOOTSTRAP_LEN], String> {
    let mut out = [0u8; STATIC_BOOTSTRAP_LEN];
    let mut filled = 0usize;
    let deadline = std::time::Instant::now() + Duration::from_secs(30);
    loop {
        if shutdown.load(Ordering::Relaxed) {
            return Err("server shutting down".to_string());
        }
        if std::time::Instant::now() >= deadline {
            return Err("timed out waiting for VST2 tunnel bootstrap frame".to_string());
        }
        match read_stream.read(&mut out[filled..]) {
            Ok(0) => {
                return Err("connection closed before VST2 tunnel bootstrap frame".to_string());
            }
            Ok(n) => {
                filled += n;
                if filled == STATIC_BOOTSTRAP_LEN {
                    return Ok(out);
                }
            }
            Err(ref e) if e.kind() == ErrorKind::WouldBlock || e.kind() == ErrorKind::TimedOut => {
                std::thread::sleep(Duration::from_millis(10));
            }
            Err(e) => return Err(e.to_string()),
        }
    }
}

/// Establishes the unified `VST2` PQC AEAD tunnel (server/responder side) if
/// `tunnel_identity` is configured.
fn establish_tunnel_if_required(
    read_stream: &mut TcpStream,
    shutdown: &AtomicBool,
    tunnel_identity: &Option<Arc<Identity>>,
) -> Result<Option<Tunnel>, String> {
    let identity = match tunnel_identity {
        Some(identity) => identity,
        None => return Ok(None),
    };

    let bootstrap = read_tunnel_bootstrap_frame(read_stream, shutdown)?;
    let session = identity
        .accept_static_tunnel_bootstrap(&bootstrap, TunnelLimits::default())
        .map_err(|e| e.to_string())?;
    Ok(Some(session))
}

fn handle_client(
    id: u64,
    stream: TcpStream,
    broker: Arc<Mutex<Broker>>,
    shutdown: Arc<AtomicBool>,
    published_count: Arc<AtomicU64>,
    auth_check: AuthCheck,
    tunnel_identity: Option<Arc<Identity>>,
) {
    let _ = stream.set_nodelay(true);
    let mut write_stream = match stream.try_clone() {
        Ok(s) => s,
        Err(_) => return,
    };
    let mut read_stream = stream;
    let _ = read_stream.set_read_timeout(Some(Duration::from_millis(50)));

    let tunnel: Option<Arc<Mutex<Tunnel>>> =
        match establish_tunnel_if_required(&mut read_stream, &shutdown, &tunnel_identity) {
            Ok(Some(t)) => Some(Arc::new(Mutex::new(t))),
            Ok(None) => None,
            Err(e) => {
                eprintln!("erand-nats-testkit: tunnel bootstrap failed for client {id}: {e}");
                return;
            }
        };

    let (tx, rx) = channel::<Vec<u8>>();

    let writer_shutdown = shutdown.clone();
    let writer_tunnel = tunnel.clone();
    let writer_thread = std::thread::spawn(move || {
        while !writer_shutdown.load(Ordering::Relaxed) {
            match rx.recv_timeout(Duration::from_millis(100)) {
                Ok(bytes) => {
                    let out = match writer_tunnel.as_ref() {
                        Some(t) => {
                            let record = {
                                let mut tun = t.lock().unwrap_or_else(|e| e.into_inner());
                                tun.seal_record(&bytes)
                            };
                            match record {
                                Ok(record) => record,
                                Err(_e) => break,
                            }
                        }
                        None => bytes,
                    };
                    if write_stream.write_all(&out).is_err() {
                        break;
                    }
                }
                Err(RecvTimeoutError::Timeout) => continue,
                Err(RecvTimeoutError::Disconnected) => break,
            }
        }
    });

    let info = ServerInfo {
        server_id: format!("mock-{id}"),
        server_name: "erand-nats-testkit".to_string(),
        version: "0.1.0-mock".to_string(),
        proto: 1,
        max_payload: 1_048_576,
        client_id: id,
        auth_required: true,
        tls_required: false,
        headers: true,
        connect_urls: Vec::new(),
        nonce: None,
    };
    if let Ok(json) = serde_json::to_string(&info) {
        let _ = tx.send(format!("INFO {json}\r\n").into_bytes());
    }

    {
        let mut b = broker.lock().unwrap();
        b.clients.insert(
            id,
            ClientHandle {
                sender: tx.clone(),
                subs: HashMap::new(),
            },
        );
    }

    let mut lines = ClientLineBuffer::new();
    let mut frame_reader = FrameReader::new();
    let mut buf = [0u8; 4096];
    let mut authorized = false;

    'outer: while !shutdown.load(Ordering::Relaxed) {
        match read_stream.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => match tunnel.as_ref() {
                Some(t) => {
                    frame_reader.feed(&buf[..n]);
                    while let Some(body) = frame_reader.next_frame() {
                        let mut tun = t.lock().unwrap_or_else(|e| e.into_inner());
                        match tun.open_record_body(&body) {
                            Ok(plain) => lines.feed(&plain),
                            Err(_e) => { /* drop corrupt/tampered frame */ }
                        }
                    }
                }
                None => lines.feed(&buf[..n]),
            },
            Err(ref e) if e.kind() == ErrorKind::WouldBlock || e.kind() == ErrorKind::TimedOut => {
                continue;
            }
            Err(_) => break,
        }

        loop {
            match lines.next_command() {
                Ok(Some(cmd)) => match cmd {
                    ClientCommand::Connect(info) => {
                        if auth_check(info.auth_token.as_deref()) {
                            authorized = true;
                            if info.verbose {
                                let _ = tx.send(b"+OK\r\n".to_vec());
                            }
                        } else {
                            let _ = tx.send(b"-ERR 'Authorization Violation'\r\n".to_vec());
                            break 'outer;
                        }
                    }
                    ClientCommand::Ping => {
                        let _ = tx.send(b"PONG\r\n".to_vec());
                    }
                    ClientCommand::Pong => {}
                    ClientCommand::Sub { subject, sid } => {
                        if !authorized {
                            let _ = tx.send(b"-ERR 'Authorization Violation'\r\n".to_vec());
                            break 'outer;
                        }
                        let mut b = broker.lock().unwrap();
                        if let Some(client) = b.clients.get_mut(&id) {
                            client.subs.insert(sid, subject);
                        }
                    }
                    ClientCommand::Unsub { sid } => {
                        let mut b = broker.lock().unwrap();
                        if let Some(client) = b.clients.get_mut(&id) {
                            client.subs.remove(&sid);
                        }
                    }
                    ClientCommand::Pub {
                        subject,
                        reply_to,
                        headers,
                        payload,
                    } => {
                        if !authorized {
                            let _ = tx.send(b"-ERR 'Authorization Violation'\r\n".to_vec());
                            break 'outer;
                        }
                        published_count.fetch_add(1, Ordering::Relaxed);
                        let b = broker.lock().unwrap();
                        for client in b.clients.values() {
                            for (sid, pattern) in &client.subs {
                                if subject_matches(pattern, &subject) {
                                    let frame = format_msg_frame(
                                        &subject,
                                        sid,
                                        reply_to.as_deref(),
                                        &headers,
                                        &payload,
                                    );
                                    let _ = client.sender.send(frame);
                                }
                            }
                        }
                    }
                },
                Ok(None) => break,
                Err(_) => break 'outer,
            }
        }
    }

    {
        let mut b = broker.lock().unwrap();
        b.clients.remove(&id);
    }
    drop(tx);
    let _ = writer_thread.join();
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{BufRead, BufReader};

    #[test]
    fn accepts_connection_and_sends_info() {
        let server = MockNatsServer::start("127.0.0.1:0").unwrap();
        let stream = TcpStream::connect(server.local_addr()).unwrap();
        let mut reader = BufReader::new(stream);
        let mut line = String::new();
        reader.read_line(&mut line).unwrap();
        assert!(line.starts_with("INFO {"));
    }

    #[test]
    fn pub_sub_roundtrip_between_two_clients() {
        let server = MockNatsServer::start("127.0.0.1:0").unwrap();

        // Subscriber
        let sub_stream = TcpStream::connect(server.local_addr()).unwrap();
        let mut sub_reader = BufReader::new(sub_stream.try_clone().unwrap());
        let mut sub_writer = sub_stream;
        let mut line = String::new();
        sub_reader.read_line(&mut line).unwrap(); // INFO

        sub_writer
            .write_all(b"CONNECT {\"verbose\":false,\"pedantic\":false,\"tls_required\":false,\"lang\":\"test\",\"version\":\"0\",\"protocol\":1,\"headers\":true}\r\n")
            .unwrap();
        sub_writer
            .write_all(b"SUB erend.test.0.gossip.tx 1\r\n")
            .unwrap();

        // Publisher
        let pub_stream = TcpStream::connect(server.local_addr()).unwrap();
        let mut pub_reader = BufReader::new(pub_stream.try_clone().unwrap());
        let mut pub_writer = pub_stream;
        let mut pline = String::new();
        pub_reader.read_line(&mut pline).unwrap(); // INFO

        pub_writer
            .write_all(b"CONNECT {\"verbose\":false,\"pedantic\":false,\"tls_required\":false,\"lang\":\"test\",\"version\":\"0\",\"protocol\":1,\"headers\":true}\r\n")
            .unwrap();
        pub_writer
            .write_all(b"PUB erend.test.0.gossip.tx 5\r\nhello\r\n")
            .unwrap();

        // Read the MSG frame on the subscriber side.
        let mut msg_line = String::new();
        sub_reader.read_line(&mut msg_line).unwrap();
        assert!(msg_line.starts_with("MSG erend.test.0.gossip.tx 1 5"));
        let mut payload_line = String::new();
        sub_reader.read_line(&mut payload_line).unwrap();
        assert_eq!(payload_line.trim_end(), "hello");

        assert_eq!(server.published_count(), 1);
    }

    #[test]
    fn rejects_connection_when_auth_check_fails() {
        let server =
            MockNatsServer::start_with_auth_check("127.0.0.1:0", |token| token == Some("good"))
                .unwrap();
        let stream = TcpStream::connect(server.local_addr()).unwrap();
        let mut reader = BufReader::new(stream.try_clone().unwrap());
        let mut writer = stream;
        let mut line = String::new();
        reader.read_line(&mut line).unwrap(); // INFO

        writer
            .write_all(b"CONNECT {\"verbose\":false,\"pedantic\":false,\"tls_required\":false,\"auth_token\":\"bad\",\"lang\":\"test\",\"version\":\"0\",\"protocol\":1,\"headers\":true}\r\n")
            .unwrap();

        let mut err_line = String::new();
        reader.read_line(&mut err_line).unwrap();
        assert!(err_line.starts_with("-ERR"));
    }

    /// End-to-end proof that `start_with_tunnel` actually wraps 100% of
    /// the NATS wire byte stream: a native client performs the same
    /// KEM-encapsulate-then-bootstrap-frame dance the real `erand-nats`
    /// WASM component performs in `transport.rs`, then confirms (a) the
    /// raw bytes read directly off the socket never contain the plaintext
    /// `INFO`/`PONG` tokens, and (b) after opening each sealed frame, a
    /// normal INFO/CONNECT/PING/PONG round trip is recoverable.
    #[test]
    fn tunnel_bootstrap_encrypts_wire_bytes_end_to_end() {
        let sentinel = Identity::generate("sentinel-epoch").unwrap();
        let sentinel_kem_pk_bytes = sentinel.kem_public_key().bytes;

        let server = MockNatsServer::start_with_tunnel("127.0.0.1:0", sentinel).unwrap();

        let (bootstrap, mut tunnel) = erand_nats::tunnel::client_connect_bootstrap(
            &sentinel_kem_pk_bytes,
            None,
            TunnelLimits::default(),
        )
        .unwrap();

        let mut stream = TcpStream::connect(server.local_addr()).unwrap();
        stream
            .set_read_timeout(Some(Duration::from_millis(200)))
            .unwrap();

        // Unified VST2 bootstrap frame (1111 bytes).
        stream.write_all(&bootstrap).unwrap();

        // Read raw bytes off the wire and confirm no plaintext NATS
        // tokens are visible before we ever open a frame.
        let mut reader = FrameReader::new();
        let mut raw_buf = [0u8; 4096];
        let mut got_info = false;
        let mut raw_seen = Vec::new();
        for _ in 0..50 {
            match stream.read(&mut raw_buf) {
                Ok(0) => break,
                Ok(n) => {
                    raw_seen.extend_from_slice(&raw_buf[..n]);
                    reader.feed(&raw_buf[..n]);
                    while let Some(body) = reader.next_frame() {
                        let plain = tunnel
                            .open_record_body(&body)
                            .expect("frame should decrypt");
                        if plain.starts_with(b"INFO") {
                            got_info = true;
                        }
                    }
                }
                Err(ref e)
                    if e.kind() == ErrorKind::WouldBlock || e.kind() == ErrorKind::TimedOut =>
                {
                    if got_info {
                        break;
                    }
                    continue;
                }
                Err(e) => panic!("read error: {e}"),
            }
        }
        assert!(got_info, "should have received an opened INFO frame");
        assert!(
            !raw_seen.windows(4).any(|w| w == b"INFO"),
            "raw wire bytes must never contain the plaintext INFO token once tunneled"
        );

        // Send CONNECT + PING through the tunnel, expect PONG back.
        let connect = ConnectInfo::with_auth_token("dGVzdA".to_string());
        let connect_bytes = format!("CONNECT {}\r\n", serde_json::to_string(&connect).unwrap());
        let sealed = tunnel.seal_record(connect_bytes.as_bytes()).unwrap();
        stream.write_all(&sealed).unwrap();

        let sealed_ping = tunnel.seal_record(b"PING\r\n").unwrap();
        stream.write_all(&sealed_ping).unwrap();

        let mut got_pong = false;
        let mut raw_buf2 = [0u8; 4096];
        for _ in 0..50 {
            match stream.read(&mut raw_buf2) {
                Ok(0) => break,
                Ok(n) => {
                    raw_seen.extend_from_slice(&raw_buf2[..n]);
                    reader.feed(&raw_buf2[..n]);
                    while let Some(body) = reader.next_frame() {
                        let plain = tunnel
                            .open_record_body(&body)
                            .expect("frame should decrypt");
                        if plain.starts_with(b"PONG") {
                            got_pong = true;
                        }
                    }
                }
                Err(ref e)
                    if e.kind() == ErrorKind::WouldBlock || e.kind() == ErrorKind::TimedOut =>
                {
                    if got_pong {
                        break;
                    }
                    continue;
                }
                Err(e) => panic!("read error: {e}"),
            }
        }
        assert!(
            got_pong,
            "should have received an opened PONG frame in response to PING"
        );
        assert!(
            !raw_seen.windows(4).any(|w| w == b"PONG"),
            "raw wire bytes must never contain the plaintext PONG token once tunneled"
        );
    }
}
