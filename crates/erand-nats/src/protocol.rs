//! A minimal, dependency-light codec for the subset of the NATS text
//! protocol required by the erand-nats runtime.
//!
//! This exists so that the `erand-nats` WASM component can speak NATS
//! directly over `wasi:sockets/tcp` without
//! depending on `async-nats`/`tokio`, which do not compile cleanly to
//! `wasm32-wasip2` (architecture doc §12 Q3/Q8, security doc Open Risk #3).
//!
//! Reference: <https://docs.nats.io/reference/reference-protocols/nats-protocol>
//!
//! Supported operations (client -> server): `CONNECT`, `PUB`, `HPUB`, `SUB`,
//! `UNSUB`, `PING`, `PONG`.
//!
//! Supported operations (server -> client): `INFO`, `MSG`, `HMSG`, `PING`,
//! `PONG`, `+OK`, `-ERR`.
//!
//! JetStream/KV (`$JS.API.*` request/reply subjects) are carried as ordinary
//! `PUB`/`SUB` traffic at this layer — no protocol-level JetStream framing
//! exists in NATS itself, so no additional codec support is required here;
//! see `crates/erand-nats/src/transport.rs` for the (currently stubbed)
//! higher-level API surface.

use crate::error::{CoreError, CoreResult};

/// Maximum control-line length accepted, mirroring the NATS server default
/// (`max_control_line`, default 4096) to bound parser memory use against a
/// malicious/broken peer.
pub const MAX_CONTROL_LINE: usize = 4096;

/// A single server->client protocol event, as decoded by [`Decoder`].
#[derive(Debug, Clone, PartialEq)]
pub enum ServerEvent {
    /// `INFO {json}` — server greeting / cluster info update.
    Info(ServerInfo),
    /// `MSG <subject> <sid> [reply-to] <#bytes>\r\n<payload>\r\n`
    Msg(NatsMessage),
    /// `PING\r\n` — server heartbeat; client must reply with `PONG`.
    Ping,
    /// `PONG\r\n` — server's reply to a client-initiated `PING`.
    Pong,
    /// `+OK\r\n` — acknowledges a successful client protocol command
    /// (only sent when `verbose` was negotiated in `CONNECT`).
    Ok,
    /// `-ERR '<message>'\r\n` — protocol-level error from the server.
    Err(String),
}

/// Decoded `INFO` payload fields relevant to this client (subset of the
/// full NATS `INFO` JSON object — unknown fields are ignored, not rejected,
/// for forward compatibility with newer `nats-server` versions).
#[derive(Debug, Clone, PartialEq, Default, serde::Serialize, serde::Deserialize)]
pub struct ServerInfo {
    #[serde(default)]
    pub server_id: String,
    #[serde(default)]
    pub server_name: String,
    #[serde(default)]
    pub version: String,
    #[serde(default)]
    pub proto: i32,
    #[serde(default)]
    pub max_payload: i64,
    #[serde(default)]
    pub client_id: u64,
    #[serde(default)]
    pub auth_required: bool,
    #[serde(default)]
    pub tls_required: bool,
    #[serde(default)]
    pub headers: bool,
    #[serde(default)]
    pub connect_urls: Vec<String>,
    #[serde(default)]
    pub nonce: Option<String>,
}

/// A message delivered by the server on a subscription (`MSG`/`HMSG`).
#[derive(Debug, Clone, PartialEq)]
pub struct NatsMessage {
    pub subject: String,
    pub sid: String,
    pub reply_to: Option<String>,
    pub headers: Vec<(String, String)>,
    pub payload: Vec<u8>,
}

/// Fields sent in the client `CONNECT` message.
///
/// `auth_token` carries the bincode-encoded `ErendNatsCredential` bytes,
/// **hex-encoded** as a JSON string — never an NKey seed or JWT, per the
/// PQC-first mandate.
///
/// The architecture doc says base64url here. The implementation has always
/// used hex (see `erand-nats`'s `transport.rs`), and this doc comment used
/// to claim base64url while the code did not, which is the worse of the two
/// errors. Hex costs roughly a third more bytes per `CONNECT` than base64url
/// on a multi-kilobyte ML-DSA-65 credential; switching is a wire change and
/// is deliberately not bundled into a documentation fix.
#[derive(Debug, Clone, Default, serde::Serialize, serde::Deserialize)]
pub struct ConnectInfo {
    pub verbose: bool,
    pub pedantic: bool,
    pub tls_required: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub auth_token: Option<String>,
    pub lang: String,
    pub version: String,
    pub protocol: i32,
    pub headers: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sig: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub nkey: Option<String>,
}

impl ConnectInfo {
    /// A `CONNECT` payload with just an `auth_token`, headers enabled, and
    /// `verbose=false` (erand-nats never uses verbose mode — it inspects
    /// `+OK`/`-ERR` only opportunistically, never blocks awaiting one after
    /// every command, which would be a needless round trip per §6.4's
    /// DoS-avoidance spirit).
    pub fn with_auth_token(auth_token_b64: String) -> Self {
        Self {
            verbose: false,
            pedantic: false,
            tls_required: false,
            auth_token: Some(auth_token_b64),
            lang: "rust-erand-nats".to_string(),
            version: env!("CARGO_PKG_VERSION").to_string(),
            protocol: 1,
            headers: true,
            name: Some("erand-nats".to_string()),
            sig: None,
            nkey: None,
        }
    }
}

/// Encodes client->server protocol lines.
pub struct Encoder;

impl Encoder {
    /// `CONNECT {json}\r\n`
    pub fn connect(info: &ConnectInfo) -> CoreResult<Vec<u8>> {
        let json =
            serde_json::to_string(info).map_err(|e| CoreError::ProtocolJson(e.to_string()))?;
        Ok(format!("CONNECT {json}\r\n").into_bytes())
    }

    /// `PUB <subject> [reply-to] <#bytes>\r\n<payload>\r\n`
    ///
    /// If `headers` is non-empty, emits `HPUB` with an inline NATS header
    /// block instead (per the `Nats-Msg-Id` JetStream-dedup header usage in
    /// architecture doc §5.4).
    pub fn publish(
        subject: &str,
        reply_to: Option<&str>,
        headers: &[(String, String)],
        payload: &[u8],
    ) -> CoreResult<Vec<u8>> {
        validate_subject_for_publish(subject)?;
        if headers.is_empty() {
            let mut out = Vec::with_capacity(subject.len() + payload.len() + 32);
            out.extend_from_slice(b"PUB ");
            out.extend_from_slice(subject.as_bytes());
            out.push(b' ');
            if let Some(reply) = reply_to {
                out.extend_from_slice(reply.as_bytes());
                out.push(b' ');
            }
            out.extend_from_slice(payload.len().to_string().as_bytes());
            out.extend_from_slice(b"\r\n");
            out.extend_from_slice(payload);
            out.extend_from_slice(b"\r\n");
            Ok(out)
        } else {
            let header_block = encode_header_block(headers);
            let total_len = header_block.len() + payload.len();
            let mut out = Vec::with_capacity(subject.len() + total_len + 48);
            out.extend_from_slice(b"HPUB ");
            out.extend_from_slice(subject.as_bytes());
            out.push(b' ');
            if let Some(reply) = reply_to {
                out.extend_from_slice(reply.as_bytes());
                out.push(b' ');
            }
            out.extend_from_slice(header_block.len().to_string().as_bytes());
            out.push(b' ');
            out.extend_from_slice(total_len.to_string().as_bytes());
            out.extend_from_slice(b"\r\n");
            out.extend_from_slice(&header_block);
            out.extend_from_slice(payload);
            out.extend_from_slice(b"\r\n");
            Ok(out)
        }
    }

    /// `SUB <subject> <sid>\r\n`
    pub fn subscribe(subject: &str, sid: &str) -> CoreResult<Vec<u8>> {
        validate_subject_for_subscribe(subject)?;
        Ok(format!("SUB {subject} {sid}\r\n").into_bytes())
    }

    /// `UNSUB <sid>\r\n`
    pub fn unsubscribe(sid: &str) -> Vec<u8> {
        format!("UNSUB {sid}\r\n").into_bytes()
    }

    /// `PING\r\n`
    pub fn ping() -> &'static [u8] {
        b"PING\r\n"
    }

    /// `PONG\r\n`
    pub fn pong() -> &'static [u8] {
        b"PONG\r\n"
    }
}

/// Encodes a NATS inline header block: `NATS/1.0\r\n<k>: <v>\r\n...\r\n\r\n`.
fn encode_header_block(headers: &[(String, String)]) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(b"NATS/1.0\r\n");
    for (k, v) in headers {
        out.extend_from_slice(k.as_bytes());
        out.extend_from_slice(b": ");
        out.extend_from_slice(v.as_bytes());
        out.extend_from_slice(b"\r\n");
    }
    out.extend_from_slice(b"\r\n");
    out
}

fn decode_header_block(block: &[u8]) -> CoreResult<Vec<(String, String)>> {
    let text = core::str::from_utf8(block)
        .map_err(|e| CoreError::Protocol(format!("header block not utf-8: {e}")))?;
    let mut lines = text.split("\r\n");
    let status_line = lines
        .next()
        .ok_or_else(|| CoreError::Protocol("empty header block".into()))?;
    if !status_line.starts_with("NATS/1.0") {
        return Err(CoreError::Protocol(format!(
            "unexpected header status line: {status_line}"
        )));
    }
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

/// Subjects used for publishing must not contain wildcards.
fn validate_subject_for_publish(subject: &str) -> CoreResult<()> {
    if subject.is_empty() {
        return Err(CoreError::InvalidInput("empty subject".into()));
    }
    if subject.contains('*') || subject.contains('>') {
        return Err(CoreError::InvalidInput(format!(
            "publish subject must not contain wildcards: {subject}"
        )));
    }
    if subject.contains(' ') || subject.contains('\r') || subject.contains('\n') {
        return Err(CoreError::InvalidInput(
            "subject must not contain whitespace/control characters".into(),
        ));
    }
    Ok(())
}

/// Subscribe subjects may contain `*`/`>` wildcards but still no whitespace.
fn validate_subject_for_subscribe(subject: &str) -> CoreResult<()> {
    if subject.is_empty() {
        return Err(CoreError::InvalidInput("empty subject".into()));
    }
    if subject.contains(' ') || subject.contains('\r') || subject.contains('\n') {
        return Err(CoreError::InvalidInput(
            "subject must not contain whitespace/control characters".into(),
        ));
    }
    Ok(())
}

/// Incremental decoder for the server->client protocol stream.
///
/// Callers append newly-read bytes via [`Decoder::feed`], then repeatedly
/// call [`Decoder::next_event`] until it returns `Ok(None)` (meaning "need
/// more bytes"). This shape matches a byte-stream socket read loop without
/// requiring the decoder to own the socket itself, keeping this module free
/// of any I/O dependency (native and `wasm32-wasip2` both use it identically
/// — only the byte source differs).
#[derive(Debug, Default)]
pub struct Decoder {
    buf: Vec<u8>,
}

impl Decoder {
    pub fn new() -> Self {
        Self { buf: Vec::new() }
    }

    /// Append freshly-read bytes to the internal buffer.
    pub fn feed(&mut self, bytes: &[u8]) {
        self.buf.extend_from_slice(bytes);
    }

    /// How many bytes are currently buffered and unparsed.
    pub fn buffered_len(&self) -> usize {
        self.buf.len()
    }

    /// Attempt to decode the next complete event from the buffer.
    ///
    /// Returns `Ok(None)` if the buffer does not yet contain a complete
    /// frame (the caller should read more bytes and call `feed` again).
    pub fn next_event(&mut self) -> CoreResult<Option<ServerEvent>> {
        // Find the first CRLF that terminates the control line.
        let line_end = match find_crlf(&self.buf) {
            Some(pos) => pos,
            None => {
                if self.buf.len() > MAX_CONTROL_LINE {
                    return Err(CoreError::Protocol(format!(
                        "control line exceeds {MAX_CONTROL_LINE} bytes without CRLF"
                    )));
                }
                return Ok(None);
            }
        };

        let control_line = &self.buf[..line_end];
        let control_str = core::str::from_utf8(control_line)
            .map_err(|e| CoreError::Protocol(format!("control line not utf-8: {e}")))?
            .to_string();

        let (op, rest) = split_op(&control_str);

        match op {
            "INFO" => {
                let info: ServerInfo = serde_json::from_str(rest.trim())
                    .map_err(|e| CoreError::ProtocolJson(format!("INFO: {e}")))?;
                self.consume(line_end + 2);
                Ok(Some(ServerEvent::Info(info)))
            }
            "PING" => {
                self.consume(line_end + 2);
                Ok(Some(ServerEvent::Ping))
            }
            "PONG" => {
                self.consume(line_end + 2);
                Ok(Some(ServerEvent::Pong))
            }
            "+OK" => {
                self.consume(line_end + 2);
                Ok(Some(ServerEvent::Ok))
            }
            "-ERR" => {
                let msg = rest.trim().trim_matches('\'').to_string();
                self.consume(line_end + 2);
                Ok(Some(ServerEvent::Err(msg)))
            }
            "MSG" => self.try_decode_msg(rest, line_end, false),
            "HMSG" => self.try_decode_msg(rest, line_end, true),
            other => Err(CoreError::Protocol(format!(
                "unrecognized server operation: {other}"
            ))),
        }
    }

    fn try_decode_msg(
        &mut self,
        args: &str,
        line_end: usize,
        has_headers: bool,
    ) -> CoreResult<Option<ServerEvent>> {
        let fields: Vec<&str> = args.split_whitespace().collect();

        // MSG <subject> <sid> [reply-to] <#bytes>
        // HMSG <subject> <sid> [reply-to] <#header-bytes> <#total-bytes>
        let (subject, sid, reply_to, header_len, total_len) = if has_headers {
            match fields.len() {
                4 => (
                    fields[0],
                    fields[1],
                    None,
                    parse_usize(fields[2])?,
                    parse_usize(fields[3])?,
                ),
                5 => (
                    fields[0],
                    fields[1],
                    Some(fields[2]),
                    parse_usize(fields[3])?,
                    parse_usize(fields[4])?,
                ),
                _ => {
                    return Err(CoreError::Protocol(format!(
                        "malformed HMSG arguments: {args}"
                    )));
                }
            }
        } else {
            match fields.len() {
                3 => (fields[0], fields[1], None, 0usize, parse_usize(fields[2])?),
                4 => (
                    fields[0],
                    fields[1],
                    Some(fields[2]),
                    0usize,
                    parse_usize(fields[3])?,
                ),
                _ => {
                    return Err(CoreError::Protocol(format!(
                        "malformed MSG arguments: {args}"
                    )));
                }
            }
        };

        let payload_start = line_end + 2;
        let payload_end = payload_start + total_len;
        // Need the full payload plus trailing CRLF buffered.
        if self.buf.len() < payload_end + 2 {
            return Ok(None);
        }

        let full_payload = &self.buf[payload_start..payload_end];
        let (headers, body) = if has_headers {
            let hdr_bytes = &full_payload[..header_len];
            let body_bytes = &full_payload[header_len..];
            (decode_header_block(hdr_bytes)?, body_bytes.to_vec())
        } else {
            (Vec::new(), full_payload.to_vec())
        };

        let msg = NatsMessage {
            subject: subject.to_string(),
            sid: sid.to_string(),
            reply_to: reply_to.map(|s| s.to_string()),
            headers,
            payload: body,
        };

        self.consume(payload_end + 2);
        Ok(Some(ServerEvent::Msg(msg)))
    }

    fn consume(&mut self, n: usize) {
        self.buf.drain(..n);
    }
}

fn parse_usize(s: &str) -> CoreResult<usize> {
    s.parse::<usize>()
        .map_err(|e| CoreError::Protocol(format!("expected integer, got '{s}': {e}")))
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decode_info() {
        let mut dec = Decoder::new();
        dec.feed(b"INFO {\"server_id\":\"abc\",\"proto\":1,\"max_payload\":1048576,\"client_id\":7,\"auth_required\":true,\"headers\":true}\r\n");
        let ev = dec.next_event().unwrap().unwrap();
        match ev {
            ServerEvent::Info(info) => {
                assert_eq!(info.server_id, "abc");
                assert_eq!(info.proto, 1);
                assert!(info.auth_required);
                assert!(info.headers);
            }
            other => panic!("unexpected event: {other:?}"),
        }
        assert_eq!(dec.buffered_len(), 0);
    }

    #[test]
    fn decode_ping_pong_ok_err() {
        let mut dec = Decoder::new();
        dec.feed(b"PING\r\nPONG\r\n+OK\r\n-ERR 'Authorization Violation'\r\n");
        assert_eq!(dec.next_event().unwrap(), Some(ServerEvent::Ping));
        assert_eq!(dec.next_event().unwrap(), Some(ServerEvent::Pong));
        assert_eq!(dec.next_event().unwrap(), Some(ServerEvent::Ok));
        assert_eq!(
            dec.next_event().unwrap(),
            Some(ServerEvent::Err("Authorization Violation".to_string()))
        );
        assert_eq!(dec.next_event().unwrap(), None);
    }

    #[test]
    fn decode_msg_no_reply() {
        let mut dec = Decoder::new();
        dec.feed(b"MSG erend.testnet.0.gossip.tx 9 5\r\nhello\r\n");
        let ev = dec.next_event().unwrap().unwrap();
        match ev {
            ServerEvent::Msg(m) => {
                assert_eq!(m.subject, "erend.testnet.0.gossip.tx");
                assert_eq!(m.sid, "9");
                assert_eq!(m.reply_to, None);
                assert_eq!(m.payload, b"hello");
                assert!(m.headers.is_empty());
            }
            other => panic!("unexpected: {other:?}"),
        }
    }

    #[test]
    fn decode_msg_with_reply() {
        let mut dec = Decoder::new();
        dec.feed(b"MSG erend.testnet.0.gossip.tx 9 _INBOX.abc 5\r\nhello\r\n");
        let ev = dec.next_event().unwrap().unwrap();
        match ev {
            ServerEvent::Msg(m) => {
                assert_eq!(m.reply_to, Some("_INBOX.abc".to_string()));
                assert_eq!(m.payload, b"hello");
            }
            other => panic!("unexpected: {other:?}"),
        }
    }

    #[test]
    fn decode_hmsg_with_headers() {
        let mut dec = Decoder::new();
        let header_block = b"NATS/1.0\r\nNats-Msg-Id: deadbeef\r\n\r\n";
        let payload = b"hello";
        let total = header_block.len() + payload.len();
        let line = format!(
            "HMSG erend.testnet.0.gossip.block-proposal 3 {} {}\r\n",
            header_block.len(),
            total
        );
        dec.feed(line.as_bytes());
        dec.feed(header_block);
        dec.feed(payload);
        dec.feed(b"\r\n");
        let ev = dec.next_event().unwrap().unwrap();
        match ev {
            ServerEvent::Msg(m) => {
                assert_eq!(m.payload, b"hello");
                assert_eq!(
                    m.headers,
                    vec![("Nats-Msg-Id".to_string(), "deadbeef".to_string())]
                );
            }
            other => panic!("unexpected: {other:?}"),
        }
    }

    #[test]
    fn incremental_feed_msg_across_chunks() {
        let mut dec = Decoder::new();
        dec.feed(b"MSG subj 1 5");
        assert_eq!(dec.next_event().unwrap(), None);
        dec.feed(b"\r\nhel");
        assert_eq!(dec.next_event().unwrap(), None);
        dec.feed(b"lo\r\n");
        let ev = dec.next_event().unwrap().unwrap();
        match ev {
            ServerEvent::Msg(m) => assert_eq!(m.payload, b"hello"),
            other => panic!("unexpected: {other:?}"),
        }
    }

    #[test]
    fn encode_connect() {
        let info = ConnectInfo::with_auth_token("dGVzdA".to_string());
        let bytes = Encoder::connect(&info).unwrap();
        let s = String::from_utf8(bytes).unwrap();
        assert!(s.starts_with("CONNECT {"));
        assert!(s.ends_with("}\r\n"));
        assert!(s.contains("\"auth_token\":\"dGVzdA\""));
    }

    #[test]
    fn encode_pub_no_headers() {
        let bytes = Encoder::publish("erend.testnet.0.gossip.tx", None, &[], b"payload").unwrap();
        assert_eq!(bytes, b"PUB erend.testnet.0.gossip.tx 7\r\npayload\r\n");
    }

    #[test]
    fn encode_pub_with_reply() {
        let bytes = Encoder::publish("subj", Some("_INBOX.x"), &[], b"ab").unwrap();
        assert_eq!(bytes, b"PUB subj _INBOX.x 2\r\nab\r\n");
    }

    #[test]
    fn encode_hpub_with_headers() {
        let headers = vec![("Nats-Msg-Id".to_string(), "abc123".to_string())];
        let bytes = Encoder::publish("subj", None, &headers, b"ab").unwrap();
        let s = String::from_utf8(bytes).unwrap();
        assert!(s.starts_with("HPUB subj "));
        assert!(s.contains("NATS/1.0\r\nNats-Msg-Id: abc123\r\n\r\nab"));
    }

    #[test]
    fn reject_wildcard_publish_subject() {
        let err = Encoder::publish("subj.*", None, &[], b"x").unwrap_err();
        assert!(matches!(err, CoreError::InvalidInput(_)));
    }

    #[test]
    fn encode_sub_unsub() {
        assert_eq!(
            Encoder::subscribe("a.b.>", "5").unwrap(),
            b"SUB a.b.> 5\r\n"
        );
        assert_eq!(Encoder::unsubscribe("5"), b"UNSUB 5\r\n");
    }

    #[test]
    fn control_line_too_long_errors() {
        let mut dec = Decoder::new();
        let long = vec![b'x'; MAX_CONTROL_LINE + 10];
        dec.feed(&long);
        let err = dec.next_event().unwrap_err();
        assert!(matches!(err, CoreError::Protocol(_)));
    }
}
