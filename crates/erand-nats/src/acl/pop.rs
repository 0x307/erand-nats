//! Proof-of-possession of the **witan** key at connect time (Q4) and the compact connect token
//! (`VAT2` `PurePqc` default with `64`-byte `SHA3-512` credential digests, and `VAT1` `Hybrid`
//! bridge with `32`-byte `SHA-256` credential digests).

#[cfg(feature = "hybrid")]
use witan::profile::sha256_concat;
use witan::profile::{sha3_512_concat, CryptoDigest, CryptoProfile};
use witan::secure::native::NativeVerifier;
use witan::secure::outer::{compute_message_id_for, OuterEnvelope, SIG_LEN as WITAN_SIG_LEN};
use witan::secure::{EnvelopeSigner, EnvelopeVerifier};

use crate::acl::sigctx::labels;

/// Transcript- & server-challenge-bound pure-PQC v3 token magic (`64`-byte `SHA3-512` credential
/// digest + fresh `32`-byte `server_challenge` + `64`-byte `KMAC256` `tunnel_transcript_binding`).
pub const TOKEN_MAGIC_PQC_V3: &[u8; 4] = b"VAT3";
/// Pure-PQC token magic (`64`-byte `SHA3-512` credential digest, v2 `OuterEnvelope`).
pub const TOKEN_MAGIC_PQC: &[u8; 4] = b"VAT2";
/// Hybrid bridge token magic (`32`-byte `SHA-256` credential digest, v1 `OuterEnvelope`).
pub const TOKEN_MAGIC_HYBRID: &[u8; 4] = b"VAT1";
/// Default token magic (`VAT2` `PurePqc`).
pub const TOKEN_MAGIC: &[u8; 4] = TOKEN_MAGIC_PQC;
/// By-digest token kind.
pub const KIND_BY_DIGEST: u8 = 1;
/// Embedded-credential token kind.
pub const KIND_EMBEDDED: u8 = 2;
/// Flag: PoP bound to the INFO server nonce.
pub const FLAG_SERVER_NONCE_BOUND: u8 = 1;
/// Outer payload type used for the PoP envelope (control plane, like `peers.*` / `control.*`).
pub const POP_PAYLOAD_TYPE: u8 = 4;
/// Default maximum age of a PoP.
pub const DEFAULT_POP_MAX_AGE_MS: u64 = 30_000;
/// Tolerated clock skew into the future.
pub const POP_CLOCK_SKEW_MS: u64 = 5_000;
/// Fixed header length.
pub const HEADER_LEN: usize = 4 + 1 + 1 + 16 + 8;
/// Maximum accepted token (embedded credential ≤ 16 KiB + header + signature).
pub const MAX_TOKEN_BYTES: usize = 24 * 1024;
/// Maximum server-nonce length.
pub const MAX_SERVER_NONCE: usize = 64;
/// Maximum audience length.
pub const MAX_AUDIENCE: usize = 64;

/// PoP failures. Never reveal *why* to the peer; the callout logs the reason internally.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PopError {
    /// Not a `VAT2` / `VAT1` token.
    BadMagic,
    /// Truncated / oversize / unknown kind or flags.
    Malformed,
    /// `issued_at` older than the allowed age.
    Stale,
    /// `issued_at` too far in the future.
    FutureDated,
    /// Policy requires a server-nonce-bound PoP, or the token claims binding but none is known.
    ServerNonce,
    /// Policy requires `VAT3` fresh `server_challenge` + `VST3` `tunnel_transcript_binding`, or they are missing/invalid.
    TranscriptBinding,
    /// Signature does not verify under the credential's subject key.
    SignatureInvalid,
    /// Local signing failed.
    Signer(String),
    /// Field too long when building.
    TooLong,
}

impl core::fmt::Display for PopError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(match self {
            Self::BadMagic => "not a VAT3/VAT2/VAT1 token",
            Self::Malformed => "malformed token",
            Self::Stale => "proof of possession is stale",
            Self::FutureDated => "proof of possession is future-dated",
            Self::ServerNonce => "server nonce binding missing or unavailable",
            Self::TranscriptBinding => {
                "server challenge or tunnel transcript binding missing or mismatched"
            }
            Self::SignatureInvalid => "proof-of-possession signature invalid",
            Self::Signer(_) => "signer failed",
            Self::TooLong => "field too long",
        })
    }
}

impl std::error::Error for PopError {}

/// Returns `true` if `bytes` begins with `VAT3`, `VAT2` (or `VAT1` when `hybrid` is compiled).
pub fn looks_like_compact_token(bytes: &[u8]) -> bool {
    if bytes.starts_with(TOKEN_MAGIC_PQC_V3) || bytes.starts_with(TOKEN_MAGIC_PQC) {
        return true;
    }
    #[cfg(feature = "hybrid")]
    if bytes.starts_with(TOKEN_MAGIC_HYBRID) {
        return true;
    }
    false
}

/// The signed content of a PoP.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PopPayload {
    /// Empty when not connection-bound.
    pub server_nonce: Vec<u8>,
    pub client_nonce: [u8; 16],
    pub credential_digest: CryptoDigest,
    pub audience: String,
    pub issued_at_ms: u64,
}

impl PopPayload {
    /// `magic ‖ u64le(len)‖server_nonce ‖ client_nonce ‖ digest ‖ u64le(len)‖audience ‖ issued_at`.
    pub fn encode(&self) -> Vec<u8> {
        let mut v = Vec::with_capacity(
            96 + self.credential_digest.len() + self.server_nonce.len() + self.audience.len(),
        );
        v.extend_from_slice(labels::AETHEL_NATS_POP);
        v.extend_from_slice(&(self.server_nonce.len() as u64).to_le_bytes());
        v.extend_from_slice(&self.server_nonce);
        v.extend_from_slice(&self.client_nonce);
        v.extend_from_slice(self.credential_digest.as_bytes());
        v.extend_from_slice(&(self.audience.len() as u64).to_le_bytes());
        v.extend_from_slice(self.audience.as_bytes());
        v.extend_from_slice(&self.issued_at_ms.to_le_bytes());
        v
    }
}

/// The signed content of a `VAT3` challenge- & tunnel-transcript-bound PoP.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PopPayloadV3 {
    pub server_challenge: [u8; 32],
    pub tunnel_transcript_binding: [u8; 64],
    pub server_nonce: Vec<u8>,
    pub client_nonce: [u8; 16],
    pub credential_digest: CryptoDigest,
    pub audience: String,
    pub issued_at_ms: u64,
}

impl PopPayloadV3 {
    pub fn encode(&self) -> Vec<u8> {
        let mut v = Vec::with_capacity(
            192 + self.credential_digest.len() + self.server_nonce.len() + self.audience.len(),
        );
        v.extend_from_slice(b"AETHEL_NATS_POP_V3");
        v.extend_from_slice(&self.server_challenge);
        v.extend_from_slice(&self.tunnel_transcript_binding);
        v.extend_from_slice(&(self.server_nonce.len() as u64).to_le_bytes());
        v.extend_from_slice(&self.server_nonce);
        v.extend_from_slice(&self.client_nonce);
        v.extend_from_slice(self.credential_digest.as_bytes());
        v.extend_from_slice(&(self.audience.len() as u64).to_le_bytes());
        v.extend_from_slice(self.audience.as_bytes());
        v.extend_from_slice(&self.issued_at_ms.to_le_bytes());
        v
    }
}

/// Server-known fresh `server_challenge` (`VFS3`) and `VST3` `KMAC256` `tunnel_transcript_binding`
/// reconstructed independently by the Sentinel edge during `VAT3` admission verification.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PopTranscriptBinding<'a> {
    pub server_challenge: &'a [u8; 32],
    pub tunnel_transcript_binding: &'a [u8; 64],
}

/// A parsed (not yet verified) token.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedToken {
    pub profile: CryptoProfile,
    /// `3` for `VAT3` (challenge + transcript bound), `2` for `VAT2`, `1` for `VAT1`.
    pub version: u8,
    pub kind: u8,
    pub flags: u8,
    pub client_nonce: [u8; 16],
    pub issued_at_ms: u64,
    pub signature: Vec<u8>,
    /// `Some` for [`KIND_BY_DIGEST`].
    pub digest: Option<CryptoDigest>,
    /// `Some` for [`KIND_EMBEDDED`]: the bincode credential bytes.
    pub credential_bytes: Option<Vec<u8>>,
}

impl ParsedToken {
    /// Strict parse (bounded; unknown kind/flag bits rejected).
    pub fn parse(bytes: &[u8]) -> Result<Self, PopError> {
        if bytes.len() < 4 {
            return Err(PopError::BadMagic);
        }
        let (profile, version) = match &bytes[..4] {
            m if m == TOKEN_MAGIC_PQC_V3 => (CryptoProfile::PurePqc, 3u8),
            m if m == TOKEN_MAGIC_PQC => (CryptoProfile::PurePqc, 2u8),
            #[cfg(feature = "hybrid")]
            m if m == TOKEN_MAGIC_HYBRID => (CryptoProfile::Hybrid, 1u8),
            _ => return Err(PopError::BadMagic),
        };
        if bytes.len() > MAX_TOKEN_BYTES || bytes.len() < HEADER_LEN + WITAN_SIG_LEN {
            return Err(PopError::Malformed);
        }
        let kind = bytes[4];
        let flags = bytes[5];
        if flags & !FLAG_SERVER_NONCE_BOUND != 0 {
            return Err(PopError::Malformed);
        }
        let client_nonce: [u8; 16] = bytes[6..22].try_into().map_err(|_| PopError::Malformed)?;
        let issued_at_ms =
            u64::from_le_bytes(bytes[22..30].try_into().map_err(|_| PopError::Malformed)?);
        let signature = bytes[HEADER_LEN..HEADER_LEN + WITAN_SIG_LEN].to_vec();
        let tail = &bytes[HEADER_LEN + WITAN_SIG_LEN..];
        let (digest, credential_bytes) = match kind {
            KIND_BY_DIGEST => {
                let d = match profile {
                    CryptoProfile::PurePqc => {
                        CryptoDigest::Sha3_512(tail.try_into().map_err(|_| PopError::Malformed)?)
                    }
                    CryptoProfile::Hybrid => {
                        CryptoDigest::Sha256(tail.try_into().map_err(|_| PopError::Malformed)?)
                    }
                };
                (Some(d), None)
            }
            KIND_EMBEDDED if !tail.is_empty() => (None, Some(tail.to_vec())),
            _ => return Err(PopError::Malformed),
        };
        Ok(Self {
            profile,
            version,
            kind,
            flags,
            client_nonce,
            issued_at_ms,
            signature,
            digest,
            credential_bytes,
        })
    }

    /// Whether the signer bound the INFO server nonce.
    pub fn server_nonce_bound(&self) -> bool {
        self.flags & FLAG_SERVER_NONCE_BOUND != 0
    }

    /// Whether this token is a `VAT3` server-challenge & tunnel-transcript-bound token.
    pub fn is_v3_transcript_bound(&self) -> bool {
        self.version == 3
    }
}

/// Inputs the verifier knows independently of the token.
#[derive(Debug, Clone, Copy)]
pub struct PopContext<'a> {
    /// Callout audience label (e.g. the network name); part of the signed payload.
    pub audience: &'a str,
    /// INFO nonce of this connection, if the server supplies it (`client_info.nonce`).
    pub server_nonce: Option<&'a [u8]>,
    /// Reject PoPs that are not server-nonce-bound.
    pub require_server_nonce: bool,
    pub now_ms: u64,
    pub max_age_ms: u64,
}

fn build_header(
    profile: CryptoProfile,
    kind: u8,
    bound: bool,
    client_nonce: &[u8; 16],
    issued_at_ms: u64,
    sig: &[u8],
    tail: &[u8],
) -> Vec<u8> {
    let magic = match profile {
        CryptoProfile::PurePqc => TOKEN_MAGIC_PQC,
        CryptoProfile::Hybrid => TOKEN_MAGIC_HYBRID,
    };
    let mut out = Vec::with_capacity(HEADER_LEN + sig.len() + tail.len());
    out.extend_from_slice(magic);
    out.push(kind);
    out.push(if bound { FLAG_SERVER_NONCE_BOUND } else { 0 });
    out.extend_from_slice(client_nonce);
    out.extend_from_slice(&issued_at_ms.to_le_bytes());
    out.extend_from_slice(sig);
    out.extend_from_slice(tail);
    out
}

fn compute_bytes_digest(profile: CryptoProfile, cb: &[u8]) -> Result<CryptoDigest, PopError> {
    match profile {
        CryptoProfile::PurePqc => Ok(CryptoDigest::Sha3_512(sha3_512_concat(&[cb]))),
        CryptoProfile::Hybrid => {
            #[cfg(feature = "hybrid")]
            {
                Ok(CryptoDigest::Sha256(sha256_concat(&[cb])))
            }
            #[cfg(not(feature = "hybrid"))]
            {
                let _ = cb;
                Err(PopError::Malformed)
            }
        }
    }
}

/// Client side: sign the PoP with the witan signer (component or native) and build a token
/// (`VAT2` when `credential_digest` is `Sha3_512`, `VAT1` when `Sha256`).
pub fn build_token<S: EnvelopeSigner>(
    signer: &mut S,
    credential_digest: impl Into<CryptoDigest>,
    credential_bytes: Option<&[u8]>,
    audience: &str,
    server_nonce: Option<&[u8]>,
    client_nonce: [u8; 16],
    now_ms: u64,
) -> Result<Vec<u8>, PopError> {
    let credential_digest = credential_digest.into();
    let profile = credential_digest.profile();
    if !profile.is_compiled() {
        return Err(PopError::Malformed);
    }
    if audience.len() > MAX_AUDIENCE || server_nonce.is_some_and(|n| n.len() > MAX_SERVER_NONCE) {
        return Err(PopError::TooLong);
    }
    if let Some(cb) = credential_bytes {
        if compute_bytes_digest(profile, cb)? != credential_digest {
            return Err(PopError::Malformed);
        }
    }
    let payload = PopPayload {
        server_nonce: server_nonce.unwrap_or_default().to_vec(),
        client_nonce,
        credential_digest,
        audience: audience.to_string(),
        issued_at_ms: now_ms,
    }
    .encode();
    let env = signer
        .sign_envelope(POP_PAYLOAD_TYPE, &payload, now_ms, 1)
        .map_err(|e| PopError::Signer(e.to_string()))?;
    let outer = OuterEnvelope::decode(&env).map_err(|_| PopError::Malformed)?;
    if outer.signature.len() != WITAN_SIG_LEN || outer.version != profile.wire_version() {
        return Err(PopError::Malformed);
    }
    let bound = server_nonce.is_some_and(|n| !n.is_empty());
    Ok(match credential_bytes {
        None => build_header(
            profile,
            KIND_BY_DIGEST,
            bound,
            &client_nonce,
            now_ms,
            &outer.signature,
            credential_digest.as_bytes(),
        ),
        Some(cb) => build_header(
            profile,
            KIND_EMBEDDED,
            bound,
            &client_nonce,
            now_ms,
            &outer.signature,
            cb,
        ),
    })
}

fn build_header_magic(
    magic: &[u8; 4],
    kind: u8,
    bound: bool,
    client_nonce: &[u8; 16],
    issued_at_ms: u64,
    sig: &[u8],
    tail: &[u8],
) -> Vec<u8> {
    let mut out = Vec::with_capacity(HEADER_LEN + sig.len() + tail.len());
    out.extend_from_slice(magic);
    out.push(kind);
    out.push(if bound { FLAG_SERVER_NONCE_BOUND } else { 0 });
    out.extend_from_slice(client_nonce);
    out.extend_from_slice(&issued_at_ms.to_le_bytes());
    out.extend_from_slice(sig);
    out.extend_from_slice(tail);
    out
}

/// Client side: build a pure-PQC `VAT3` PoP token cryptographically binding both the Sentinel's
/// fresh 32-byte `VFS3` `server_challenge` and the `VST3` 64-byte `KMAC256` `tunnel_transcript_binding`.
#[allow(clippy::too_many_arguments)]
pub fn build_token_v3<S: EnvelopeSigner>(
    signer: &mut S,
    credential_digest: impl Into<CryptoDigest>,
    credential_bytes: Option<&[u8]>,
    audience: &str,
    server_challenge: &[u8; 32],
    tunnel_transcript_binding: &[u8; 64],
    server_nonce: Option<&[u8]>,
    client_nonce: [u8; 16],
    now_ms: u64,
) -> Result<Vec<u8>, PopError> {
    let credential_digest = credential_digest.into();
    if credential_digest.profile() != CryptoProfile::PurePqc {
        return Err(PopError::Malformed);
    }
    if server_challenge == &[0u8; 32] || tunnel_transcript_binding == &[0u8; 64] {
        return Err(PopError::TranscriptBinding);
    }
    if audience.len() > MAX_AUDIENCE || server_nonce.is_some_and(|n| n.len() > MAX_SERVER_NONCE) {
        return Err(PopError::TooLong);
    }
    if let Some(cb) = credential_bytes {
        if compute_bytes_digest(CryptoProfile::PurePqc, cb)? != credential_digest {
            return Err(PopError::Malformed);
        }
    }
    let payload = PopPayloadV3 {
        server_challenge: *server_challenge,
        tunnel_transcript_binding: *tunnel_transcript_binding,
        server_nonce: server_nonce.unwrap_or_default().to_vec(),
        client_nonce,
        credential_digest,
        audience: audience.to_string(),
        issued_at_ms: now_ms,
    }
    .encode();
    let env = signer
        .sign_envelope(POP_PAYLOAD_TYPE, &payload, now_ms, 1)
        .map_err(|e| PopError::Signer(e.to_string()))?;
    let outer = OuterEnvelope::decode(&env).map_err(|_| PopError::Malformed)?;
    if outer.signature.len() != WITAN_SIG_LEN
        || outer.version != CryptoProfile::PurePqc.wire_version()
    {
        return Err(PopError::Malformed);
    }
    let bound = server_nonce.is_some_and(|n| !n.is_empty());
    Ok(match credential_bytes {
        None => build_header_magic(
            TOKEN_MAGIC_PQC_V3,
            KIND_BY_DIGEST,
            bound,
            &client_nonce,
            now_ms,
            &outer.signature,
            credential_digest.as_bytes(),
        ),
        Some(cb) => build_header_magic(
            TOKEN_MAGIC_PQC_V3,
            KIND_EMBEDDED,
            bound,
            &client_nonce,
            now_ms,
            &outer.signature,
            cb,
        ),
    })
}

/// Server side: verify the PoP of `token` against the credential's **subject** identity.
pub fn verify_pop(
    token: &ParsedToken,
    credential_digest: &CryptoDigest,
    subject_node_id: &str,
    subject_sig_pk: &[u8],
    ctx: &PopContext<'_>,
) -> Result<(), PopError> {
    verify_pop_with_binding(
        token,
        credential_digest,
        subject_node_id,
        subject_sig_pk,
        ctx,
        None,
        false,
    )
}

/// Server side: verify a `VAT3`, `VAT2`, or `VAT1` PoP token with optional connection-bound
/// [`PopTranscriptBinding`] (`server_challenge` + `VST3` `tunnel_transcript_binding`).
pub fn verify_pop_with_binding(
    token: &ParsedToken,
    credential_digest: &CryptoDigest,
    subject_node_id: &str,
    subject_sig_pk: &[u8],
    ctx: &PopContext<'_>,
    binding: Option<PopTranscriptBinding<'_>>,
    require_transcript_binding: bool,
) -> Result<(), PopError> {
    if token.profile != credential_digest.profile() || !token.profile.is_compiled() {
        return Err(PopError::Malformed);
    }
    if require_transcript_binding && !token.is_v3_transcript_bound() {
        return Err(PopError::TranscriptBinding);
    }
    if token.issued_at_ms > ctx.now_ms.saturating_add(POP_CLOCK_SKEW_MS) {
        return Err(PopError::FutureDated);
    }
    if ctx.now_ms > token.issued_at_ms.saturating_add(ctx.max_age_ms) {
        return Err(PopError::Stale);
    }
    let server_nonce: Vec<u8> = if token.server_nonce_bound() {
        match ctx.server_nonce {
            Some(n) if !n.is_empty() && n.len() <= MAX_SERVER_NONCE => n.to_vec(),
            _ => return Err(PopError::ServerNonce),
        }
    } else if ctx.require_server_nonce {
        return Err(PopError::ServerNonce);
    } else {
        Vec::new()
    };
    let payload = if token.is_v3_transcript_bound() {
        let Some(b) = binding else {
            return Err(PopError::TranscriptBinding);
        };
        if b.server_challenge == &[0u8; 32] || b.tunnel_transcript_binding == &[0u8; 64] {
            return Err(PopError::TranscriptBinding);
        }
        PopPayloadV3 {
            server_challenge: *b.server_challenge,
            tunnel_transcript_binding: *b.tunnel_transcript_binding,
            server_nonce,
            client_nonce: token.client_nonce,
            credential_digest: *credential_digest,
            audience: ctx.audience.to_string(),
            issued_at_ms: token.issued_at_ms,
        }
        .encode()
    } else {
        PopPayload {
            server_nonce,
            client_nonce: token.client_nonce,
            credential_digest: *credential_digest,
            audience: ctx.audience.to_string(),
            issued_at_ms: token.issued_at_ms,
        }
        .encode()
    };
    let message_id = compute_message_id_for(token.profile, POP_PAYLOAD_TYPE, &payload);
    let env = OuterEnvelope {
        version: token.profile.wire_version(),
        message_id,
        sender_node_id: subject_node_id.to_string(),
        sender_public_key: subject_sig_pk.to_vec(),
        payload_type: POP_PAYLOAD_TYPE,
        payload,
        signature: token.signature.clone(),
        timestamp_unix_ms: ctx.now_ms,
        ttl: 1,
    };
    NativeVerifier::default()
        .with_profile(token.profile)
        .verify_envelope(&env.encode(), ctx.now_ms)
        .map_err(|_| PopError::SignatureInvalid)
}
