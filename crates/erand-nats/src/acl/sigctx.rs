//! The three ML-DSA-65 signature-context conventions in play (spec C3) and their labels.
//!
//! | Convention | Used by | Message actually signed | FIPS 204 ctx |
//! |---|---|---|---|
//! | [`Convention::WitanTagged`] | witan 0.2.1 envelopes (and our PoP) | `0x00 ‖ len(ctx) ‖ ctx ‖ msg` | empty |
//! | [`Convention::ErandLenPrefixed`] | erand-nats credentials, revocation records, auth nonces | `ctx ‖ be_u64(len(msg)) ‖ msg` | empty |
//! | [`Convention::Fips204Context`] | new host-defined structures (`AETHEL_*`) | `msg` | `ctx` |
//!
//! They must never be mixed: a signature made under one convention must not verify under
//! another, even for the same `(key, ctx, msg)`; `tests/crypto_agility.rs` proves this (SG-0.3,
//! SG-2.1).

use pqc_sig::fips204::MlDsa65Keypair;
use pqc_sig::types::{SigAlgorithm, SigPublicKey, Signature};
use rand::rngs::OsRng;
use witan::secure::outer::tagged_message;

/// Domain-separation labels (all pairwise distinct, asserted in tests).
pub mod labels {
    /// erand-nats credential signature context.
    pub const ERAND_CREDENTIAL: &[u8] = b"ERENDNATS_CREDENTIAL_V1";
    /// erand-nats revocation-record signature context.
    pub const ERAND_REVOCATION: &[u8] = b"ERENDNATS_REVOCATION_V1";
    /// erand-nats auth-nonce signature context.
    pub const ERAND_AUTH_NONCE: &[u8] = b"ERENDNATS_AUTH_NONCE_V1";
    /// erand-nats tunnel HKDF `info` (not a signature label; listed for distinctness).
    pub const ERAND_TUNNEL_HKDF: &[u8] = b"ERENDNATS_TUNNEL_AEAD_V1";
    /// witan Pure-PQC v2 envelope signature context (`SHA3-512`).
    pub const WITAN_GOSSIP_MESSAGE_PQC: &[u8] = b"WITAN_GOSSIP_MESSAGE_PQC_V2";
    /// witan Hybrid v1 envelope signature context (`SHA-256`).
    pub const WITAN_GOSSIP_MESSAGE: &[u8] = b"WITAN_GOSSIP_MESSAGE_V1";
    /// witan node-id derivation / handshake labels (listed for distinctness).
    pub const WITAN_SECURE_FRAME_ID: &[u8] = b"WITAN_SECURE_FRAME_ID_V1";
    /// Signed revocation list (host-defined, FIPS 204 context convention).
    pub const AETHEL_REVOCATION_LIST: &[u8] = b"AETHEL_REVOCATION_LIST_V1";
    /// Proof-of-possession payload magic (carried inside a witan-signed envelope).
    pub const AETHEL_NATS_POP: &[u8] = b"AETHEL_NATS_POP_V1";
    /// WP6: governance-signed JetStream KV record (`aethel-jetstream::kv_schema`), FIPS 204
    /// context convention. Binds bucket + key + payload so a value cannot be moved.
    /// WP-P1a: used **only** for the credential-issuer buckets (`REGISTRY` / `ANNOUNCE` / `PINS`).
    pub const AETHEL_KV_RECORD: &[u8] = b"AETHEL_KV_RECORD_V1";
    /// WP-P1a: KV record of the `REVOCATION` bucket, signed by the **revocation signer**. A
    /// distinct context so a revocation-signer KV signature can never verify as an issuer KV
    /// signature (and vice versa), even if the anchors were misconfigured.
    pub const AETHEL_REVOCATION_KV_RECORD: &[u8] = b"AETHEL_REVOCATION_KV_RECORD_V1";
    /// WP-P1b C-9: the signed public enrolment request (`aethel-provision enrol request`), signed
    /// with the validator's **witan** ML-DSA-65 key (FIPS 204 context convention).
    pub const AETHEL_ENROL_REQUEST: &[u8] = b"AETHEL_ENROL_REQUEST_V1";
    /// WP-P1b C-12: the release manifest, signed by release managers (FIPS 204 context
    /// convention). Never shares a context with anything a node or governance signs online.
    pub const AETHEL_RELEASE_MANIFEST: &[u8] = b"AETHEL_RELEASE_MANIFEST_V1";
}

/// Which framing a signature uses. See the module documentation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Convention {
    /// witan: `0x00 ‖ len(ctx) ‖ ctx ‖ msg`, empty FIPS 204 context.
    WitanTagged,
    /// erand-nats: `ctx ‖ be_u64(len(msg)) ‖ msg`, empty FIPS 204 context.
    ErandLenPrefixed,
    /// Native FIPS 204 context (`ctx ≤ 255` bytes), raw message.
    Fips204Context,
}

/// `(message to sign, FIPS 204 context)` for `convention`. `None` if `ctx` is too long.
pub fn frame(convention: Convention, ctx: &[u8], msg: &[u8]) -> Option<(Vec<u8>, Vec<u8>)> {
    if ctx.len() > 255 {
        return None;
    }
    Some(match convention {
        Convention::WitanTagged => (tagged_message(ctx, msg), Vec::new()),
        Convention::ErandLenPrefixed => (erand_frame(ctx, msg), Vec::new()),
        Convention::Fips204Context => (msg.to_vec(), ctx.to_vec()),
    })
}

/// erand-nats' `domain_separated_buffer`: `ctx ‖ be_u64(len(msg)) ‖ msg`.
pub fn erand_frame(ctx: &[u8], msg: &[u8]) -> Vec<u8> {
    let mut buf = Vec::with_capacity(ctx.len() + 8 + msg.len());
    buf.extend_from_slice(ctx);
    buf.extend_from_slice(&(msg.len() as u64).to_be_bytes());
    buf.extend_from_slice(msg);
    buf
}

/// Sign with a native keypair (deterministic ML-DSA-65).
pub fn sign(
    kp: &MlDsa65Keypair,
    convention: Convention,
    ctx: &[u8],
    msg: &[u8],
) -> Result<Vec<u8>, String> {
    let (m, fctx) = frame(convention, ctx, msg).ok_or("context longer than 255 bytes")?;
    kp.sign_ctx(&mut OsRng, &fctx, &m)
        .map(|s| s.bytes)
        .map_err(|e| format!("ML-DSA-65 sign: {e}"))
}

/// Verify; any failure (wrong length, bad key, bad signature, over-long ctx) is `false`.
pub fn verify(pk: &[u8], convention: Convention, ctx: &[u8], msg: &[u8], sig: &[u8]) -> bool {
    if pk.len() != crate::acl::credential::SIG_PK_LEN
        || sig.len() != crate::acl::credential::SIG_LEN
    {
        return false;
    }
    let Some((m, fctx)) = frame(convention, ctx, msg) else {
        return false;
    };
    let pk = SigPublicKey::new(SigAlgorithm::MlDsa65, pk.to_vec());
    let sig = Signature::new(SigAlgorithm::MlDsa65, sig.to_vec());
    MlDsa65Keypair::verify_ctx(&pk, &fctx, &m, &sig).is_ok()
}
