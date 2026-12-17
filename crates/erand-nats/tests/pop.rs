//! Proof of possession of the witan key (Q4) and the compact connect token (Q6).
//!
//! Gates: closes Q4 (credential is no longer a pure bearer token), SG-2.3 prerequisite for the
//! callout, spec §15.4 size facts.

mod common;

use common::*;
use erand_nats::acl::pop::{
    build_token, verify_pop, ParsedToken, PopContext, PopError, DEFAULT_POP_MAX_AGE_MS, HEADER_LEN,
    KIND_BY_DIGEST, KIND_EMBEDDED,
};
use erand_nats::acl::Credential;
use witan::profile::CryptoDigest;
use witan::secure::native::NativeIdentity;
use witan::secure::{EnvelopeSigner, SecureFrame, FRAME_VERSION};

const AUD: &str = "testnet";
const NONCE: [u8; 16] = [9; 16];

fn ctx<'a>(now: u64, server_nonce: Option<&'a [u8]>) -> PopContext<'a> {
    PopContext {
        audience: AUD,
        server_nonce,
        require_server_nonce: false,
        now_ms: now,
        max_age_ms: DEFAULT_POP_MAX_AGE_MS,
    }
}

struct F {
    w: NativeIdentity,
    c: Credential,
}

fn fixture() -> F {
    let iss = issuer("gov");
    let w = witan("witan-w");
    let c = cred(&iss, &w, "e1", T0, TTL);
    F { w, c }
}

fn verify(f: &F, token: &[u8], c: &PopContext<'_>) -> Result<(), PopError> {
    let p = ParsedToken::parse(token)?;
    verify_pop(
        &p,
        &f.c.digest(),
        &f.c.subject_node_id,
        &f.c.subject_sig_public_key,
        c,
    )
}

#[test]
fn by_digest_token_roundtrip_and_sizes_q6() {
    let mut f = fixture();
    let t = build_token(&mut f.w, f.c.digest(), None, AUD, None, NONCE, T0).unwrap();
    let p = ParsedToken::parse(&t).unwrap();
    assert_eq!(p.kind, KIND_BY_DIGEST);
    assert_eq!(p.digest, Some(f.c.digest()));
    assert_eq!(t.len(), HEADER_LEN + 3309 + 64);
    // Q6 numbers: erand-nats hex-encodes the bytes into CONNECT.auth_token
    let hex_len = 2 * t.len();
    assert!(
        hex_len > 4096,
        "even the digest form exceeds the default max_control_line"
    );
    assert!(hex_len < 8192, "…but fits 8 KiB ({hex_len})");
    // the legacy full-credential token (what the shipped client sends) is far larger
    let legacy_hex = 2 * f.c.encode().len();
    assert!(
        legacy_hex > 8192 && legacy_hex < 32768,
        "legacy={legacy_hex}"
    );
    verify(&f, &t, &ctx(T0 + 1000, None)).unwrap();
}

#[test]
fn embedded_token_roundtrip() {
    let mut f = fixture();
    let bytes = f.c.encode();
    let t = build_token(&mut f.w, f.c.digest(), Some(&bytes), AUD, None, NONCE, T0).unwrap();
    let p = ParsedToken::parse(&t).unwrap();
    assert_eq!(p.kind, KIND_EMBEDDED);
    assert_eq!(p.credential_bytes.as_deref(), Some(&bytes[..]));
    verify(&f, &t, &ctx(T0 + 1000, None)).unwrap();
    // embedded bytes that do not hash to the digest are refused at build time
    assert_eq!(
        build_token(&mut f.w, [1; 64], Some(&bytes), AUD, None, NONCE, T0).unwrap_err(),
        PopError::Malformed
    );
}

#[test]
fn server_nonce_binding() {
    let mut f = fixture();
    let sn = b"INFO-nonce-abcdef";
    let t = build_token(&mut f.w, f.c.digest(), None, AUD, Some(sn), NONCE, T0).unwrap();
    assert!(ParsedToken::parse(&t).unwrap().server_nonce_bound());
    verify(&f, &t, &ctx(T0, Some(sn))).unwrap();
    // different connection ⇒ different nonce ⇒ the proof does not transfer
    assert_eq!(
        verify(&f, &t, &ctx(T0, Some(b"other-nonce"))),
        Err(PopError::SignatureInvalid)
    );
    // token claims binding but the server supplies none
    assert_eq!(verify(&f, &t, &ctx(T0, None)), Err(PopError::ServerNonce));
    // policy requires binding but the token is unbound
    let unbound = build_token(&mut f.w, f.c.digest(), None, AUD, None, NONCE, T0).unwrap();
    let mut c = ctx(T0, Some(sn));
    c.require_server_nonce = true;
    assert_eq!(verify(&f, &unbound, &c), Err(PopError::ServerNonce));
    // an unbound token cannot be upgraded by flipping the flag
    let mut flipped = unbound.clone();
    flipped[5] |= 1;
    assert_eq!(
        verify(&f, &flipped, &ctx(T0, Some(sn))),
        Err(PopError::SignatureInvalid)
    );
}

#[test]
fn freshness_and_audience() {
    let mut f = fixture();
    let t = build_token(&mut f.w, f.c.digest(), None, AUD, None, NONCE, T0).unwrap();
    verify(&f, &t, &ctx(T0 + DEFAULT_POP_MAX_AGE_MS, None)).unwrap();
    assert_eq!(
        verify(&f, &t, &ctx(T0 + DEFAULT_POP_MAX_AGE_MS + 1, None)),
        Err(PopError::Stale)
    );
    assert_eq!(
        verify(&f, &t, &ctx(T0 - 5_001, None)),
        Err(PopError::FutureDated)
    );
    let mut c = ctx(T0, None);
    c.audience = "othernet";
    assert_eq!(verify(&f, &t, &c), Err(PopError::SignatureInvalid));
}

#[test]
fn pop_is_bound_to_key_and_credential() {
    let mut f = fixture();
    let t = build_token(&mut f.w, f.c.digest(), None, AUD, None, NONCE, T0).unwrap();
    // a stolen credential presented by someone holding another key
    let mut thief = witan("witan-w");
    let t2 = build_token(&mut thief, f.c.digest(), None, AUD, None, NONCE, T0).unwrap();
    assert_eq!(
        verify(&f, &t2, &ctx(T0, None)),
        Err(PopError::SignatureInvalid)
    );
    // digest of another credential
    let p = ParsedToken::parse(&t).unwrap();
    assert_eq!(
        verify_pop(
            &p,
            &CryptoDigest::Sha3_512([5; 64]),
            &f.c.subject_node_id,
            &f.c.subject_sig_public_key,
            &ctx(T0, None)
        ),
        Err(PopError::SignatureInvalid)
    );
    // tampered nonce / time / signature
    for (i, name) in [
        (10usize, "nonce"),
        (24, "issued_at"),
        (HEADER_LEN + 7, "signature"),
    ] {
        let mut b = t.clone();
        b[i] ^= 1;
        assert!(verify(&f, &b, &ctx(T0, None)).is_err(), "{name}");
    }
}

#[test]
fn gossip_signatures_cannot_serve_as_pop_and_pop_is_not_a_frame() {
    let mut f = fixture();
    // 1. a genuine SecureFrame envelope signature, transplanted into a token
    let frame = SecureFrame {
        frame_version: FRAME_VERSION,
        network: NETWORK.into(),
        epoch: EPOCH.into(),
        subject: "erend.testnet.7.gossip.tx".into(),
        payload_type: 0,
        sender_node_id: "witan-w".into(),
        sender_sig_pk_digest: key_hash(&f.w),
        key_epoch: "e1".into(),
        credential_digest: f.c.digest(),
        boot_id: [1; 16],
        seq: 1,
        created_at_ms: T0,
        not_after_ms: T0 + 60_000,
        hop_limit: 8,
        enc: 0,
        body: vec![],
    };
    let env =
        f.w.sign_envelope(0, &frame.encode().unwrap(), T0, 8)
            .unwrap();
    let outer = witan::secure::outer::OuterEnvelope::decode(&env).unwrap();
    let mut token = build_token(&mut f.w, f.c.digest(), None, AUD, None, NONCE, T0).unwrap();
    token[HEADER_LEN..HEADER_LEN + 3309].copy_from_slice(&outer.signature);
    assert_eq!(
        verify(&f, &token, &ctx(T0, None)),
        Err(PopError::SignatureInvalid)
    );

    // 2. the PoP payload never decodes as a SecureFrame
    let payload = erand_nats::acl::pop::PopPayload {
        server_nonce: vec![],
        client_nonce: NONCE,
        credential_digest: f.c.digest(),
        audience: AUD.into(),
        issued_at_ms: T0,
    }
    .encode();
    assert!(SecureFrame::decode(&payload).is_err());
    assert_ne!(
        payload[0], 1,
        "first byte must differ from SecureFrame frame_version"
    );
}

#[test]
fn parser_is_strict() {
    let mut f = fixture();
    let t = build_token(&mut f.w, f.c.digest(), None, AUD, None, NONCE, T0).unwrap();
    assert_eq!(ParsedToken::parse(b"").unwrap_err(), PopError::BadMagic);
    assert_eq!(ParsedToken::parse(b"XXXX").unwrap_err(), PopError::BadMagic);
    assert_eq!(
        ParsedToken::parse(&t[..t.len() - 1]).unwrap_err(),
        PopError::Malformed
    );
    let mut long = t.clone();
    long.push(0);
    assert_eq!(ParsedToken::parse(&long).unwrap_err(), PopError::Malformed);
    let mut bad_kind = t.clone();
    bad_kind[4] = 9;
    assert_eq!(
        ParsedToken::parse(&bad_kind).unwrap_err(),
        PopError::Malformed
    );
    let mut bad_flags = t.clone();
    bad_flags[5] = 0x80;
    assert_eq!(
        ParsedToken::parse(&bad_flags).unwrap_err(),
        PopError::Malformed
    );
    let mut empty_embedded = t[..HEADER_LEN + 3309].to_vec();
    empty_embedded[4] = KIND_EMBEDDED;
    assert_eq!(
        ParsedToken::parse(&empty_embedded).unwrap_err(),
        PopError::Malformed
    );
    // arbitrary garbage never panics
    for n in [0usize, 1, 4, 29, 30, 3338, 3339, 3340, 30000] {
        let _ = ParsedToken::parse(&vec![0xA5; n]);
    }
}
