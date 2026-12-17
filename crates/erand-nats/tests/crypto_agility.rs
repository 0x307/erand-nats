//! Crypto-agility harness across the three signature-context conventions (spec C3, SG-0.3,
//! SG-2.1): witan `0x00‖len‖ctx‖msg`, erand-nats `ctx‖be_u64(len)‖msg`, native FIPS 204 context.
//!
//! * every domain label is pairwise distinct (signature labels *and* HKDF `info` strings);
//! * a signature made under one convention never verifies under another, and never under another
//!   label of the same convention;
//! * each convention is wire-compatible with its owner (witan envelope, erand-nats identity).

mod common;

use common::*;
use erand_nats::acl::sigctx::{self, labels, Convention};
use erand_nats::acl::CredentialSigner as _;
use witan::secure::outer::{OuterEnvelope, SIG_CTX_MESSAGE, SIG_CTX_MESSAGE_PQC};
use witan::secure::EnvelopeSigner as _;

use pqc_sig::fips204::MlDsa65Keypair;
use rand::rngs::OsRng;

const ALL: [Convention; 3] = [
    Convention::WitanTagged,
    Convention::ErandLenPrefixed,
    Convention::Fips204Context,
];

#[test]
fn sg21_all_labels_are_pairwise_distinct() {
    let all: Vec<(&str, &[u8])> = vec![
        ("ERAND_CREDENTIAL", labels::ERAND_CREDENTIAL),
        ("ERAND_REVOCATION", labels::ERAND_REVOCATION),
        ("ERAND_AUTH_NONCE", labels::ERAND_AUTH_NONCE),
        ("ERAND_TUNNEL_HKDF", labels::ERAND_TUNNEL_HKDF),
        ("WITAN_GOSSIP_MESSAGE_PQC", labels::WITAN_GOSSIP_MESSAGE_PQC),
        ("WITAN_GOSSIP_MESSAGE", labels::WITAN_GOSSIP_MESSAGE),
        ("WITAN_SECURE_FRAME_ID", labels::WITAN_SECURE_FRAME_ID),
        ("AETHEL_REVOCATION_LIST", labels::AETHEL_REVOCATION_LIST),
        ("AETHEL_NATS_POP", labels::AETHEL_NATS_POP),
        ("AETHEL_KV_RECORD", labels::AETHEL_KV_RECORD),
        // WP-P1a: REVOCATION-bucket KV records (revocation signer) vs issuer KV records
        (
            "AETHEL_REVOCATION_KV_RECORD",
            labels::AETHEL_REVOCATION_KV_RECORD,
        ),
        // WP-P1b: enrolment request (witan key) and release manifest (release managers)
        ("AETHEL_ENROL_REQUEST", labels::AETHEL_ENROL_REQUEST),
        ("AETHEL_RELEASE_MANIFEST", labels::AETHEL_RELEASE_MANIFEST),
    ];
    for (i, (n1, a)) in all.iter().enumerate() {
        for (n2, b) in all.iter().skip(i + 1) {
            assert_ne!(a, b, "{n1} == {n2}");
            // no label is a prefix of another (prefix-confusion under `ctx ‖ len ‖ msg`)
            assert!(!a.starts_with(b) && !b.starts_with(a), "{n1} / {n2} prefix");
        }
    }
}

#[test]
fn labels_match_the_canonical_domain_strings() {
    assert_eq!(labels::WITAN_GOSSIP_MESSAGE_PQC, SIG_CTX_MESSAGE_PQC);
    assert_eq!(labels::WITAN_GOSSIP_MESSAGE, SIG_CTX_MESSAGE);
    assert!(!labels::ERAND_CREDENTIAL.is_empty());
    assert!(!labels::ERAND_REVOCATION.is_empty());
    assert!(!labels::ERAND_AUTH_NONCE.is_empty());
    assert!(!labels::ERAND_TUNNEL_HKDF.is_empty());
}

#[test]
fn signatures_do_not_cross_conventions_or_labels() {
    let kp = MlDsa65Keypair::generate(&mut OsRng).unwrap();
    let pk = kp.public_key().bytes;
    let msg = b"the same message for everybody";
    let ctxs: [&[u8]; 8] = [
        labels::ERAND_CREDENTIAL,
        labels::ERAND_REVOCATION,
        labels::WITAN_GOSSIP_MESSAGE,
        labels::AETHEL_REVOCATION_LIST,
        labels::AETHEL_KV_RECORD,
        labels::AETHEL_REVOCATION_KV_RECORD,
        labels::AETHEL_ENROL_REQUEST,
        labels::AETHEL_RELEASE_MANIFEST,
    ];
    for signer_conv in ALL {
        for signer_ctx in ctxs {
            let sig = sigctx::sign(&kp, signer_conv, signer_ctx, msg).unwrap();
            for verify_conv in ALL {
                for verify_ctx in ctxs {
                    let ok = sigctx::verify(&pk, verify_conv, verify_ctx, msg, &sig);
                    let same = verify_conv == signer_conv && verify_ctx == signer_ctx;
                    assert_eq!(
                        ok,
                        same,
                        "signed {signer_conv:?}/{} verified as {verify_conv:?}/{}",
                        String::from_utf8_lossy(signer_ctx),
                        String::from_utf8_lossy(verify_ctx)
                    );
                }
            }
            // and a different message never verifies
            assert!(!sigctx::verify(
                &pk,
                signer_conv,
                signer_ctx,
                b"other",
                &sig
            ));
        }
    }
}

#[test]
fn witan_convention_matches_a_real_witan_envelope_signature() {
    let mut w = witan("w");
    let env = w.sign_envelope(1, b"payload", T0, 3).unwrap();
    let o = OuterEnvelope::decode(&env).unwrap();
    assert_eq!(o.version, 2);
    let input = o.signing_input();
    assert!(sigctx::verify(
        &o.sender_public_key,
        Convention::WitanTagged,
        SIG_CTX_MESSAGE_PQC,
        &input,
        &o.signature
    ));
    assert!(!sigctx::verify(
        &o.sender_public_key,
        Convention::WitanTagged,
        SIG_CTX_MESSAGE,
        &input,
        &o.signature
    ));
    assert!(!sigctx::verify(
        &o.sender_public_key,
        Convention::ErandLenPrefixed,
        SIG_CTX_MESSAGE_PQC,
        &input,
        &o.signature
    ));
    assert!(!sigctx::verify(
        &o.sender_public_key,
        Convention::Fips204Context,
        SIG_CTX_MESSAGE_PQC,
        &input,
        &o.signature
    ));

    #[cfg(feature = "hybrid")]
    {
        let mut wh = witan("w-hybrid").with_profile(witan::CryptoProfile::Hybrid);
        let env_h = wh.sign_envelope(1, b"payload", T0, 3).unwrap();
        let oh = OuterEnvelope::decode(&env_h).unwrap();
        assert_eq!(oh.version, 1);
        let input_h = oh.signing_input();
        assert!(sigctx::verify(
            &oh.sender_public_key,
            Convention::WitanTagged,
            SIG_CTX_MESSAGE,
            &input_h,
            &oh.signature
        ));
    }
}

#[test]
fn erand_len_prefixed_convention_is_domain_separated() {
    let kp = MlDsa65Keypair::from_secret_key_bytes(&[5; 32]).unwrap();
    let pk = kp.public_key().bytes;
    let nonce = b"server-nonce-0123456789";
    let sig = sigctx::sign(
        &kp,
        Convention::ErandLenPrefixed,
        labels::ERAND_AUTH_NONCE,
        nonce,
    )
    .unwrap();
    assert!(sigctx::verify(
        &pk,
        Convention::ErandLenPrefixed,
        labels::ERAND_AUTH_NONCE,
        nonce,
        &sig
    ));
    assert!(!sigctx::verify(
        &pk,
        Convention::ErandLenPrefixed,
        labels::ERAND_CREDENTIAL,
        nonce,
        &sig
    ));
    assert!(!sigctx::verify(
        &pk,
        Convention::WitanTagged,
        labels::ERAND_AUTH_NONCE,
        nonce,
        &sig
    ));
    assert!(!sigctx::verify(
        &pk,
        Convention::Fips204Context,
        labels::ERAND_AUTH_NONCE,
        nonce,
        &sig
    ));
}

#[test]
fn credential_and_revocation_list_signatures_are_not_interchangeable() {
    let iss = issuer("gov");
    let w = witan("w");
    let c = cred(&iss, &w, "e1", T0, TTL);
    let l =
        erand_nats::acl::issue_revocation_list(&iss, NETWORK, 1, T0, T0 + 1000, vec![revoked(&w)])
            .unwrap();
    assert!(c.verify_signature());
    assert!(l.verify_signature(iss.sig_public_key()));
    // credential signature presented over list bytes and vice versa
    let mut l2 = l.clone();
    l2.signature = c.signature.clone();
    assert!(!l2.verify_signature(iss.sig_public_key()));
    let mut c2 = c.clone();
    c2.signature = l.signature.clone();
    assert!(!c2.verify_signature());
}

#[test]
fn contexts_longer_than_255_bytes_are_refused() {
    let kp = MlDsa65Keypair::generate(&mut OsRng).unwrap();
    let long = vec![b'x'; 256];
    for c in ALL {
        assert!(sigctx::sign(&kp, c, &long, b"m").is_err());
        assert!(!sigctx::verify(
            &kp.public_key().bytes,
            c,
            &long,
            b"m",
            &[0; 3309]
        ));
    }
}
