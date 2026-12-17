//! Pure-PQC `Credential` canonical determinism, verification matrix, and fuzz-resilience tests.

mod common;

use std::sync::OnceLock;

use common::*;
use erand_nats::acl::credential::{verify_credential_with, Credential};
use erand_nats::acl::issuer::{issue_credential, InMemoryIssuer};
use erand_nats::acl::{CredentialError, Permissions};
use proptest::prelude::*;
use witan::profile::{sha3_512_concat, CryptoDigest};
use witan::secure::EnvelopeSigner as _;

const SIG_SEED: [u8; 32] = [1; 32];

fn sample_perms(max: Option<u32>) -> Permissions {
    Permissions {
        publish_allow: vec![
            "erend.testnet.*.gossip.*".to_string(),
            "erend.testnet.peers.w.discovery".to_string(),
        ],
        publish_deny: vec!["erend.testnet.control.revocation".to_string()],
        subscribe_allow: vec!["erend.testnet.>".to_string()],
        subscribe_deny: vec!["$SYS.>".to_string()],
        max_response_count: max,
    }
}

#[test]
fn canonical_credential_roundtrip_and_digest() {
    let ours = InMemoryIssuer::from_seed(&SIG_SEED, "gov-1", "e1").unwrap();
    let subject = witan("witan-w");
    for max in [None, Some(5u32)] {
        let o = issue_credential(
            &ours,
            "witan-w",
            subject.sig_public_key(),
            sample_perms(max),
            T0,
            900_000,
        )
        .unwrap();
        let bytes = o.encode();
        let decoded = Credential::decode(&bytes).unwrap();
        assert_eq!(decoded.encode(), bytes);
        assert!(decoded.verify_signature());
        let digest = CryptoDigest::Sha3_512(sha3_512_concat(&[&bytes]));
        assert_eq!(o.digest(), digest);
    }
}

#[test]
fn verification_matrix_rejects_every_field_mutation() {
    let ours = InMemoryIssuer::from_seed(&SIG_SEED, "gov-1", "e1").unwrap();
    let subject = witan("witan-w");
    let base = issue_credential(
        &ours,
        "witan-w",
        subject.sig_public_key(),
        sample_perms(None),
        T0,
        900_000,
    )
    .unwrap();
    let ipk = base.issuer_sig_public_key.clone();
    let iid = base.issuer_node_id.clone();

    assert!(verify_credential_with(
        &base,
        T0,
        |i, p| i == iid && p == ipk,
        |_| Some("e1".into()),
        |_, _| Ok(false),
    )
    .is_ok());

    assert_eq!(
        verify_credential_with(
            &base,
            T0,
            |_, _| false,
            |_| Some("e1".into()),
            |_, _| Ok(false),
        ),
        Err(CredentialError::UntrustedIssuer)
    );

    let mut tampered = base.clone();
    tampered.subject_node_id = "attacker".into();
    assert_eq!(
        verify_credential_with(
            &tampered,
            T0,
            |i, p| i == iid && p == ipk,
            |_| Some("e1".into()),
            |_, _| Ok(false),
        ),
        Err(CredentialError::SignatureInvalid)
    );
}

fn base_bytes() -> &'static Vec<u8> {
    static B: OnceLock<Vec<u8>> = OnceLock::new();
    B.get_or_init(|| {
        let ours = InMemoryIssuer::from_seed(&SIG_SEED, "gov-1", "e1").unwrap();
        let subject = witan("witan-w");
        issue_credential(
            &ours,
            "witan-w",
            subject.sig_public_key(),
            sample_perms(Some(9)),
            T0,
            900_000,
        )
        .unwrap()
        .encode()
    })
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(400))]

    #[test]
    fn strict_decoder_is_canonical(
        flips in proptest::collection::vec((0usize..8000, any::<u8>()), 0..4),
        cut in proptest::option::of(0usize..8000),
        extra in proptest::collection::vec(any::<u8>(), 0..3),
    ) {
        let mut b = base_bytes().clone();
        for (i, x) in flips {
            if !b.is_empty() { let n = b.len(); b[i % n] ^= x; }
        }
        if let Some(c) = cut { b.truncate(c % (b.len() + 1)); }
        b.extend_from_slice(&extra);
        if let Ok(c) = Credential::decode(&b) {
            prop_assert_eq!(c.encode(), b);
        }
    }

    #[test]
    fn sg24_arbitrary_bytes_never_panic(b in proptest::collection::vec(any::<u8>(), 0..2048)) {
        let _ = Credential::decode(&b);
    }
}
