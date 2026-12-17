//! Integration tests proving:
//! 1. Unconditional `erand_nats::callout` and `erand_nats::acl::source` availability.
//! 2. Bidirectional `erand-nats` <-> `aethel-auth` live revocation (`RevokedKeys` +
//!    `apply_aethel_revocation` for both `RevokedBy::Holder` and `RevokedBy::Authority`).

use std::sync::Arc;

use aethel_auth::{authorise, revoke_as_authority, AuthError, Bounds, Holder};
use aethel_core::signing::Identity as AethelIdentity;
use erand_nats::acl::pop::build_token;
use erand_nats::acl::registry::{CredentialRegistry, RegistryConfig};
use erand_nats::acl::{
    issue_credential, issue_revocation_list, CredentialSigner, InMemoryIssuer, Permissions,
    RevokedKey, TrustedIssuer,
};
use erand_nats::callout::audit::MemorySink;
use erand_nats::callout::{jwt, Callout, CalloutConfig};
use erand_nats::RevocationRegistry;
use serde_json::json;
use witan::secure::native::NativeIdentity;
use witan::secure::{AdmissionError, EnvelopeSigner};

const T0_MS: u64 = 1_796_800_000_000;
const T0_SECS: u64 = 1_796_800_000;
const AUDIENCE: &[u8] = b"https://nats.aethel.network";

/// Asks `registry` about `key` the way `aethel-auth` does: by verifying a
/// genuine delegation whose delegate is that key.
fn revoked<R: aethel_auth::RevokedKeys>(registry: &R, key: &[u8]) -> bool {
    let principal = aethel_core::signing::Identity::generate(&[0xA5u8; 32]).unwrap();
    let holder = aethel_auth::Holder::new(&principal, b"revocation-probe".to_vec());
    let bounds = aethel_auth::Bounds {
        actions: vec![b"probe".to_vec()],
        max_per_invocation: None,
        max_total: None,
        window_secs: None,
        approval_required_above: None,
        approvers: Vec::new(),
    };
    let delegation = holder.delegate_to(key.to_vec(), bounds, 1, 100);
    let outcome = aethel_auth::VerifiedDelegation::verify(
        &delegation,
        b"revocation-probe",
        &[principal.public_key()],
        registry,
        &[] as &[[u8; 32]],
        10,
        false,
    );
    match outcome {
        Ok(_) => false,
        Err(aethel_auth::AuthError::Revoked) => true,
        Err(other) => panic!("revocation probe failed for another reason: {other:?}"),
    }
}


#[test]
fn bidirectional_revocation_between_erand_nats_and_aethel_auth() {
    let gov = InMemoryIssuer::generate("gov-issuer", "e1").unwrap();
    let rev_authority_aethel = AethelIdentity::generate(&[0x11; 64]).unwrap();
    let rev_erand = InMemoryIssuer::generate("gov-erand-revoker", "e1").unwrap();

    // Register BOTH the erand-nats revocation list signer and the aethel-auth revocation authority
    // in `trusted_revocation_signers`.
    let trusted_issuers = vec![TrustedIssuer {
        node_id: gov.node_id().to_string(),
        sig_public_key: gov.sig_public_key().to_vec(),
    }];
    let trusted_revokers = vec![
        TrustedIssuer {
            node_id: rev_erand.node_id().to_string(),
            sig_public_key: rev_erand.sig_public_key().to_vec(),
        },
        TrustedIssuer {
            node_id: "aethel-rev-authority".to_string(),
            sig_public_key: rev_authority_aethel.public_key(),
        },
    ];

    let registry = CredentialRegistry::with_clock(
        RegistryConfig::new(trusted_issuers, trusted_revokers),
        Arc::new(|| T0_MS + 1_000),
    )
    .unwrap();

    // Before the first revocation list is loaded, `RevokedKeys` MUST fail closed (`true`).
    let principal = AethelIdentity::generate(&[0x22; 64]).unwrap();
    let delegate_a = AethelIdentity::generate(&[0x33; 64]).unwrap();
    let delegate_b = AethelIdentity::generate(&[0x44; 64]).unwrap();
    let delegate_c = AethelIdentity::generate(&[0x55; 64]).unwrap();

    assert!(
        revoked(&registry, &delegate_a.public_key()),
        "unsynced registry must fail closed as revoked"
    );

    // Load an initial empty fresh revocation list (serial 1).
    let list1 =
        issue_revocation_list(&rev_erand, "mainnet", 1, T0_MS, T0_MS + 600_000, vec![]).unwrap();
    registry.apply_revocation_list(&list1, T0_MS).unwrap();

    // Register erand-nats credentials for delegate_a, delegate_b, and delegate_c using their
    // exact ML-DSA-65 public keys!
    let register_for = |node: &str, pk: &[u8]| {
        let c = issue_credential(
            &gov,
            node,
            pk,
            Permissions::self_issue_default("mainnet", node),
            T0_MS,
            900_000,
        )
        .unwrap();
        registry
            .register_credential(&c.encode(), T0_MS + 100)
            .unwrap()
    };
    let digest_a = register_for("node-a", &delegate_a.public_key());
    let digest_b = register_for("node-b", &delegate_b.public_key());
    let digest_c = register_for("node-c", &delegate_c.public_key());

    // Build aethel-auth delegations from `principal` to `delegate_a` and `delegate_b`.
    let principal_holder = Holder::new(&principal, AUDIENCE);
    let bounds = Bounds {
        actions: vec![b"gossip.publish".to_vec()],
        ..Bounds::default()
    };
    let del_a = principal_holder.delegate_to(
        delegate_a.public_key(),
        bounds.clone(),
        T0_SECS,
        T0_SECS + 900,
    );
    let del_b =
        principal_holder.delegate_to(delegate_b.public_key(), bounds, T0_SECS, T0_SECS + 900);
    let principals = vec![principal.public_key()];
    let no_revoked_dels: &[[u8; 32]] = &[];

    // Baseline: both delegations pass `aethel_auth::authorise` and credentials pass `erand-nats`.
    assert!(authorise(
        &del_a,
        AUDIENCE,
        &principals,
        &registry,
        no_revoked_dels,
        &delegate_a.public_key(),
        b"gossip.publish",
        None,
        T0_SECS + 1,
        false,
    )
    .is_ok());
    assert!(registry
        .check_credential_for_connect(&digest_a, T0_MS + 1_000)
        .is_ok());

    // --- Direction 1: Revoke `delegate_a` in `erand-nats` -> rejected in `aethel-auth`! ---
    let list2 = issue_revocation_list(
        &rev_erand,
        "mainnet",
        2,
        T0_MS + 500,
        T0_MS + 600_000,
        vec![RevokedKey::from_public_key(
            "node-a",
            &delegate_a.public_key(),
            T0_MS + 500,
        )],
    )
    .unwrap();
    registry.apply_revocation_list(&list2, T0_MS + 500).unwrap();

    assert_eq!(
        authorise(
            &del_a,
            AUDIENCE,
            &principals,
            &registry,
            no_revoked_dels,
            &delegate_a.public_key(),
            b"gossip.publish",
            None,
            T0_SECS + 1,
            false,
        ),
        Err(AuthError::Revoked),
        "revoking in erand-nats must immediately revoke in aethel-auth"
    );

    // --- Direction 2a: Self-revoke `delegate_b` in `aethel-auth` -> rejected in `erand-nats`! ---
    let holder_b = Holder::new(&delegate_b, AUDIENCE);
    let self_rev_b = holder_b.revoke_self(T0_SECS + 1);
    registry
        .apply_aethel_revocation(&self_rev_b, AUDIENCE)
        .expect("holder self-revocation must apply");

    assert_eq!(
        registry.check_credential_for_connect(&digest_b, T0_MS + 2_000),
        Err(AdmissionError::Revoked),
        "aethel-auth holder revocation must immediately revoke erand-nats credential"
    );
    assert_eq!(
        authorise(
            &del_b,
            AUDIENCE,
            &principals,
            &registry,
            no_revoked_dels,
            &delegate_b.public_key(),
            b"gossip.publish",
            None,
            T0_SECS + 2,
            false,
        ),
        Err(AuthError::Revoked)
    );

    // --- Direction 2b: Authority-revoke `delegate_c` in `aethel-auth` -> rejected in `erand-nats` & Callout! ---
    let auth_rev_c = revoke_as_authority(
        &rev_authority_aethel,
        delegate_c.public_key(),
        AUDIENCE,
        T0_SECS + 1,
    );
    // Wrong audience must be rejected without mutating state:
    assert_eq!(
        registry.apply_aethel_revocation(&auth_rev_c, b"https://wrong.example"),
        Err(AuthError::AudienceMismatch)
    );
    assert!(registry
        .check_credential_for_connect(&digest_c, T0_MS + 2_000)
        .is_ok());

    // Correct audience applies cleanly and revokes `node-c`:
    registry
        .apply_aethel_revocation(&auth_rev_c, AUDIENCE)
        .expect("trusted authority revocation must apply");
    assert_eq!(
        registry.check_credential_for_connect(&digest_c, T0_MS + 2_000),
        Err(AdmissionError::Revoked)
    );

    // Verify Callout also rejects a VAT1 token for `node-d` revoked via `aethel-auth`:
    let mut witan_d = NativeIdentity::generate().unwrap();
    let digest_d = register_for("node-d", witan_d.sig_public_key());
    let auth_rev_d = revoke_as_authority(
        &rev_authority_aethel,
        witan_d.sig_public_key().to_vec(),
        AUDIENCE,
        T0_SECS + 1,
    );
    registry
        .apply_aethel_revocation(&auth_rev_d, AUDIENCE)
        .unwrap();

    let server_signer = erand_nats::callout::InMemoryIssuerSigner::generate();
    let callout_issuer = erand_nats::callout::InMemoryIssuerSigner::generate();
    let audit = Arc::new(MemorySink::default());
    let callout = Callout::new(
        CalloutConfig::new(
            vec![erand_nats::callout::IssuerSigner::public_key(
                &server_signer,
            )],
            "APP",
            "mainnet",
        ),
        callout_issuer,
        registry.clone(),
        audit,
    );
    let pop_tok = hex::encode(
        build_token(
            &mut witan_d,
            digest_d,
            None,
            "mainnet",
            None,
            [5u8; 16],
            T0_MS + 2_000,
        )
        .unwrap(),
    );
    let req_jwt = jwt::encode(
        &server_signer,
        &json!({
            "jti": "rev-d",
            "iat": T0_SECS + 2,
            "iss": erand_nats::callout::IssuerSigner::public_key(&server_signer),
            "sub": "AUTH",
            "nats": {
                "type": "authorization_request",
                "version": 2,
                "server_id": {"id": "S1"},
                "user_key": "U1",
                "client_info": {"host": "10.0.0.1"},
                "connect_opts": {"auth_token": pop_tok}
            }
        }),
    )
    .unwrap();
    let resp = callout
        .handle(req_jwt.as_bytes(), T0_MS + 2_000)
        .expect("callout responds with error JWT");
    let decoded_resp = jwt::decode(resp.as_bytes()).unwrap();
    assert!(
        decoded_resp.claims["nats"]["error"].is_string(),
        "callout must reject key revoked via aethel-auth"
    );

    // Also verify standalone `RevocationRegistry` bidirectional aethel-auth support:
    let mut local_reg = RevocationRegistry::new();
    assert!(revoked(&local_reg, &delegate_b.public_key()));
    local_reg.mark_synced();
    assert!(!revoked(&local_reg, &delegate_b.public_key()));
    local_reg
        .apply_aethel_revocation(&self_rev_b, AUDIENCE, &[])
        .unwrap();
    assert!(revoked(&local_reg, &delegate_b.public_key()));
    assert!(local_reg.check("node-b", &delegate_b.public_key()).unwrap());
}
