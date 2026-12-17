//! Unified PQC-signed NATS authorization credential (`ErandNatsCredential`) and
//! scoped `NatsPermissions`, backed directly by the canonical [`crate::acl`] implementation.

use crate::error::{CoreError, CoreResult};
use crate::identity::Identity;

pub use crate::acl::credential::{
    verify_credential_with as verify_credential, Credential as ErandNatsCredential,
    CLOCK_SKEW_TOLERANCE_MS, CREDENTIAL_VERSION, DEFAULT_TTL_MS,
};
pub use crate::acl::error::CredentialError;
pub use crate::acl::permissions::Permissions as NatsPermissions;
pub use crate::acl::subject::subject_matches;

/// Issue (sign) a new [`ErandNatsCredential`] using an in-memory [`Identity`].
///
/// Delegates directly to [`crate::acl::issuer::issue_credential`] so there is a single
/// canonical credential representation, wire codec, and verification pipeline across `erand-nats`.
pub fn issue_credential(
    issuer: &Identity,
    subject_node_id: &str,
    subject_sig_public_key: &[u8],
    permissions: NatsPermissions,
    now_ms: u64,
    ttl_ms: u64,
) -> CoreResult<ErandNatsCredential> {
    crate::acl::issuer::issue_credential(
        issuer,
        subject_node_id,
        subject_sig_public_key,
        permissions,
        now_ms,
        ttl_ms,
    )
    .map_err(|e| CoreError::Signing(e.to_string()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::identity::ctx;

    fn always_trusted(_issuer: &str, _pk: &[u8]) -> bool {
        true
    }
    fn no_epoch_registered(_subject: &str) -> Option<String> {
        None
    }
    fn never_revoked(_subject: &str, _pk: &[u8]) -> Result<bool, String> {
        Ok(false)
    }

    #[test]
    fn trusted_issuer_check_must_bind_the_key_not_just_the_node_id() {
        let victim = Identity::generate("e1").unwrap();
        let attacker = Identity::generate("e1").unwrap();
        let attacker_pub = attacker.public().unwrap();

        let unsigned = ErandNatsCredential {
            version: CREDENTIAL_VERSION,
            subject_node_id: attacker_pub.node_id.clone(),
            subject_sig_public_key: attacker_pub.sig_public_key.clone(),
            issuer_node_id: victim.node_id().to_string(),
            issuer_sig_public_key: attacker_pub.sig_public_key.clone(),
            issued_at_ms: 1_000,
            expires_at_ms: 10_000_000,
            key_epoch: "e1".to_string(),
            permissions: NatsPermissions {
                publish_allow: vec![">".to_string()],
                subscribe_allow: vec![">".to_string()],
                ..Default::default()
            },
            signature: Vec::new(),
        };
        let canonical = unsigned.signing_bytes();
        let sig = attacker
            .sign_with_context(ctx::CREDENTIAL, &canonical)
            .unwrap();
        let forged = ErandNatsCredential {
            signature: sig.as_bytes().to_vec(),
            ..unsigned
        };

        let victim_pk = victim.public().unwrap().sig_public_key;
        let victim_id = victim.node_id().to_string();

        let bound = |issuer_id: &str, pk: &[u8]| issuer_id == victim_id && pk == victim_pk;
        assert_eq!(
            verify_credential(&forged, 2_000, bound, no_epoch_registered, never_revoked),
            Err(CredentialError::UntrustedIssuer)
        );

        let id_only = |issuer_id: &str, _pk: &[u8]| issuer_id == victim_id;
        assert!(
            verify_credential(&forged, 2_000, id_only, no_epoch_registered, never_revoked).is_ok()
        );
    }

    #[test]
    fn subject_wildcard_matching() {
        assert!(subject_matches(
            "erend.net.*.gossip.tx",
            "erend.net.7.gossip.tx"
        ));
        assert!(!subject_matches(
            "erend.net.*.gossip.tx",
            "erend.net.7.8.gossip.tx"
        ));
        assert!(subject_matches("erend.net.>", "erend.net.7.gossip.tx"));
        assert!(subject_matches("erend.net.>", "erend.net.anything"));
        assert!(!subject_matches("erend.net.>", "erend.other.7"));
        assert!(!subject_matches("erend.net.>", "erend.net"));
        assert!(!subject_matches("erend.>", "erend"));
        assert!(subject_matches(
            "erend.net.peers.n1.discovery",
            "erend.net.peers.n1.discovery"
        ));
    }

    #[test]
    fn trailing_wildcard_allow_does_not_grant_the_prefix_subject() {
        let perms = NatsPermissions::self_issue_default("net", "n1");
        assert!(perms.is_publish_allowed("erend.net.peers.n1.discovery"));
        assert!(!perms.is_publish_allowed("erend.net.peers.n1"));
    }

    #[test]
    fn deny_takes_precedence_over_allow() {
        let perms = NatsPermissions {
            publish_allow: vec!["erend.net.>".to_string()],
            publish_deny: vec!["erend.net.control.>".to_string()],
            ..Default::default()
        };
        assert!(perms.is_publish_allowed("erend.net.0.gossip.tx"));
        assert!(!perms.is_publish_allowed("erend.net.control.revocation"));
    }

    #[test]
    fn deny_by_default_unmatched_subject() {
        let perms = NatsPermissions {
            publish_allow: vec!["erend.net.0.gossip.tx".to_string()],
            ..Default::default()
        };
        assert!(!perms.is_publish_allowed("erend.net.0.gossip.block-proposal"));
    }

    #[test]
    fn issue_and_verify_credential_roundtrip() {
        let issuer = Identity::generate("epoch-1").unwrap();
        let subject = Identity::generate("epoch-1").unwrap();
        let subject_pub = subject.public().unwrap();

        let cred = issue_credential(
            &issuer,
            &subject_pub.node_id,
            &subject_pub.sig_public_key,
            NatsPermissions::self_issue_default("testnet", &subject_pub.node_id),
            1_000_000,
            DEFAULT_TTL_MS,
        )
        .unwrap();

        verify_credential(
            &cred,
            1_000_500,
            always_trusted,
            no_epoch_registered,
            never_revoked,
        )
        .unwrap();
    }

    #[test]
    fn verify_rejects_expired_credential() {
        let issuer = Identity::generate("epoch-1").unwrap();
        let subject_pub = issuer.public().unwrap();
        let cred = issue_credential(
            &issuer,
            &subject_pub.node_id,
            &subject_pub.sig_public_key,
            NatsPermissions::default(),
            1_000_000,
            1_000,
        )
        .unwrap();

        let far_future = 1_000_000 + 1_000 + CLOCK_SKEW_TOLERANCE_MS + 1;
        let err = verify_credential(
            &cred,
            far_future,
            always_trusted,
            no_epoch_registered,
            never_revoked,
        )
        .unwrap_err();
        assert_eq!(err, CredentialError::Expired);
    }

    #[test]
    fn verify_rejects_untrusted_issuer() {
        let issuer = Identity::generate("epoch-1").unwrap();
        let subject_pub = issuer.public().unwrap();
        let cred = issue_credential(
            &issuer,
            &subject_pub.node_id,
            &subject_pub.sig_public_key,
            NatsPermissions::default(),
            1_000_000,
            DEFAULT_TTL_MS,
        )
        .unwrap();

        let err = verify_credential(
            &cred,
            1_000_500,
            |_, _| false,
            no_epoch_registered,
            never_revoked,
        )
        .unwrap_err();
        assert_eq!(err, CredentialError::UntrustedIssuer);
    }

    #[test]
    fn verify_fails_closed_on_revocation_check_error() {
        let issuer = Identity::generate("epoch-1").unwrap();
        let subject_pub = issuer.public().unwrap();
        let cred = issue_credential(
            &issuer,
            &subject_pub.node_id,
            &subject_pub.sig_public_key,
            NatsPermissions::default(),
            1_000_000,
            DEFAULT_TTL_MS,
        )
        .unwrap();

        let err = verify_credential(
            &cred,
            1_000_500,
            always_trusted,
            no_epoch_registered,
            |_, _| Err("KV bucket unreachable".to_string()),
        )
        .unwrap_err();
        assert_eq!(err, CredentialError::RevocationUnavailable);
    }

    #[test]
    fn verify_rejects_tampered_permissions() {
        let issuer = Identity::generate("epoch-1").unwrap();
        let subject_pub = issuer.public().unwrap();
        let mut cred = issue_credential(
            &issuer,
            &subject_pub.node_id,
            &subject_pub.sig_public_key,
            NatsPermissions::default(),
            1_000_000,
            DEFAULT_TTL_MS,
        )
        .unwrap();

        cred.permissions
            .publish_allow
            .push("erend.net.>".to_string());

        let err = verify_credential(
            &cred,
            1_000_500,
            always_trusted,
            no_epoch_registered,
            never_revoked,
        )
        .unwrap_err();
        assert_eq!(err, CredentialError::SignatureInvalid);
    }

    #[test]
    fn bincode_roundtrip() {
        let issuer = Identity::generate("epoch-1").unwrap();
        let subject_pub = issuer.public().unwrap();
        let cred = issue_credential(
            &issuer,
            &subject_pub.node_id,
            &subject_pub.sig_public_key,
            NatsPermissions::default(),
            1_000_000,
            DEFAULT_TTL_MS,
        )
        .unwrap();
        let bytes = cred.to_bincode().unwrap();
        let decoded = ErandNatsCredential::from_bincode(&bytes).unwrap();
        assert_eq!(decoded.subject_node_id, cred.subject_node_id);
        assert_eq!(decoded.signature, cred.signature);
    }
}
