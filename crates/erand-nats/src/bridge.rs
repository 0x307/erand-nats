//! `erand-nats-bridge` interface implementation — PQC-native identity,
//! credential issuance/verification, subject taxonomy, and PQC AEAD
//! tunnel key exchange, using erand-nats's own decoupled ML-DSA-65 /
//! hybrid-KEM identity (see `docs/ARCHITECTURE.md` "IDR-ERN-1").

use crate::credential::{issue_credential, verify_credential, NatsPermissions};
use crate::identity::{self, ctx, Identity};
use crate::subjects::{payload_type_to_subject, subject_to_payload_type, PayloadType};
use crate::{CoreError, NatsRuntimeConfig};
use pqc_kem::types::{KemCiphertext, KemPublicKey};
use pqc_sig::types::{SigAlgorithm, Signature};

use crate::bindings::exports::erend::nats::erand_nats_bridge::Guest;
use crate::Component;

/// Current Unix time in milliseconds, sourced from `wasi:clocks/wall-clock`
/// directly (no `wstd`/async executor needed for a single synchronous
/// clock read — see `crate::sock` module docs for why this component
/// avoids `wstd` entirely).
fn now_ms() -> u64 {
    let dt = crate::bindings::wasi::clocks::wall_clock::now();
    dt.seconds
        .saturating_mul(1000)
        .saturating_add((dt.nanoseconds / 1_000_000) as u64)
}

impl Guest for Component {
    fn init(config_json: String) -> Result<(), String> {
        let config = NatsRuntimeConfig::from_json(&config_json).map_err(|e| e.to_string())?;

        let identity = match (&config.sig_seed_hex, &config.kem_mlkem_seed_hex) {
            (Some(sig_hex), Some(mlkem_hex)) => {
                let sig_seed = hex::decode(sig_hex).map_err(|e| format!("sig_seed_hex: {e}"))?;
                let mlkem_seed =
                    hex::decode(mlkem_hex).map_err(|e| format!("kem_mlkem_seed_hex: {e}"))?;
                Identity::from_seeds_with_profile(
                    &sig_seed,
                    &mlkem_seed,
                    config.key_epoch.clone(),
                    config.crypto_profile,
                )
                .map_err(|e| e.to_string())?
            }
            _ => Identity::generate_with_profile(config.key_epoch.clone(), config.crypto_profile)
                .map_err(|e| e.to_string())?,
        };

        crate::state::with_state(|state| {
            state.expire_pending_v3();
            if state.pending_v3.is_some() {
                return Err(
                    "disconnect the pending V3 tunnel before changing the configuration".into(),
                );
            }
            state.identity = Some(identity);
            state.config = Some(config);
            Ok(())
        })
    }

    fn get_identity() -> Result<String, String> {
        crate::state::with_state(|state| {
            let identity = state.identity.as_ref().ok_or("not initialized")?;
            let public = identity.public().map_err(|e| e.to_string())?;
            serde_json::to_string(&public).map_err(|e| e.to_string())
        })
    }

    fn issue_credential(
        subject_node_id: String,
        subject_sig_public_key: Vec<u8>,
        permissions_json: String,
        ttl_secs: u64,
    ) -> Result<Vec<u8>, String> {
        crate::state::with_state(|state| {
            let identity = state.identity.as_ref().ok_or("not initialized")?;
            let permissions: NatsPermissions =
                serde_json::from_str(&permissions_json).map_err(|e| e.to_string())?;
            let cred = issue_credential(
                identity,
                &subject_node_id,
                &subject_sig_public_key,
                permissions,
                now_ms(),
                ttl_secs.saturating_mul(1000),
            )
            .map_err(|e| e.to_string())?;
            cred.to_bincode().map_err(|e| e.to_string())
        })
    }

    fn verify_credential(
        credential_bytes: Vec<u8>,
        trusted_issuers: Vec<(String, Vec<u8>)>,
    ) -> Result<bool, String> {
        let cred = crate::credential::ErandNatsCredential::from_bincode(&credential_bytes)
            .map_err(|e| e.to_string())?;

        crate::state::with_state(|state| {
            // Both halves, deliberately. A credential carries the public key
            // its own signature is checked against, so matching the node id
            // alone accepts a credential minted by anyone who names a trusted
            // node as issuer. See crate::credential's
            // trusted_issuer_check_must_bind_the_key_not_just_the_node_id.
            let is_trusted = |issuer_node_id: &str, pk: &[u8]| {
                trusted_issuers
                    .iter()
                    .any(|(id, key)| id == issuer_node_id && key.as_slice() == pk)
            };
            let no_epoch_registry = |_subject: &str| None;
            let revocation_check = |node_id: &str, pk: &[u8]| state.revocation.check(node_id, pk);

            match verify_credential(
                &cred,
                now_ms(),
                is_trusted,
                no_epoch_registry,
                revocation_check,
            ) {
                Ok(()) => Ok(true),
                Err(_e) => Ok(false),
            }
        })
    }

    fn sign_auth_nonce(nonce: Vec<u8>) -> Result<Vec<u8>, String> {
        crate::state::with_state(|state| {
            let identity = state.identity.as_ref().ok_or("not initialized")?;
            let sig = identity
                .sign_with_context(ctx::AUTH_NONCE, &nonce)
                .map_err(|e| e.to_string())?;
            Ok(sig.as_bytes().to_vec())
        })
    }

    fn verify_auth_nonce(
        sig_public_key: Vec<u8>,
        nonce: Vec<u8>,
        signature: Vec<u8>,
    ) -> Result<bool, String> {
        let pk = identity::sig_public_key_from_bytes(&sig_public_key)
            .map_err(|e: CoreError| e.to_string())?;
        let sig = Signature::new(SigAlgorithm::MlDsa65, signature);
        Ok(identity::verify_with_context(&pk, ctx::AUTH_NONCE, &nonce, &sig).is_ok())
    }

    fn begin_tunnel_key_exchange(
        peer_kem_public_key_json: String,
    ) -> Result<(String, Vec<u8>), String> {
        crate::state::with_state(|state| {
            let identity = state.identity.as_ref().ok_or("not initialized")?;
            let peer_pub: KemPublicKey =
                serde_json::from_str(&peer_kem_public_key_json).map_err(|e| e.to_string())?;
            let (ciphertext, shared_secret) = identity
                .kem_encapsulate_to(&peer_pub)
                .map_err(|e| e.to_string())?;
            let tunnel_key = identity::derive_tunnel_key_for(identity.profile(), &shared_secret)
                .map_err(|e| e.to_string())?;
            let ct_json = serde_json::to_string(&ciphertext).map_err(|e| e.to_string())?;
            Ok((ct_json, tunnel_key.to_vec()))
        })
    }

    fn complete_tunnel_key_exchange(ciphertext_json: String) -> Result<Vec<u8>, String> {
        crate::state::with_state(|state| {
            let identity = state.identity.as_ref().ok_or("not initialized")?;
            let ciphertext: KemCiphertext =
                serde_json::from_str(&ciphertext_json).map_err(|e| e.to_string())?;
            let shared_secret = identity
                .kem_decapsulate(&ciphertext)
                .map_err(|e| e.to_string())?;
            let tunnel_key = identity::derive_tunnel_key_for(identity.profile(), &shared_secret)
                .map_err(|e| e.to_string())?;
            Ok(tunnel_key.to_vec())
        })
    }

    fn payload_type_to_subject(
        payload_type_id: u8,
        network: String,
        epoch: String,
        node_id: String,
    ) -> Result<String, String> {
        let pt = PayloadType::from_u8(payload_type_id).map_err(|e| e.to_string())?;
        Ok(payload_type_to_subject(pt, &network, &epoch, &node_id))
    }

    fn subject_to_payload_type(subject: String) -> Option<u8> {
        subject_to_payload_type(&subject).map(|pt| pt.as_u8())
    }

    fn record_revocation(node_id: String, sig_public_key: Vec<u8>) -> Result<(), String> {
        crate::state::with_state(|state| {
            state.revocation.record(&node_id, &sig_public_key);
            Ok(())
        })
    }

    fn mark_revocation_synced() -> Result<(), String> {
        crate::state::with_state(|state| {
            state.revocation.mark_synced();
            Ok(())
        })
    }

    fn check_revocation(node_id: String, sig_public_key: Vec<u8>) -> Result<bool, String> {
        crate::state::with_state(|state| state.revocation.check(&node_id, &sig_public_key))
    }
}
