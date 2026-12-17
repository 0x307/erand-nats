//! Subject taxonomy & message routing — architecture doc §6.1.
//!
//! `PayloadType` is defined locally in this crate (not imported from
//! `witan-gossip`) so that erand-nats has zero compile-time dependency on
//! the witan-gossip crate, per this project's constraint of not modifying
//! (or needing to depend on internals of) `witan-gossip`. The discriminant
//! values below are chosen to match the `payload-type-id: u8` convention
//! documented in `witan-gossip`'s `gossip-protocol.wit` `gossip-publish`
//! function (0=transaction .. 4=peer-discovery) purely so that a host
//! bridging both components does not need a translation table — this is a
//! wire-compatibility convenience, not a code dependency.

use serde::{Deserialize, Serialize};

use crate::error::{CoreError, CoreResult};

/// Discriminant for the gossip message payload, mirrored 1:1 with
/// `witan-gossip`'s `payload-type` enum by convention (see module docs).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[repr(u8)]
pub enum PayloadType {
    Transaction = 0,
    BlockProposal = 1,
    FinalityVote = 2,
    StateSync = 3,
    PeerDiscovery = 4,
}

impl PayloadType {
    pub fn from_u8(id: u8) -> CoreResult<Self> {
        match id {
            0 => Ok(Self::Transaction),
            1 => Ok(Self::BlockProposal),
            2 => Ok(Self::FinalityVote),
            3 => Ok(Self::StateSync),
            4 => Ok(Self::PeerDiscovery),
            other => Err(CoreError::InvalidInput(format!(
                "unknown payload-type-id: {other}"
            ))),
        }
    }

    pub fn as_u8(&self) -> u8 {
        *self as u8
    }

    /// Whether this payload type is JetStream-backed (durable) per
    /// architecture doc §7.1, vs. core-NATS-only (ephemeral).
    pub fn is_jetstream_backed(&self) -> bool {
        matches!(
            self,
            Self::BlockProposal | Self::FinalityVote | Self::StateSync
        )
    }
}

/// Map a `PayloadType` to its NATS subject, per architecture doc §6.1.
///
/// `node_id` is only consulted for [`PayloadType::PeerDiscovery`] (each
/// node publishes discovery announcements on its own subject).
pub fn payload_type_to_subject(
    pt: PayloadType,
    network: &str,
    epoch: &str,
    node_id: &str,
) -> String {
    match pt {
        PayloadType::Transaction => format!("erend.{network}.{epoch}.gossip.tx"),
        PayloadType::BlockProposal => format!("erend.{network}.{epoch}.gossip.block-proposal"),
        PayloadType::FinalityVote => format!("erend.{network}.{epoch}.gossip.finality-vote"),
        PayloadType::StateSync => format!("erend.{network}.{epoch}.gossip.state-sync"),
        PayloadType::PeerDiscovery => format!("erend.{network}.peers.{node_id}.discovery"),
    }
}

/// Extract the `PayloadType` from a concrete (non-wildcard) subject string,
/// if it matches the `erend.{network}.{epoch}.gossip.{type}` or
/// `erend.{network}.peers.{node_id}.discovery` shape.
pub fn subject_to_payload_type(subject: &str) -> Option<PayloadType> {
    let parts: Vec<&str> = subject.split('.').collect();
    if parts.len() < 2 || parts[0] != "erend" {
        return None;
    }
    if parts.len() >= 5 && parts[2] == "peers" && parts[4] == "discovery" {
        return Some(PayloadType::PeerDiscovery);
    }
    if parts.len() == 5 && parts[3] == "gossip" {
        return match parts[4] {
            "tx" => Some(PayloadType::Transaction),
            "block-proposal" => Some(PayloadType::BlockProposal),
            "finality-vote" => Some(PayloadType::FinalityVote),
            "state-sync" => Some(PayloadType::StateSync),
            _ => None,
        };
    }
    None
}

/// The control-plane subjects defined in architecture doc §6.1 that are not
/// per-payload-type gossip traffic.
pub mod control {
    pub fn revocation(network: &str) -> String {
        format!("erend.{network}.control.revocation")
    }

    pub fn security_advisory(network: &str) -> String {
        format!("erend.{network}.control.security-advisory")
    }

    pub fn quorum_request(network: &str, message_id_hex: &str) -> String {
        format!("erend.{network}.control.quorum.request.{message_id_hex}")
    }

    pub fn quorum_reply(network: &str, message_id_hex: &str, node_id: &str) -> String {
        format!("erend.{network}.control.quorum.reply.{message_id_hex}.{node_id}")
    }
}

/// Wildcard subscription patterns by validator role, per architecture doc
/// §6.2.
pub mod subscriptions {
    pub fn full_validator(network: &str, epoch: &str) -> Vec<String> {
        vec![format!("erend.{network}.{epoch}.gossip.>")]
    }

    pub fn light_client(network: &str, epoch: &str) -> Vec<String> {
        vec![
            format!("erend.{network}.{epoch}.gossip.block-proposal"),
            format!("erend.{network}.{epoch}.gossip.finality-vote"),
        ]
    }

    pub fn archive_node(network: &str) -> Vec<String> {
        vec![format!("erend.{network}.>")]
    }

    pub fn sentinel(network: &str) -> Vec<String> {
        vec![
            format!("erend.{network}.peers.*.discovery"),
            format!("erend.{network}.control.>"),
        ]
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn payload_type_roundtrip_ids() {
        for id in 0u8..=4 {
            let pt = PayloadType::from_u8(id).unwrap();
            assert_eq!(pt.as_u8(), id);
        }
        assert!(PayloadType::from_u8(5).is_err());
    }

    #[test]
    fn subject_mapping_gossip_types() {
        assert_eq!(
            payload_type_to_subject(PayloadType::Transaction, "testnet", "42", "n1"),
            "erend.testnet.42.gossip.tx"
        );
        assert_eq!(
            payload_type_to_subject(PayloadType::BlockProposal, "testnet", "42", "n1"),
            "erend.testnet.42.gossip.block-proposal"
        );
        assert_eq!(
            payload_type_to_subject(PayloadType::PeerDiscovery, "testnet", "42", "n1"),
            "erend.testnet.peers.n1.discovery"
        );
    }

    #[test]
    fn subject_to_payload_type_roundtrip() {
        for (pt, expect) in [
            (PayloadType::Transaction, "tx"),
            (PayloadType::BlockProposal, "block-proposal"),
            (PayloadType::FinalityVote, "finality-vote"),
            (PayloadType::StateSync, "state-sync"),
        ] {
            let subj = payload_type_to_subject(pt, "net", "1", "n1");
            assert!(subj.ends_with(expect));
            assert_eq!(subject_to_payload_type(&subj), Some(pt));
        }
        let discovery = payload_type_to_subject(PayloadType::PeerDiscovery, "net", "1", "n1");
        assert_eq!(
            subject_to_payload_type(&discovery),
            Some(PayloadType::PeerDiscovery)
        );
    }

    #[test]
    fn subject_to_payload_type_rejects_unknown() {
        assert_eq!(
            subject_to_payload_type("erend.net.1.gossip.unknown-type"),
            None
        );
        assert_eq!(subject_to_payload_type("not-erend.net.1.gossip.tx"), None);
    }

    #[test]
    fn jetstream_backing_matches_architecture_doc() {
        assert!(!PayloadType::Transaction.is_jetstream_backed());
        assert!(PayloadType::BlockProposal.is_jetstream_backed());
        assert!(PayloadType::FinalityVote.is_jetstream_backed());
        assert!(PayloadType::StateSync.is_jetstream_backed());
        assert!(!PayloadType::PeerDiscovery.is_jetstream_backed());
    }
}
