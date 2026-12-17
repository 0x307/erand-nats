//! Runtime configuration schema for the erand-nats runtime.
//!
//! **Resolves IDR-3** (plan doc `00-index.md` §6): neither the architecture
//! nor security documents specify a config schema for the NATS Runtime
//! process/component analogous to `witan-gossip`'s `GossipConfig` JSON
//! schema. This module defines one, deliberately mirroring that existing
//! schema's shape and JSON-over-string convention (see
//! `witan-gossip`'s `gossip-protocol.wit` `gossip-init` doc comment)
//! so that a host wiring both components together has a consistent config
//! story rather than two unrelated conventions.

use serde::{Deserialize, Serialize};
use witan::CryptoProfile;

use crate::credential::DEFAULT_TTL_MS;
use crate::error::{CoreError, CoreResult};

/// erand-nats runtime configuration, deserialized from a JSON string via
/// [`NatsRuntimeConfig::from_json`] (mirrors `gossip-init`'s
/// `config-json: string` parameter convention).
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct NatsRuntimeConfig {
    /// Logical network identifier, used as the `{network}` token in every
    /// subject (architecture doc §6.1). E.g. `"testnet"`, `"mainnet"`.
    pub network: String,

    /// Current consensus epoch label, used as the `{epoch}` token for
    /// epoch-scoped gossip subjects. Distinct from the PQC `key_epoch`.
    pub epoch: String,

    /// Free-form key-epoch label for this node's erand-nats identity
    /// (rotation marker — see `crate::identity::Identity`).
    pub key_epoch: String,

    /// Deterministic identity seeds, hex-encoded. **MUST NOT be used in
    /// production** — reserved for reproducible test/staging environments,
    /// mirroring the equivalent constraint on `witan-gossip`'s
    /// `kem_seed_hex`/`sig_seed_hex`. `None` (the default) generates fresh
    /// random keys on every start.
    pub sig_seed_hex: Option<String>,
    pub kem_mlkem_seed_hex: Option<String>,

    /// NATS cluster leaf-endpoint URLs to attempt, in order
    /// (architecture doc §9.3 `nats-connect`'s `cluster-urls` parameter).
    pub cluster_urls: Vec<String>,

    /// Validator role, used to select the default subscription pattern set
    /// (architecture doc §6.2) and the default self-issued permission
    /// scope when no external issuer is configured.
    pub role: NodeRole,

    /// Default credential TTL in milliseconds (security doc §4.2
    /// recommends 900_000 for validators; longer for lower-sensitivity
    /// roles).
    pub credential_ttl_ms: u64,

    /// TCP connect timeout in milliseconds.
    pub connect_timeout_ms: u64,

    /// Interval between client-initiated `PING`s, in milliseconds
    /// (liveness / mesh-healing input, architecture doc §8.4).
    pub ping_interval_ms: u64,

    /// Maximum payload size in bytes this client will accept from the
    /// server without rejecting the message outright (defense against a
    /// malicious/misconfigured server; independent of the gossip
    /// component's own `max_message_bytes`).
    pub max_payload_bytes: usize,

    /// Whether to require the PQC AEAD Tunnel Mode (architecture doc §5.3
    /// Mode 2) for all traffic. `true` is the security-doc-recommended
    /// default from Phase 3 onward; `false` is provided only for
    /// early-development/loopback testing against a plaintext mock broker.
    ///
    /// **This field is enforced, not advisory** (see
    /// `docs/ARCHITECTURE.md` "IDR-ERN-8"): when `true`,
    /// `nats-transport::nats-connect` refuses to proceed unless
    /// `tunnel_peer_kem_public_key_json` is also set, and wraps 100% of
    /// the subsequent NATS wire byte stream (including the server's
    /// `INFO` greeting and the client's `CONNECT` frame) through
    /// [`crate::tunnel::Tunnel`] before any plaintext NATS bytes are
    /// sent/accepted.
    pub require_pqc_tunnel: bool,

    /// The known pure FIPS 203 ML-KEM-768 public key, JSON-encoded
    /// via `MlKem768PublicKey::to_json()`, of the NATS-cluster-facing
    /// endpoint (a "Sentinel", per architecture doc §4.4) this node will
    /// tunnel-key-exchange with immediately upon TCP connect, when
    /// `require_pqc_tunnel` is `true`.
    ///
    /// **Simplification, disclosed (IDR-ERN-8):** the architecture doc's
    /// §4.4 describes this key material as being obtained via a live,
    /// Sentinel-mediated 4-message PQC handshake run through
    /// `witan-gossip`'s own `handshake.rs` — reusing that protocol here
    /// would require either depending on `witan-gossip`'s internals or
    /// re-implementing it, both out of scope for this component per the
    /// task's "don't modify/duplicate witan-gossip" constraint. Instead,
    /// this field carries the peer's public key as a **pre-provisioned
    /// trust input** (config-supplied, exactly like `cluster_urls`
    /// already is) — a host wiring this component into a real deployment
    /// is expected to populate it from the same bootstrap/registry
    /// mechanism (e.g. `ERENDNATS_PEER_REGISTRY`) that supplies
    /// `cluster_urls`, rather than from a live handshake conducted by
    /// this crate itself.
    pub tunnel_peer_kem_public_key_json: Option<String>,

    /// Optional `1952`-byte (`3904`-hex-char) `ML-DSA-65` identity verification key of the
    /// pinned `aethel-sentinel` edge node. When configured alongside
    /// `tunnel_peer_kem_public_key_json`, `nats-connect` automatically upgrades from static
    /// `VST3` (`flags = 0x00`) to forward-secret single-use ephemeral `VFS3` offers
    /// (`flags = 0x01`), verifying the Sentinel's offer signatures against
    /// [`crate::pin::PinnedSentinels`].
    pub tunnel_sentinel_sig_public_key_hex: Option<String>,

    /// Optional `48`-byte (`96`-hex-char) `SLH-DSA-SHAKE-192f` identity verification key of the
    /// pinned `aethel-sentinel` edge node. When configured alongside
    /// `tunnel_sentinel_sig_public_key_hex`, `nats-connect` enforces strict dual-pinned
    /// (`ML-DSA-65` + `SLH-DSA-SHAKE-192f`) `VFS3` offer verification (`verify_require_dual`).
    pub tunnel_sentinel_slh_public_key_hex: Option<String>,

    /// Optional expected pure-PQC `node_id` (`sentinel_node_id_for` or `sentinel_dual_node_id_pqc`) for
    /// pinning the Sentinel when `tunnel_sentinel_sig_public_key_hex` is configured.
    pub tunnel_sentinel_node_id: Option<String>,

    /// Cryptographic digest/KDF profile (`PurePqc` `VST3`/`VFS3` `SHA3-512` + `SHAKE-256` by default,
    /// or `Hybrid` `VST2`/`VFS2` `SHA-256` + `HKDF-SHA256` bridge).
    pub crypto_profile: CryptoProfile,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[derive(Default)]
pub enum NodeRole {
    #[default]
    FullValidator,
    LightClient,
    ArchiveNode,
    Sentinel,
}

impl Default for NatsRuntimeConfig {
    fn default() -> Self {
        Self {
            network: "devnet".to_string(),
            epoch: "0".to_string(),
            key_epoch: "ephemeral-runtime".to_string(),
            sig_seed_hex: None,
            kem_mlkem_seed_hex: None,
            cluster_urls: Vec::new(),
            role: NodeRole::default(),
            credential_ttl_ms: DEFAULT_TTL_MS,
            connect_timeout_ms: 5_000,
            ping_interval_ms: 30_000,
            max_payload_bytes: 1_048_576,
            require_pqc_tunnel: true,
            tunnel_peer_kem_public_key_json: None,
            tunnel_sentinel_sig_public_key_hex: None,
            tunnel_sentinel_slh_public_key_hex: None,
            tunnel_sentinel_node_id: None,
            crypto_profile: CryptoProfile::PurePqc,
        }
    }
}

impl NatsRuntimeConfig {
    pub fn from_json(json: &str) -> CoreResult<Self> {
        serde_json::from_str(json).map_err(|e| CoreError::Json(e.to_string()))
    }

    pub fn to_json(&self) -> CoreResult<String> {
        serde_json::to_string(self).map_err(|e| CoreError::Json(e.to_string()))
    }

    /// Default subscription patterns for this config's `role`, per
    /// architecture doc §6.2.
    pub fn default_subscriptions(&self) -> Vec<String> {
        use crate::subjects::subscriptions;
        match self.role {
            NodeRole::FullValidator => subscriptions::full_validator(&self.network, &self.epoch),
            NodeRole::LightClient => subscriptions::light_client(&self.network, &self.epoch),
            NodeRole::ArchiveNode => subscriptions::archive_node(&self.network),
            NodeRole::Sentinel => subscriptions::sentinel(&self.network),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_config_round_trips_through_json() {
        let cfg = NatsRuntimeConfig::default();
        let json = cfg.to_json().unwrap();
        let decoded = NatsRuntimeConfig::from_json(&json).unwrap();
        assert_eq!(decoded.network, cfg.network);
        assert_eq!(decoded.role, cfg.role);
    }

    #[test]
    fn partial_json_uses_defaults_for_missing_fields() {
        let json = r#"{"network":"mainnet","cluster_urls":["nats://leaf1:4222"]}"#;
        let cfg = NatsRuntimeConfig::from_json(json).unwrap();
        assert_eq!(cfg.network, "mainnet");
        assert_eq!(cfg.cluster_urls, vec!["nats://leaf1:4222".to_string()]);
        // Fields omitted from the JSON fall back to `Default`.
        assert_eq!(cfg.epoch, "0");
        assert!(cfg.require_pqc_tunnel);
    }

    #[test]
    fn role_selects_expected_subscription_set() {
        let mut cfg = NatsRuntimeConfig {
            network: "net".to_string(),
            epoch: "7".to_string(),
            role: NodeRole::LightClient,
            ..Default::default()
        };
        let subs = cfg.default_subscriptions();
        assert_eq!(
            subs,
            vec![
                "erend.net.7.gossip.block-proposal".to_string(),
                "erend.net.7.gossip.finality-vote".to_string(),
            ]
        );

        cfg.role = NodeRole::ArchiveNode;
        assert_eq!(cfg.default_subscriptions(), vec!["erend.net.>".to_string()]);
    }
}
