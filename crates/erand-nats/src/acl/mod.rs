//! Unified NATS identity binding, role ACLs, split governance trust anchors, `key_epoch`
//! rotation, fail-closed revocation lists, `VAT2` (`PurePqc` `SHA3-512`) and `VAT1` (`Hybrid`
//! `SHA-256`) `ML-DSA-65` Proof-of-Possession connect tokens, `SLH-DSA-SHAKE-192f` (`PurePqc`
//! default) / `SLH-DSA-SHA2-192f` (`Hybrid` bridge) stateless hash-based control-plane proofs,
//! and `vsa2|` Sentinel source-IP assertions (absorbed from `aethel-nats-acl` into `erand-nats 0.2.0`).

mod codec;

pub mod anchor;
pub mod control_proof;
pub mod credential;
pub mod error;
pub mod issuer;
pub mod js;
pub mod key_epoch;
pub mod peer_record;
pub mod permissions;
pub mod pop;
pub mod registry;
pub mod release;
pub mod revocation;
pub mod roles;
pub mod sigctx;
pub mod source;
pub mod subject;

pub use anchor::{
    load_anchor, load_anchor_file, render_anchor, validate_trust_sets, Anchor, AnchorError,
    SignerRole, TrustConfigError,
};
pub use credential::{
    verify_credential, verify_credential_with, Credential, TrustedIssuer, CLOCK_SKEW_TOLERANCE_MS,
    CREDENTIAL_VERSION, DEFAULT_TTL_MS,
};
pub use error::{CodecError, CredentialError, RegisterError, RevocationError};
pub use issuer::{
    issue_credential, issue_credential_default_ttl, issue_credential_with_epoch,
    issue_revocation_list, issue_revocation_list_with_profile, CredentialSigner, FileIssuer,
    HsmStubSigner, InMemoryIssuer, SignerError,
};
#[cfg(feature = "hybrid")]
pub use peer_record::derive_node_id_hybrid;
pub use peer_record::{
    decode_announcement, derive_node_id, derive_node_id_for, derive_node_id_pqc,
    encode_announcement, AnnounceError, Generation, KeyGeneration, PeerRecord,
};
pub use permissions::Permissions;
pub use registry::{CredentialRegistry, RegistryConfig, DEFAULT_ROTATION_GRACE_MS};
pub use revocation::{
    RevocationList, RevocationPolicy, RevocationState, RevokedKey, REVOCATION_LIST_VERSION,
    REVOCATION_LIST_VERSION_HYBRID, REVOCATION_LIST_VERSION_PQC,
};
pub use roles::{Role, RoleParams};
pub use subject::{pattern_covers, patterns_overlap, subject_matches};
