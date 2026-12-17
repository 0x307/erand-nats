//! Error types of the ACL/credential layer.

use core::fmt;

/// Strict-decoder failures for credentials, revocation lists and PoP structures.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CodecError {
    /// Input ended before the structure did.
    Truncated,
    /// Bytes left after the structure (non-canonical).
    TrailingBytes,
    /// A length prefix exceeds the field or remaining-input bound.
    LengthExceeded,
    /// A string is not valid UTF-8.
    InvalidUtf8,
    /// An `Option` tag other than 0/1, or another invalid discriminant.
    InvalidTag,
    /// A fixed-size field has the wrong size (public key, signature).
    InvalidSize,
    /// Total input exceeds the structure's size bound.
    TooLarge,
    /// Unsupported structure version.
    UnsupportedVersion(u8),
}

impl fmt::Display for CodecError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Truncated => f.write_str("truncated input"),
            Self::TrailingBytes => f.write_str("trailing bytes"),
            Self::LengthExceeded => f.write_str("length prefix exceeds bound"),
            Self::InvalidUtf8 => f.write_str("invalid UTF-8"),
            Self::InvalidTag => f.write_str("invalid tag"),
            Self::InvalidSize => f.write_str("invalid fixed-size field"),
            Self::TooLarge => f.write_str("input too large"),
            Self::UnsupportedVersion(v) => write!(f, "unsupported version {v}"),
        }
    }
}

impl std::error::Error for CodecError {}

/// Why a credential failed verification. Mirrors `erand_nats::CredentialError` (typed, never
/// collapsed into a `bool`) plus the structural failures our strict decoder adds.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CredentialError {
    /// Bytes are not a canonical credential.
    Malformed(CodecError),
    /// ML-DSA-65 signature invalid.
    SignatureInvalid,
    /// `(issuer_node_id, issuer_sig_public_key)` is not a trusted issuer (key-bound).
    UntrustedIssuer,
    /// `issued_at` is more than the clock-skew tolerance in the future.
    NotYetValid,
    /// `expires_at + skew < now`.
    Expired,
    /// Registered epoch for the subject differs.
    EpochMismatch,
    /// Subject key revoked.
    Revoked,
    /// Revocation state unknown or stale (fail closed).
    RevocationUnavailable,
    /// Signing failed (issuer side).
    Signing(String),
    /// `expires_at < issued_at` or other inconsistent fields.
    Inconsistent,
    /// A permission entry is not a valid subject pattern (e.g. empty token).
    InvalidPermissions,
}

impl fmt::Display for CredentialError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Malformed(e) => write!(f, "malformed credential: {e}"),
            Self::SignatureInvalid => f.write_str("signature verification failed"),
            Self::UntrustedIssuer => f.write_str("issuer is not trusted"),
            Self::NotYetValid => f.write_str("credential not yet valid"),
            Self::Expired => f.write_str("credential expired"),
            Self::EpochMismatch => f.write_str("key_epoch mismatch"),
            Self::Revoked => f.write_str("subject key revoked"),
            Self::RevocationUnavailable => {
                f.write_str("revocation state unavailable (fail closed)")
            }
            Self::Signing(m) => write!(f, "signing failed: {m}"),
            Self::Inconsistent => f.write_str("inconsistent credential fields"),
            Self::InvalidPermissions => f.write_str("invalid permission pattern"),
        }
    }
}

impl std::error::Error for CredentialError {}

impl CredentialError {
    /// Backwards-compatible alias for [`CredentialError::RevocationUnavailable`].
    #[allow(non_upper_case_globals)]
    pub const RevocationCheckUnavailable: Self = Self::RevocationUnavailable;
}

impl From<CodecError> for CredentialError {
    fn from(e: CodecError) -> Self {
        Self::Malformed(e)
    }
}

/// Failures of the signed revocation list.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RevocationError {
    /// Bytes are not a canonical list.
    Malformed(CodecError),
    /// Signature invalid.
    SignatureInvalid,
    /// Issuer is not a trusted issuer.
    UntrustedIssuer,
    /// Serial is lower than the currently applied serial (rollback).
    SerialRollback { current: u64, offered: u64 },
    /// Same serial but different content.
    SerialConflict(u64),
    /// A newer serial drops previously revoked entries while the policy requires cumulative lists.
    NotCumulative,
    /// `issued_at` is in the future beyond skew, or the list is already stale at `now`.
    NotFresh,
    /// Signing failed (issuer side).
    Signing(String),
}

impl fmt::Display for RevocationError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Malformed(e) => write!(f, "malformed revocation list: {e}"),
            Self::SignatureInvalid => f.write_str("revocation list signature invalid"),
            Self::UntrustedIssuer => f.write_str("revocation list issuer not trusted"),
            Self::SerialRollback { current, offered } => {
                write!(f, "serial rollback (current {current}, offered {offered})")
            }
            Self::SerialConflict(s) => write!(f, "conflicting content for serial {s}"),
            Self::NotCumulative => f.write_str("revocation list drops previously revoked entries"),
            Self::NotFresh => f.write_str("revocation list not fresh"),
            Self::Signing(m) => write!(f, "signing failed: {m}"),
        }
    }
}

impl std::error::Error for RevocationError {}

impl From<CodecError> for RevocationError {
    fn from(e: CodecError) -> Self {
        Self::Malformed(e)
    }
}

/// Why `CredentialRegistry::register_credential` refused a credential.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RegisterError {
    /// The credential itself failed verification.
    Credential(CredentialError),
    /// The subject already has a credential with this `key_epoch` but another key.
    KeyConflict,
    /// The registry lock is poisoned (fail closed).
    Unavailable,
    /// A trust-set change was refused (empty set, or a key / node id in both roles).
    TrustConfig(crate::acl::anchor::TrustConfigError),
}

impl fmt::Display for RegisterError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Credential(e) => write!(f, "credential rejected: {e}"),
            Self::KeyConflict => {
                f.write_str("subject already registered with a different key in this epoch")
            }
            Self::Unavailable => f.write_str("registry unavailable"),
            Self::TrustConfig(e) => write!(f, "trust configuration refused: {e}"),
        }
    }
}

impl std::error::Error for RegisterError {}

impl From<CredentialError> for RegisterError {
    fn from(e: CredentialError) -> Self {
        Self::Credential(e)
    }
}
