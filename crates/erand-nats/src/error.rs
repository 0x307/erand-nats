//! Error types for the erand-nats core logic crate.

/// All errors that can be produced by this crate's pure-logic modules.
#[derive(Debug, thiserror::Error)]
pub enum CoreError {
    /// The NATS wire protocol codec encountered malformed or incomplete input.
    #[error("protocol error: {0}")]
    Protocol(String),

    /// A protocol line/frame was well-formed as text but its JSON payload
    /// (e.g. an `INFO` or `CONNECT` argument) failed to parse.
    #[error("protocol json error: {0}")]
    ProtocolJson(String),

    /// A PQC signing operation failed.
    #[error("signing error: {0}")]
    Signing(String),

    /// A PQC signature verification failed (invalid signature, wrong key, or
    /// malformed input).
    #[error("verification failed: {0}")]
    VerificationFailed(String),

    /// A PQC KEM operation (encapsulate/decapsulate) failed.
    #[error("kem error: {0}")]
    Kem(String),

    /// A credential failed validation for a reason other than signature
    /// invalidity (expired, not-yet-valid, unrecognized issuer, revoked,
    /// epoch mismatch, etc.) — see [`crate::credential::CredentialError`]
    /// for the fully-typed variant used by `verify_credential`.
    #[error("credential invalid: {0}")]
    CredentialInvalid(String),

    /// Bincode (de)serialization of a signed structure failed.
    #[error("serialization error: {0}")]
    Serialization(String),

    /// JSON (de)serialization failed.
    #[error("json error: {0}")]
    Json(String),

    /// An input parameter was invalid (wrong length, out-of-range value,
    /// malformed hex, etc.).
    #[error("invalid input: {0}")]
    InvalidInput(String),

    /// The requested subject does not map to a known `PayloadType`.
    #[error("unknown subject: {0}")]
    UnknownSubject(String),

    /// A revocation-registry lookup failed *closed* (per security doc §5.4,
    /// "fail-closed" requirement) — this is returned when the check itself
    /// could not be completed, as distinct from "checked, not found".
    #[error("revocation check unavailable (fail-closed): {0}")]
    RevocationCheckUnavailable(String),
}

pub type CoreResult<T> = Result<T, CoreError>;
