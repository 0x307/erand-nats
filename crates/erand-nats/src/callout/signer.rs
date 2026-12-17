//! Pure Post-Quantum [`IssuerSigner`]: custody of the `ML-DSA-65` callout issuer key
//! (in-memory, permission-checked seed file, or any external signer implementing [`IssuerSigner`]).
//!
//! Zero classical cryptography (`Ed25519` / NKeys completely eliminated).

use core::fmt;
use std::path::Path;

use pqc_sig::fips204::MlDsa65Keypair;
use rand::rngs::OsRng;
use zeroize::Zeroizing;

/// Native FIPS 204 domain-separation context for Auth Callout `ML-DSA-65` JWS/JWTs.
pub const CTX_CALLOUT_JWT: &[u8] = b"0x307:nats-auth-callout:jwt:v2";

/// Signer failure.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SignerError {
    /// Backend not implemented / not available.
    Unsupported(&'static str),
    /// Key material or HSM signing problem.
    Key(String),
}

impl fmt::Display for SignerError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Unsupported(w) => write!(f, "signer does not support: {w}"),
            Self::Key(m) => write!(f, "key error: {m}"),
        }
    }
}

impl std::error::Error for SignerError {}

/// Pure Post-Quantum `ML-DSA-65` signing oracle for Auth Callout tokens.
pub trait IssuerSigner: Send + Sync {
    /// Lowercase hex encoding of the 1952-byte `ML-DSA-65` public key (`3904` hex chars).
    fn public_key(&self) -> String;
    /// Produces a 3309-byte `ML-DSA-65` signature over `data` using [`CTX_CALLOUT_JWT`].
    fn sign(&self, data: &[u8]) -> Result<Vec<u8>, SignerError>;
}

/// `ML-DSA-65` issuer key held in memory.
pub struct InMemoryIssuerSigner {
    kp: MlDsa65Keypair,
    pk_hex: String,
}

impl fmt::Debug for InMemoryIssuerSigner {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("InMemoryIssuerSigner")
            .field("public_key_prefix", &&self.pk_hex[..16])
            .finish_non_exhaustive()
    }
}

impl InMemoryIssuerSigner {
    /// Restores an `ML-DSA-65` keypair from a 64-character hex 32-byte seed.
    pub fn from_seed(seed_hex: &str) -> Result<Self, SignerError> {
        let raw = Zeroizing::new(
            hex::decode(seed_hex.trim())
                .map_err(|e| SignerError::Key(format!("seed is not valid hex: {e}")))?,
        );
        Self::from_seed_bytes(&raw)
    }

    /// Restores an `ML-DSA-65` keypair from a 32-byte seed slice.
    pub fn from_seed_bytes(seed: &[u8]) -> Result<Self, SignerError> {
        let kp = MlDsa65Keypair::from_secret_key_bytes(seed)
            .map_err(|e| SignerError::Key(e.to_string()))?;
        let pk_hex = hex::encode(&kp.public_key().bytes);
        Ok(Self { kp, pk_hex })
    }

    /// Generates a fresh random `ML-DSA-65` issuer keypair.
    pub fn generate() -> Self {
        let kp = MlDsa65Keypair::generate(&mut OsRng).expect("ML-DSA-65 keygen");
        let pk_hex = hex::encode(&kp.public_key().bytes);
        Self { kp, pk_hex }
    }

    /// Exports the 32-byte seed as a zeroizing 64-character hex string.
    pub fn seed(&self) -> Zeroizing<String> {
        Zeroizing::new(hex::encode(self.kp.secret_key().as_bytes()))
    }
}

impl IssuerSigner for InMemoryIssuerSigner {
    fn public_key(&self) -> String {
        self.pk_hex.clone()
    }
    fn sign(&self, data: &[u8]) -> Result<Vec<u8>, SignerError> {
        self.kp
            .sign_ctx(&mut OsRng, CTX_CALLOUT_JWT, data)
            .map(|s| s.bytes)
            .map_err(|e| SignerError::Key(e.to_string()))
    }
}

/// `ML-DSA-65` seed read from a permission-checked file at startup.
#[derive(Debug)]
pub struct FileIssuerSigner(InMemoryIssuerSigner);

impl FileIssuerSigner {
    /// Loads a 64-hex-char `ML-DSA-65` seed file with single-handle size and permission checks.
    pub fn load(path: impl AsRef<Path>) -> Result<Self, SignerError> {
        {
            use std::io::Read;
            let file = std::fs::File::open(path.as_ref())
                .map_err(|e| SignerError::Key(format!("{}: {e}", path.as_ref().display())))?;
            let meta = file
                .metadata()
                .map_err(|e| SignerError::Key(format!("metadata: {e}")))?;
            if !meta.is_file() || meta.len() > 1024 {
                return Err(SignerError::Key(
                    "seed path must be a regular file <= 1024 bytes".into(),
                ));
            }
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                if meta.permissions().mode() & 0o077 != 0 {
                    return Err(SignerError::Key(
                        "seed file permissions too open (must be 0600 or 0400)".into(),
                    ));
                }
            }
            let mut buf = Zeroizing::new(Vec::with_capacity(128));
            file.take(1025)
                .read_to_end(&mut buf)
                .map_err(|e| SignerError::Key(format!("read: {e}")))?;
            if buf.len() > 1024 {
                return Err(SignerError::Key("seed file exceeds 1024 bytes".into()));
            }
            let text = std::str::from_utf8(&buf)
                .map_err(|_| SignerError::Key("seed file is not UTF-8".into()))?;
            Ok(Self(InMemoryIssuerSigner::from_seed(text)?))
        }
    }
}

impl IssuerSigner for FileIssuerSigner {
    fn public_key(&self) -> String {
        self.0.public_key()
    }
    fn sign(&self, data: &[u8]) -> Result<Vec<u8>, SignerError> {
        self.0.sign(data)
    }
}

/// Fail-closed HSM placeholder: refuses every signing call.
#[derive(Debug, Clone)]
pub struct HsmIssuerSigner {
    pk_hex: String,
}

impl HsmIssuerSigner {
    pub fn new(public_key_hex: impl Into<String>) -> Self {
        Self {
            pk_hex: public_key_hex.into(),
        }
    }
}

impl IssuerSigner for HsmIssuerSigner {
    fn public_key(&self) -> String {
        self.pk_hex.clone()
    }
    fn sign(&self, _data: &[u8]) -> Result<Vec<u8>, SignerError> {
        Err(SignerError::Unsupported(
            "HSM stub signer refuses all signing calls",
        ))
    }
}
