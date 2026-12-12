//! error types.

use core::fmt;

/// signature verification or key parsing error.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    /// signature verification failed.
    ///
    /// intentionally does not reveal which component (ed25519 or falcon) failed.
    VerificationFailed,
    /// invalid ed25519 key bytes.
    InvalidEd25519Key,
    /// ed25519 public key is of small order.
    ///
    /// such a key would make the ed25519 half of the hybrid signature vacuous,
    /// so it is rejected at parse time rather than accepted and relied upon.
    WeakEd25519Key,
    /// invalid falcon key bytes.
    InvalidFalconKey,
    /// invalid ml-kem key bytes (non-canonical encoding).
    InvalidMlKemKey,
    /// invalid signature bytes.
    InvalidSignature,
    /// invalid key length.
    InvalidLength,
    /// falcon signing failed (a corrupted or inconsistent signing key)
    SigningFailed,
    /// AEAD encryption failed.
    EncryptionFailed,
    /// AEAD decryption failed (wrong key, corrupted ciphertext, or tampered data).
    DecryptionFailed,
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Error::VerificationFailed => write!(f, "signature verification failed"),
            Error::InvalidEd25519Key => write!(f, "invalid ed25519 key"),
            Error::WeakEd25519Key => write!(f, "ed25519 key is of small order"),
            Error::InvalidFalconKey => write!(f, "invalid falcon key"),
            Error::InvalidMlKemKey => write!(f, "invalid ml-kem key"),
            Error::InvalidSignature => write!(f, "invalid signature"),
            Error::InvalidLength => write!(f, "invalid length"),
            Error::SigningFailed => write!(f, "signing failed"),
            Error::EncryptionFailed => write!(f, "encryption failed"),
            Error::DecryptionFailed => write!(f, "decryption failed"),
        }
    }
}

#[cfg(feature = "std")]
impl std::error::Error for Error {}
