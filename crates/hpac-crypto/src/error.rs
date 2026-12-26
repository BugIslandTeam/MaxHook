use hpac_utils::encoding::HexDecodeError;
use thiserror::Error;

#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum HPACError {
    #[error("invalid hex in {field}")]
    InvalidHex { field: &'static str },

    #[error("invalid length for {field}: expected {expected} bytes, got {actual}")]
    InvalidLength {
        field: &'static str,
        expected: usize,
        actual: usize,
    },

    #[error("unsupported envelope schema version: {0}")]
    UnsupportedVersion(u64),

    #[error("envelope kid mismatch: expected {expected}, got {actual}")]
    KIDMismatch { expected: String, actual: String },

    #[error("AEAD encryption failed")]
    Encrypt,

    #[error("AEAD decryption/authentication failed")]
    Decrypt,
}

impl From<HexDecodeError> for HPACError {
    fn from(err: HexDecodeError) -> Self {
        match err {
            HexDecodeError::InvalidHex { field } => Self::InvalidHex { field },
            HexDecodeError::InvalidLength {
                field,
                expected,
                actual,
            } => Self::InvalidLength {
                field,
                expected,
                actual,
            },
        }
    }
}
