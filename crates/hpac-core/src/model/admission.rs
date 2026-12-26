use std::fmt;

use hpac_crypto as crypto;
use zeroize::Zeroize;

use crate::accept::{
    self, AcceptError, AdmissionPrefix, HPAC4_PREFIX, HPAC4Packet, HPAC5_PREFIX, HPAC5Packet,
    ParsedAdmission,
};

use super::{ModelError, require_hex};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AcceptToken(String);

impl AcceptToken {
    pub fn parse(value: impl Into<String>) -> Result<Self, ModelError> {
        let value = value.into();
        let prefix = AdmissionPrefix::detect(&value).ok_or(ModelError::InvalidField {
            field: "accept",
            expected: "HPAC5.<segments> or HPAC4.<segments>",
        })?;
        let min_len = match prefix {
            AdmissionPrefix::HPAC5 => HPAC5_PREFIX.len() + 1,
            AdmissionPrefix::HPAC4 => HPAC4_PREFIX.len() + 1,
        };

        if value.len() < min_len {
            return Err(ModelError::InvalidField {
                field: "accept",
                expected: "non-empty HPAC5/HPAC4 payload after prefix",
            });
        }
        if value.bytes().any(|b| b.is_ascii_control()) {
            return Err(ModelError::InvalidField {
                field: "accept",
                expected: "printable HPAC5/HPAC4 text",
            });
        }

        Ok(Self(value))
    }

    #[must_use]
    pub fn prefix(&self) -> AdmissionPrefix {
        AdmissionPrefix::detect(&self.0).expect("AcceptToken always has valid prefix")
    }

    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }

    #[must_use]
    pub fn into_inner(self) -> String {
        self.0
    }

    pub fn hpac5(&self) -> Result<HPAC5Packet, AcceptError> {
        HPAC5Packet::parse(&self.0)
    }

    pub fn hpac4(&self) -> Result<HPAC4Packet, AcceptError> {
        HPAC4Packet::parse(&self.0)
    }

    pub fn parse_admission(&self) -> Result<ParsedAdmission, AcceptError> {
        accept::parse_any(&self.0)
    }
}

#[derive(Clone, PartialEq, Eq)]
pub struct Credentials {
    pub kid: String,
    pub device_secret: String,
}

impl Drop for Credentials {
    fn drop(&mut self) {
        self.device_secret.zeroize();
    }
}

impl fmt::Debug for Credentials {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Credentials")
            .field("kid", &self.kid)
            .field("device_secret", &"[REDACTED]")
            .finish()
    }
}

impl Credentials {
    pub fn new(
        kid: impl Into<String>,
        device_secret: impl Into<String>,
    ) -> Result<Self, ModelError> {
        let (kid, device_secret) = (kid.into(), device_secret.into());
        require_hex("kid", &kid, 32, "32 hex characters")?;
        require_hex("device_secret", &device_secret, 64, "64 hex characters")?;
        Ok(Self {
            kid: kid.to_ascii_uppercase(),
            device_secret: device_secret.to_ascii_uppercase(),
        })
    }

    pub fn secret_bytes(&self) -> Result<[u8; 32], ModelError> {
        crypto::decode_secret(&self.device_secret).map_err(ModelError::Crypto)
    }

    #[must_use]
    pub fn from_bytes(kid: [u8; 16], device_secret: [u8; 32]) -> Self {
        Self {
            kid: hex::encode_upper(kid),
            device_secret: hex::encode_upper(device_secret),
        }
    }
}
