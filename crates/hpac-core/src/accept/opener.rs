use std::fmt;

use zeroize::Zeroize;

use crate::model::Credentials;

use super::codec::decode_four_line_credentials;
use super::hpac4::{HPAC4Packet, open_hpac4_v3_bytes};
use super::hpac5::{HPAC5Packet, open_hpac5_inner_hpac4};
use super::{AcceptError, ParsedAdmission};

pub type CredentialDecoder = fn(&[u8]) -> Result<Credentials, AcceptError>;

pub trait AdmissionOpener {
    fn open_hpac5(&self, packet: &HPAC5Packet) -> Result<Credentials, AcceptError>;
    fn open_hpac4(&self, packet: &HPAC4Packet) -> Result<Credentials, AcceptError>;

    fn open(&self, admission: &ParsedAdmission) -> Result<Credentials, AcceptError> {
        match admission {
            ParsedAdmission::HPAC5(packet) => self.open_hpac5(packet),
            ParsedAdmission::HPAC4(packet) => self.open_hpac4(packet),
        }
    }
}

#[derive(Clone, PartialEq, Eq)]
pub struct AEADAdmissionConfiguration {
    pub build_source: String,
}

impl Default for AEADAdmissionConfiguration {
    fn default() -> Self {
        Self::production_default()
    }
}

impl fmt::Debug for AEADAdmissionConfiguration {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AEADAdmissionConfiguration")
            .field("keys", &"[REDACTED]")
            .field("build_source", &self.build_source)
            .finish()
    }
}

impl AEADAdmissionConfiguration {
    #[must_use]
    pub fn production_default() -> Self {
        Self {
            build_source: "MaxHook.x64.dll!0x3eed80 (HPAC5+HPAC4 v3 production)".to_owned(),
        }
    }

    #[must_use]
    pub fn with_build_source(mut self, source: impl Into<String>) -> Self {
        self.build_source = source.into();
        self
    }
}

#[derive(Clone)]
pub struct AEADAdmissionOpener {
    configuration: AEADAdmissionConfiguration,
    decoder: CredentialDecoder,
}

impl fmt::Debug for AEADAdmissionOpener {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AEADAdmissionOpener")
            .field("configuration", &self.configuration)
            .finish_non_exhaustive()
    }
}

impl Default for AEADAdmissionOpener {
    fn default() -> Self {
        Self::production_default()
    }
}

impl AEADAdmissionOpener {
    #[must_use]
    pub fn new(configuration: AEADAdmissionConfiguration) -> Self {
        Self {
            configuration,
            decoder: decode_four_line_credentials,
        }
    }

    #[must_use]
    pub fn production_default() -> Self {
        Self::new(AEADAdmissionConfiguration::production_default())
    }

    #[must_use]
    pub const fn with_decoder(mut self, decoder: CredentialDecoder) -> Self {
        self.decoder = decoder;
        self
    }

    #[must_use]
    pub const fn configuration(&self) -> &AEADAdmissionConfiguration {
        &self.configuration
    }

    fn decode_checked(
        &self,
        is_admission: bool,
        flags: u8,
        mut pt: Vec<u8>,
    ) -> Result<Credentials, AcceptError> {
        let res = if is_admission {
            (self.decoder)(&pt)
        } else {
            Err(AcceptError::InvalidFlags {
                context: "admission",
                flags,
            })
        };
        pt.zeroize();
        res
    }
}

impl AdmissionOpener for AEADAdmissionOpener {
    fn open_hpac5(&self, packet: &HPAC5Packet) -> Result<Credentials, AcceptError> {
        let (obs4, pt4) = open_hpac5_inner_hpac4(packet)?;
        self.decode_checked(obs4.is_admission_handle(), obs4.flags, pt4)
    }

    fn open_hpac4(&self, packet: &HPAC4Packet) -> Result<Credentials, AcceptError> {
        let (obs4, pt) = open_hpac4_v3_bytes(packet)?;
        self.decode_checked(obs4.is_admission_handle(), obs4.flags, pt)
    }
}
