pub mod codec;
pub mod hpac4;
pub mod hpac5;
pub mod keys;
pub mod opener;

use hpac_crypto::HPACError;
use thiserror::Error;

pub use codec::{
    OpenedBootstrapTicket, decode_four_line_credentials, open_bootstrap_ticket,
    take_admission_bootstrap_context,
};
pub use hpac4::{
    HPAC4_PREFIX, HPAC4_V3_FLAGS_REQUIRED_MASK, HPAC4_V3_HEADER_LEN, HPAC4_V3_HEADER_VERSION,
    HPAC4_V3_KEY_IDS, HPAC4_V3_MAC_LEN, HPAC4_V3_NONCE_LEN, HPAC4_V3_WRAPPED_KEY_LEN, HPAC4Header,
    HPAC4Packet, apply_hpac4_kind_transform, open_hpac4_v3_bytes, seal_hpac4_v3_bytes,
};
pub use hpac5::{
    BootstrapTicketSpec, HPAC5_AAD_LEN, HPAC5_CLOCK_SKEW_TOLERANCE_MS, HPAC5_HEADER_LEN,
    HPAC5_HEADER_TTL_MS, HPAC5_HEADER_TYPES, HPAC5_HEADER_VERSION, HPAC5_NONCE_LEN, HPAC5_PREFIX,
    HPAC5_TAG_LEN, HPAC5Header, HPAC5Packet, HPAC5SealSpec, hpac5_aad,
    seal_production_bootstrap_ticket, seal_production_hpac5,
};
pub use keys::{
    HPAC4_MAC_KEYS, HPAC4_WRAP_KEYS, HPAC5_PRODUCTION_KEYS, hpac4_mac_key, hpac4_wrap_key,
    hpac5_production_key,
};
pub use opener::{
    AEADAdmissionConfiguration, AEADAdmissionOpener, AdmissionOpener, CredentialDecoder,
};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AdmissionPrefix {
    HPAC4,
    HPAC5,
}

impl AdmissionPrefix {
    #[must_use]
    pub fn detect(value: &str) -> Option<Self> {
        value
            .starts_with(HPAC5_PREFIX)
            .then_some(Self::HPAC5)
            .or_else(|| value.starts_with(HPAC4_PREFIX).then_some(Self::HPAC4))
    }

    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::HPAC4 => HPAC4_PREFIX,
            Self::HPAC5 => HPAC5_PREFIX,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ParsedAdmission {
    HPAC5(HPAC5Packet),
    HPAC4(HPAC4Packet),
}

impl ParsedAdmission {
    #[must_use]
    pub const fn prefix(&self) -> AdmissionPrefix {
        match self {
            Self::HPAC5(_) => AdmissionPrefix::HPAC5,
            Self::HPAC4(_) => AdmissionPrefix::HPAC4,
        }
    }
}

#[derive(Debug, Error)]
pub enum AcceptError {
    #[error("admission token must start with `HPAC5.` or `HPAC4.`")]
    UnsupportedPrefix,

    #[error("HPAC5 token must start with `HPAC5.`")]
    MissingHPAC5Prefix,

    #[error("HPAC4 token must start with `HPAC4.`")]
    MissingHPAC4Prefix,

    #[error("HPAC5 token must have exactly four dot-separated segments")]
    HPAC5SegmentCount,

    #[error("HPAC4 token must have five dot-separated segments")]
    HPAC4SegmentCount,

    #[error("admission {field} is not valid hex")]
    InvalidHex { field: &'static str },

    #[error("HPAC5 header must be 18 bytes")]
    HPAC5HeaderLength,

    #[error("HPAC4 v3 header must be 20 bytes")]
    HPAC4HeaderLength,

    #[error("admission nonce length is invalid")]
    NonceLength,

    #[error("HPAC4 v3 wrapped_key must be 32 bytes")]
    WrappedKeyLength,

    #[error("admission ciphertext is empty")]
    EmptyCiphertext,

    #[error("admission tag/mac length is invalid")]
    TagLength,

    #[error("HPAC5 header failed version/type/timestamp shape validation")]
    InvalidHPAC5HeaderShape,

    #[error("HPAC4 v3 header failed version/key_id/timestamp validation")]
    InvalidHPAC4HeaderShape,

    #[error("unknown {kind} key id {id}")]
    UnknownKeyId { kind: &'static str, id: u8 },

    #[error("HPAC4 v3 outer HMAC-SHA256 authentication failed")]
    HPAC4MACFailed,

    #[error("{context} HPAC4 flags=0x{flags:02x} rejected by bit 0x80 role check")]
    InvalidFlags { context: &'static str, flags: u8 },

    #[error(
        "HPAC5/HPAC4 timestamp mismatch: hpac5=({hpac5_issued_ms}, {hpac5_expires_ms}), hpac4=({hpac4_issued_ms}, {hpac4_expires_ms})"
    )]
    TimestampMismatch {
        hpac5_issued_ms: u64,
        hpac5_expires_ms: u64,
        hpac4_issued_ms: u64,
        hpac4_expires_ms: u64,
    },

    #[error("invalid admission plaintext: {0}")]
    InvalidPlaintext(&'static str),

    #[error(
        "HPAC5 token outside validity window: now={now_ms}, issued={issued_at_ms}, expires={expires_at_ms}"
    )]
    ExpiredToken {
        now_ms: u64,
        issued_at_ms: u64,
        expires_at_ms: u64,
    },

    #[error("HPAC5/HPAC4 crypto error: {0}")]
    Crypto(#[from] HPACError),

    #[error("HPAC5/HPAC4 model error: {0}")]
    Model(#[from] crate::model::ModelError),
}

pub(crate) fn split_exact<const N: usize>(input: &str, delim: char) -> Option<[&str; N]> {
    let mut iter = input.split(delim);
    let mut parts = [""; N];
    for slot in &mut parts {
        *slot = iter.next()?;
    }
    iter.next().is_none().then_some(parts)
}

pub(crate) fn decode_fixed<const N: usize>(
    value: &str,
    field: &'static str,
    len_err: AcceptError,
) -> Result<[u8; N], AcceptError> {
    hpac_crypto::decode_hex_array(field, value).map_err(|err| match err {
        HPACError::InvalidLength { .. } => len_err,
        _ => AcceptError::InvalidHex { field },
    })
}

pub(crate) fn decode_non_empty_hex(value: &str) -> Result<Vec<u8>, AcceptError> {
    let bytes = hex::decode(value).map_err(|_| AcceptError::InvalidHex {
        field: "ciphertext",
    })?;
    (!bytes.is_empty())
        .then_some(bytes)
        .ok_or(AcceptError::EmptyCiphertext)
}

pub(crate) fn encode_dot_hex(prefix: &str, segments: &[&[u8]]) -> String {
    let hex_len: usize = segments.iter().map(|s| s.len() * 2).sum();
    let dots = segments.len().saturating_sub(1);
    let mut out = String::with_capacity(prefix.len() + hex_len + dots);
    out.push_str(prefix);
    for (idx, seg) in segments.iter().enumerate() {
        if idx > 0 {
            out.push('.');
        }
        hpac_utils::encoding::encode_hex_into(seg, &mut out, false);
    }
    out
}

pub fn parse_any(value: &str) -> Result<ParsedAdmission, AcceptError> {
    match AdmissionPrefix::detect(value) {
        Some(AdmissionPrefix::HPAC5) => HPAC5Packet::parse(value).map(ParsedAdmission::HPAC5),
        Some(AdmissionPrefix::HPAC4) => HPAC4Packet::parse(value).map(ParsedAdmission::HPAC4),
        None => Err(AcceptError::UnsupportedPrefix),
    }
}
