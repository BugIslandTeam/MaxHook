pub mod admission;
pub mod bootstrap;
pub mod exchange;
pub mod filter;
pub mod proof;
pub mod report_io;

use hpac_crypto::h2::H2Error;
pub use hpac_crypto::hmac_sha256;
use hpac_crypto::{self as crypto, HPACError};
use hpac_wire::inner::InnerError;
pub use hpac_wire::inner::{API_MAGIC, MAC_MAGIC};
use rand::seq::SliceRandom;
use thiserror::Error;

pub use admission::{AcceptToken, Credentials};
pub use bootstrap::{BootstrapExchangeMaterial, BootstrapRequest, BootstrapResponse};
pub use exchange::{
    ExchangeRequest, ExchangeResponse, ReportChannel, ReportKeyDeriver, ReportKeys, ResumeChannel,
    ResumeExchangeRequest, SessionReportKeyDeriver,
};
pub use filter::ClassFilter;
pub use proof::SessionProof;
pub use report_io::{ReportRequest, ReportResponse};

pub const PRODUCTION_HOST: &str = "security.mcbjd.net";
pub const PRODUCTION_BASE_URL: &str = "https://security.mcbjd.net";

pub const PRODUCTION_HOSTS: [&str; 10] = [
    "security.mcbjd.net",
    "security1.mcbjd.net",
    "security2.mcbjd.net",
    "security3.mcbjd.net",
    "security4.mcbjd.net",
    "security5.mcbjd.net",
    "security6.mcbjd.net",
    "security7.mcbjd.net",
    "security8.mcbjd.net",
    "security9.mcbjd.net",
];

pub const PRODUCTION_PORTS: [u16; 10] = [
    50443, 51443, 52443, 53443, 54443, 55443, 56443, 57443, 58443, 59443,
];

#[rustfmt::skip]
pub const PRODUCTION_ENDPOINTS: [(&str, &str); 100] = [
    ("security.mcbjd.net:50443", "https://security.mcbjd.net:50443"),
    ("security.mcbjd.net:51443", "https://security.mcbjd.net:51443"),
    ("security.mcbjd.net:52443", "https://security.mcbjd.net:52443"),
    ("security.mcbjd.net:53443", "https://security.mcbjd.net:53443"),
    ("security.mcbjd.net:54443", "https://security.mcbjd.net:54443"),
    ("security.mcbjd.net:55443", "https://security.mcbjd.net:55443"),
    ("security.mcbjd.net:56443", "https://security.mcbjd.net:56443"),
    ("security.mcbjd.net:57443", "https://security.mcbjd.net:57443"),
    ("security.mcbjd.net:58443", "https://security.mcbjd.net:58443"),
    ("security.mcbjd.net:59443", "https://security.mcbjd.net:59443"),
    ("security1.mcbjd.net:50443", "https://security1.mcbjd.net:50443"),
    ("security1.mcbjd.net:51443", "https://security1.mcbjd.net:51443"),
    ("security1.mcbjd.net:52443", "https://security1.mcbjd.net:52443"),
    ("security1.mcbjd.net:53443", "https://security1.mcbjd.net:53443"),
    ("security1.mcbjd.net:54443", "https://security1.mcbjd.net:54443"),
    ("security1.mcbjd.net:55443", "https://security1.mcbjd.net:55443"),
    ("security1.mcbjd.net:56443", "https://security1.mcbjd.net:56443"),
    ("security1.mcbjd.net:57443", "https://security1.mcbjd.net:57443"),
    ("security1.mcbjd.net:58443", "https://security1.mcbjd.net:58443"),
    ("security1.mcbjd.net:59443", "https://security1.mcbjd.net:59443"),
    ("security2.mcbjd.net:50443", "https://security2.mcbjd.net:50443"),
    ("security2.mcbjd.net:51443", "https://security2.mcbjd.net:51443"),
    ("security2.mcbjd.net:52443", "https://security2.mcbjd.net:52443"),
    ("security2.mcbjd.net:53443", "https://security2.mcbjd.net:53443"),
    ("security2.mcbjd.net:54443", "https://security2.mcbjd.net:54443"),
    ("security2.mcbjd.net:55443", "https://security2.mcbjd.net:55443"),
    ("security2.mcbjd.net:56443", "https://security2.mcbjd.net:56443"),
    ("security2.mcbjd.net:57443", "https://security2.mcbjd.net:57443"),
    ("security2.mcbjd.net:58443", "https://security2.mcbjd.net:58443"),
    ("security2.mcbjd.net:59443", "https://security2.mcbjd.net:59443"),
    ("security3.mcbjd.net:50443", "https://security3.mcbjd.net:50443"),
    ("security3.mcbjd.net:51443", "https://security3.mcbjd.net:51443"),
    ("security3.mcbjd.net:52443", "https://security3.mcbjd.net:52443"),
    ("security3.mcbjd.net:53443", "https://security3.mcbjd.net:53443"),
    ("security3.mcbjd.net:54443", "https://security3.mcbjd.net:54443"),
    ("security3.mcbjd.net:55443", "https://security3.mcbjd.net:55443"),
    ("security3.mcbjd.net:56443", "https://security3.mcbjd.net:56443"),
    ("security3.mcbjd.net:57443", "https://security3.mcbjd.net:57443"),
    ("security3.mcbjd.net:58443", "https://security3.mcbjd.net:58443"),
    ("security3.mcbjd.net:59443", "https://security3.mcbjd.net:59443"),
    ("security4.mcbjd.net:50443", "https://security4.mcbjd.net:50443"),
    ("security4.mcbjd.net:51443", "https://security4.mcbjd.net:51443"),
    ("security4.mcbjd.net:52443", "https://security4.mcbjd.net:52443"),
    ("security4.mcbjd.net:53443", "https://security4.mcbjd.net:53443"),
    ("security4.mcbjd.net:54443", "https://security4.mcbjd.net:54443"),
    ("security4.mcbjd.net:55443", "https://security4.mcbjd.net:55443"),
    ("security4.mcbjd.net:56443", "https://security4.mcbjd.net:56443"),
    ("security4.mcbjd.net:57443", "https://security4.mcbjd.net:57443"),
    ("security4.mcbjd.net:58443", "https://security4.mcbjd.net:58443"),
    ("security4.mcbjd.net:59443", "https://security4.mcbjd.net:59443"),
    ("security5.mcbjd.net:50443", "https://security5.mcbjd.net:50443"),
    ("security5.mcbjd.net:51443", "https://security5.mcbjd.net:51443"),
    ("security5.mcbjd.net:52443", "https://security5.mcbjd.net:52443"),
    ("security5.mcbjd.net:53443", "https://security5.mcbjd.net:53443"),
    ("security5.mcbjd.net:54443", "https://security5.mcbjd.net:54443"),
    ("security5.mcbjd.net:55443", "https://security5.mcbjd.net:55443"),
    ("security5.mcbjd.net:56443", "https://security5.mcbjd.net:56443"),
    ("security5.mcbjd.net:57443", "https://security5.mcbjd.net:57443"),
    ("security5.mcbjd.net:58443", "https://security5.mcbjd.net:58443"),
    ("security5.mcbjd.net:59443", "https://security5.mcbjd.net:59443"),
    ("security6.mcbjd.net:50443", "https://security6.mcbjd.net:50443"),
    ("security6.mcbjd.net:51443", "https://security6.mcbjd.net:51443"),
    ("security6.mcbjd.net:52443", "https://security6.mcbjd.net:52443"),
    ("security6.mcbjd.net:53443", "https://security6.mcbjd.net:53443"),
    ("security6.mcbjd.net:54443", "https://security6.mcbjd.net:54443"),
    ("security6.mcbjd.net:55443", "https://security6.mcbjd.net:55443"),
    ("security6.mcbjd.net:56443", "https://security6.mcbjd.net:56443"),
    ("security6.mcbjd.net:57443", "https://security6.mcbjd.net:57443"),
    ("security6.mcbjd.net:58443", "https://security6.mcbjd.net:58443"),
    ("security6.mcbjd.net:59443", "https://security6.mcbjd.net:59443"),
    ("security7.mcbjd.net:50443", "https://security7.mcbjd.net:50443"),
    ("security7.mcbjd.net:51443", "https://security7.mcbjd.net:51443"),
    ("security7.mcbjd.net:52443", "https://security7.mcbjd.net:52443"),
    ("security7.mcbjd.net:53443", "https://security7.mcbjd.net:53443"),
    ("security7.mcbjd.net:54443", "https://security7.mcbjd.net:54443"),
    ("security7.mcbjd.net:55443", "https://security7.mcbjd.net:55443"),
    ("security7.mcbjd.net:56443", "https://security7.mcbjd.net:56443"),
    ("security7.mcbjd.net:57443", "https://security7.mcbjd.net:57443"),
    ("security7.mcbjd.net:58443", "https://security7.mcbjd.net:58443"),
    ("security7.mcbjd.net:59443", "https://security7.mcbjd.net:59443"),
    ("security8.mcbjd.net:50443", "https://security8.mcbjd.net:50443"),
    ("security8.mcbjd.net:51443", "https://security8.mcbjd.net:51443"),
    ("security8.mcbjd.net:52443", "https://security8.mcbjd.net:52443"),
    ("security8.mcbjd.net:53443", "https://security8.mcbjd.net:53443"),
    ("security8.mcbjd.net:54443", "https://security8.mcbjd.net:54443"),
    ("security8.mcbjd.net:55443", "https://security8.mcbjd.net:55443"),
    ("security8.mcbjd.net:56443", "https://security8.mcbjd.net:56443"),
    ("security8.mcbjd.net:57443", "https://security8.mcbjd.net:57443"),
    ("security8.mcbjd.net:58443", "https://security8.mcbjd.net:58443"),
    ("security8.mcbjd.net:59443", "https://security8.mcbjd.net:59443"),
    ("security9.mcbjd.net:50443", "https://security9.mcbjd.net:50443"),
    ("security9.mcbjd.net:51443", "https://security9.mcbjd.net:51443"),
    ("security9.mcbjd.net:52443", "https://security9.mcbjd.net:52443"),
    ("security9.mcbjd.net:53443", "https://security9.mcbjd.net:53443"),
    ("security9.mcbjd.net:54443", "https://security9.mcbjd.net:54443"),
    ("security9.mcbjd.net:55443", "https://security9.mcbjd.net:55443"),
    ("security9.mcbjd.net:56443", "https://security9.mcbjd.net:56443"),
    ("security9.mcbjd.net:57443", "https://security9.mcbjd.net:57443"),
    ("security9.mcbjd.net:58443", "https://security9.mcbjd.net:58443"),
    ("security9.mcbjd.net:59443", "https://security9.mcbjd.net:59443"),
];

#[must_use]
pub fn shuffled_production_endpoints() -> Vec<(&'static str, &'static str)> {
    let mut endpoints = PRODUCTION_ENDPOINTS.to_vec();
    endpoints.shuffle(&mut rand::rng());
    endpoints
}

pub const PRODUCTION_SERVER_VERIFYING_KEY: [u8; 32] = [
    0x2c, 0x5e, 0x79, 0x40, 0xdf, 0x64, 0xcd, 0x1b, 0x8a, 0xc3, 0x0f, 0xf9, 0x1f, 0xce, 0x39, 0xd7,
    0xa7, 0x74, 0xb3, 0x45, 0x9f, 0x07, 0xf7, 0xf0, 0x4b, 0xab, 0x3f, 0xf8, 0x76, 0x8f, 0x2b, 0x46,
];

pub const REDEEM_PATH: &str = "/api/v3/session/bootstrap/redeem";
pub const EXCHANGE_PATH: &str = "/api/v3/session/exchange";
pub const REPORT_PATH: &str = "/api/v3/report";

pub const REDEEM_REQUEST_DOMAIN: &str = "hpac.v3.bootstrap.redeem.req";
pub const REDEEM_RESPONSE_DOMAIN: &str = "hpac.v3.bootstrap.redeem.resp";

pub const EXCHANGE_REQUEST_DOMAIN: &str = "hpac.v3.session.exchange.req";
pub const EXCHANGE_RESPONSE_DOMAIN: &str = "hpac.v3.session.exchange.resp";

pub const REPORT_REQUEST_DOMAIN: &str = "hpac.v3.session.report.req";
pub const REPORT_RESPONSE_DOMAIN: &str = "hpac.v3.session.report.resp";

pub const PROTOCOL_VERSION: &str = "v3";
pub const CLIENT_BUILD: &str = "native-v3.0";

#[derive(Debug, Error)]
pub enum ModelError {
    #[error("invalid {field}: expected {expected}")]
    InvalidField {
        field: &'static str,
        expected: &'static str,
    },

    #[error("empty required field: {0}")]
    EmptyField(&'static str),

    #[error("missing bootstrap field {0}")]
    MissingBootstrapField(&'static str),

    #[error("exchange response Ed25519 signature verification failed")]
    InvalidSignature,

    #[error("h2_cantor error: {0}")]
    H2(#[from] H2Error),

    #[error("crypto error: {0}")]
    Crypto(#[from] HPACError),

    #[error("inner packet error: {0}")]
    Inner(#[from] InnerError),

    #[error("JSON error: {0}")]
    JSON(#[from] serde_json::Error),
}

pub(crate) fn require_non_empty(fields: &[(&'static str, &str)]) -> Result<(), ModelError> {
    fields.iter().try_for_each(|&(name, val)| {
        (!val.is_empty())
            .then_some(())
            .ok_or(ModelError::EmptyField(name))
    })
}

pub(crate) fn require_hex(
    field: &'static str,
    value: &str,
    len: usize,
    expected: &'static str,
) -> Result<(), ModelError> {
    hpac_utils::encoding::is_hex_len(value, len)
        .then_some(())
        .ok_or(ModelError::InvalidField { field, expected })
}

pub(crate) fn decode_field_hex<const N: usize>(
    field: &'static str,
    raw: &str,
    expected: &'static str,
) -> Result<[u8; N], ModelError> {
    crypto::decode_hex_array(field, raw).map_err(|_| ModelError::InvalidField { field, expected })
}
