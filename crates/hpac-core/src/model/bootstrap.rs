use hpac_crypto as crypto;
use serde::{Deserialize, Serialize};

use crate::accept::{self, AdmissionPrefix};

use super::{CLIENT_BUILD, ModelError, require_hex, require_non_empty};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BootstrapRequest {
    pub bootstrap_handle: String,
    pub client_build: String,
}

#[derive(Serialize)]
struct WireBootstrapRequest<'a> {
    bootstrap_handle: &'a str,
    client_build: &'a str,
    sv: u64,
}

impl BootstrapRequest {
    #[must_use]
    pub fn generate() -> Self {
        Self {
            bootstrap_handle: hex::encode_upper(rand::random::<[u8; 32]>()),
            client_build: CLIENT_BUILD.to_owned(),
        }
    }

    pub fn new(bootstrap_handle: impl Into<String>) -> Result<Self, ModelError> {
        let handle = bootstrap_handle.into();
        require_hex("bootstrap_handle", &handle, 64, "64 hex characters")?;
        Ok(Self {
            bootstrap_handle: handle,
            client_build: CLIENT_BUILD.to_owned(),
        })
    }

    pub fn to_json(&self) -> Result<String, ModelError> {
        let wire = WireBootstrapRequest {
            bootstrap_handle: &self.bootstrap_handle,
            client_build: &self.client_build,
            sv: 3,
        };
        Ok(serde_json::to_string(&wire)?)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BootstrapResponse {
    pub bootstrap_ticket: String,
    #[serde(default)]
    pub bootstrap_id: String,
    #[serde(default)]
    pub bootstrap_issued_at: u64,
    #[serde(default)]
    pub bootstrap_expires_at: u64,
    #[serde(default)]
    pub bootstrap_binding_hash: String,
    #[serde(default)]
    pub exchange_ticket: String,
    #[serde(default)]
    pub exchange_secret: String,
    #[serde(flatten)]
    pub extra: serde_json::Map<String, serde_json::Value>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BootstrapExchangeMaterial {
    pub bootstrap_id: String,
    pub bootstrap_issued_at: u64,
    pub bootstrap_expires_at: u64,
    pub bootstrap_binding_hash: String,
    pub exchange_ticket: String,
}

impl BootstrapResponse {
    pub fn from_wire_json(raw_json: &str) -> Result<Self, ModelError> {
        let mut resp: Self = serde_json::from_str(raw_json)?;
        if AdmissionPrefix::detect(resp.bootstrap_ticket.trim()).is_some() {
            let opened = accept::open_bootstrap_ticket(&resp.bootstrap_ticket).map_err(|_| {
                ModelError::InvalidField {
                    field: "bootstrap_ticket",
                    expected: "valid 4-line HPAC5/HPAC4 bootstrap ticket",
                }
            })?;
            resp.exchange_ticket = opened.exchange_ticket;
            resp.bootstrap_id = opened.bootstrap_id;
            resp.exchange_secret = opened.exchange_secret;
            resp.bootstrap_binding_hash = opened.bootstrap_binding_hash;
            resp.bootstrap_issued_at = opened.bootstrap_issued_at;
            resp.bootstrap_expires_at = opened.bootstrap_expires_at;
        }
        resp.validate()?;
        Ok(resp)
    }

    pub fn validate(&self) -> Result<(), ModelError> {
        require_non_empty(&[
            ("bootstrap_ticket", &self.bootstrap_ticket),
            ("bootstrap_id", &self.bootstrap_id),
            ("bootstrap_binding_hash", &self.bootstrap_binding_hash),
            ("exchange_ticket", &self.exchange_ticket),
            ("exchange_secret", &self.exchange_secret),
        ])?;

        if self.bootstrap_expires_at <= self.bootstrap_issued_at {
            return Err(ModelError::InvalidField {
                field: "bootstrap_expires_at",
                expected: "timestamp strictly greater than bootstrap_issued_at",
            });
        }

        self.exchange_secret_bytes().map(|_| ())
    }

    pub fn exchange_material(&self) -> Result<BootstrapExchangeMaterial, ModelError> {
        self.validate()?;
        Ok(BootstrapExchangeMaterial {
            bootstrap_id: self.bootstrap_id.clone(),
            bootstrap_issued_at: self.bootstrap_issued_at,
            bootstrap_expires_at: self.bootstrap_expires_at,
            bootstrap_binding_hash: self.bootstrap_binding_hash.clone(),
            exchange_ticket: self.exchange_ticket.clone(),
        })
    }

    pub fn exchange_secret_bytes(&self) -> Result<[u8; 32], ModelError> {
        crypto::decode_secret(&self.exchange_secret).map_err(ModelError::Crypto)
    }
}
