use std::fmt;

use ed25519_dalek::{Signature, Verifier, VerifyingKey};
use hpac_crypto::h2::H2Cantor;
use hpac_crypto::{self as crypto, hmac_sha256, hmac_sha256_slices};
use serde::{Deserialize, Serialize};
use subtle::ConstantTimeEq;
use zeroize::{Zeroize, Zeroizing};

use super::bootstrap::BootstrapResponse;
use super::filter::ClassFilter;
use super::proof::SessionProof;
use super::{CLIENT_BUILD, ModelError, decode_field_hex, require_non_empty};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExchangeRequest {
    pub bootstrap_binding_hash: String,
    pub bootstrap_expires_at: u64,
    pub bootstrap_id: String,
    pub bootstrap_issued_at: u64,
    pub client_build: String,
    pub client_nonce: String,
    pub exchange_proof: String,
    pub exchange_ticket: String,
    pub h2_cantor: String,
    pub public_key: String,
}

#[derive(Serialize)]
struct WireExchangeRequest<'a> {
    bootstrap_binding_hash: &'a str,
    bootstrap_expires_at: u64,
    bootstrap_id: &'a str,
    bootstrap_issued_at: u64,
    client_build: &'a str,
    client_nonce: &'a str,
    exchange_proof: &'a str,
    exchange_ticket: &'a str,
    h2_cantor: &'a str,
    public_key: &'a str,
    sv: u64,
}

impl ExchangeRequest {
    pub fn from_bootstrap(
        response: &BootstrapResponse,
        client_nonce: impl Into<String>,
        public_key: impl Into<String>,
        h2_cantor: impl Into<String>,
    ) -> Result<Self, ModelError> {
        let material = response.exchange_material()?;
        let mac_key = Zeroizing::new(response.exchange_secret_bytes()?);
        let (client_nonce, public_key, h2_cantor) =
            (client_nonce.into(), public_key.into(), h2_cantor.into());
        let _ = H2Cantor::parse(&h2_cantor)?;
        let exchange_proof = SessionProof::exchange_hex(
            &mac_key,
            &material,
            CLIENT_BUILD,
            &public_key,
            &client_nonce,
        );
        Ok(Self {
            bootstrap_binding_hash: material.bootstrap_binding_hash,
            bootstrap_expires_at: material.bootstrap_expires_at,
            bootstrap_id: material.bootstrap_id,
            bootstrap_issued_at: material.bootstrap_issued_at,
            client_build: CLIENT_BUILD.to_owned(),
            client_nonce,
            exchange_proof,
            exchange_ticket: material.exchange_ticket,
            h2_cantor,
            public_key,
        })
    }

    pub fn to_json(&self) -> Result<String, ModelError> {
        let wire = WireExchangeRequest {
            bootstrap_binding_hash: &self.bootstrap_binding_hash,
            bootstrap_expires_at: self.bootstrap_expires_at,
            bootstrap_id: &self.bootstrap_id,
            bootstrap_issued_at: self.bootstrap_issued_at,
            client_build: &self.client_build,
            client_nonce: &self.client_nonce,
            exchange_proof: &self.exchange_proof,
            exchange_ticket: &self.exchange_ticket,
            h2_cantor: &self.h2_cantor,
            public_key: &self.public_key,
            sv: 3,
        };
        Ok(serde_json::to_string(&wire)?)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ResumeExchangeRequest {
    pub client_build: String,
    pub client_nonce: String,
    pub h2_cantor: String,
    pub public_key: String,
    pub resume_proof: String,
    pub resume_token: String,
}

#[derive(Serialize)]
struct WireResumeExchangeRequest<'a> {
    client_build: &'a str,
    client_nonce: &'a str,
    h2_cantor: &'a str,
    public_key: &'a str,
    resume_proof: &'a str,
    resume_token: &'a str,
    sv: u64,
}

impl ResumeExchangeRequest {
    pub fn from_exchange(
        previous: &ExchangeResponse,
        client_nonce: impl Into<String>,
        public_key: impl Into<String>,
        h2_cantor: impl Into<String>,
    ) -> Result<Self, ModelError> {
        let mac_key = Zeroizing::new(crypto::decode_secret(&previous.resume_secret)?);
        let (client_nonce, public_key, h2_cantor) =
            (client_nonce.into(), public_key.into(), h2_cantor.into());
        let _ = H2Cantor::parse(&h2_cantor)?;
        let resume_proof = SessionProof::resume_hex(
            &mac_key,
            &previous.resume_token,
            CLIENT_BUILD,
            &public_key,
            &client_nonce,
        );
        Ok(Self {
            client_build: CLIENT_BUILD.to_owned(),
            client_nonce,
            h2_cantor,
            public_key,
            resume_proof,
            resume_token: previous.resume_token.clone(),
        })
    }

    pub fn to_json(&self) -> Result<String, ModelError> {
        let wire = WireResumeExchangeRequest {
            client_build: &self.client_build,
            client_nonce: &self.client_nonce,
            h2_cantor: &self.h2_cantor,
            public_key: &self.public_key,
            resume_proof: &self.resume_proof,
            resume_token: &self.resume_token,
            sv: 3,
        };
        Ok(serde_json::to_string(&wire)?)
    }
}

#[derive(Clone, PartialEq, Eq)]
pub struct ResumeChannel {
    pub kid: String,
    pub secret: [u8; 32],
}

impl Drop for ResumeChannel {
    fn drop(&mut self) {
        self.secret.zeroize();
    }
}

impl fmt::Debug for ResumeChannel {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ResumeChannel")
            .field("kid", &self.kid)
            .field("secret", &"[REDACTED]")
            .finish()
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExchangeResponse {
    pub session_id: String,
    pub device_id: String,
    pub public_key: String,
    #[serde(default)]
    pub filter_list: serde_json::Value,
    pub server_nonce: String,
    pub resume_token: String,
    pub resume_secret: String,
    pub resume_channel_id: String,
    pub resume_channel_seed: String,
    pub report_channel_id: String,
    pub report_channel_seed: String,
    pub session_expires_at: u64,
    pub signature: String,
    #[serde(flatten)]
    pub extra: serde_json::Map<String, serde_json::Value>,
}

impl ExchangeResponse {
    #[must_use]
    pub fn canonical_filter_list(&self) -> String {
        match &self.filter_list {
            serde_json::Value::String(s) => s.clone(),
            other => serde_json::to_string(other).unwrap_or_else(|_| "[]".to_owned()),
        }
    }

    #[must_use]
    pub fn class_filter(&self) -> ClassFilter {
        ClassFilter::from_value(&self.filter_list)
    }

    pub fn validate_non_empty_fields(&self) -> Result<(), ModelError> {
        #[derive(Clone, Copy)]
        enum LenRule {
            Max(usize),
            Exact(usize),
        }

        require_non_empty(&[
            ("session_id", &self.session_id),
            ("device_id", &self.device_id),
            ("public_key", &self.public_key),
            ("server_nonce", &self.server_nonce),
            ("resume_token", &self.resume_token),
            ("resume_secret", &self.resume_secret),
            ("resume_channel_id", &self.resume_channel_id),
            ("resume_channel_seed", &self.resume_channel_seed),
            ("report_channel_id", &self.report_channel_id),
            ("report_channel_seed", &self.report_channel_seed),
            ("signature", &self.signature),
        ])?;

        let filter_json = self.canonical_filter_list();
        let rules = [
            (
                "session_id",
                self.session_id.len(),
                LenRule::Max(128),
                "at most 128 bytes",
            ),
            (
                "device_id",
                self.device_id.len(),
                LenRule::Max(64),
                "at most 64 bytes",
            ),
            (
                "server_nonce",
                self.server_nonce.len(),
                LenRule::Max(128),
                "at most 128 bytes",
            ),
            (
                "resume_token",
                self.resume_token.len(),
                LenRule::Max(256),
                "at most 256 bytes",
            ),
            (
                "filter_list",
                filter_json.len(),
                LenRule::Max(4096),
                "at most 4096 bytes",
            ),
            (
                "resume_secret",
                self.resume_secret.len(),
                LenRule::Exact(64),
                "exactly 64 bytes",
            ),
            (
                "resume_channel_id",
                self.resume_channel_id.len(),
                LenRule::Exact(32),
                "exactly 32 bytes",
            ),
            (
                "resume_channel_seed",
                self.resume_channel_seed.len(),
                LenRule::Exact(64),
                "exactly 64 bytes",
            ),
            (
                "report_channel_id",
                self.report_channel_id.len(),
                LenRule::Exact(32),
                "exactly 32 bytes",
            ),
            (
                "report_channel_seed",
                self.report_channel_seed.len(),
                LenRule::Exact(64),
                "exactly 64 bytes",
            ),
        ];

        rules
            .into_iter()
            .try_for_each(|(field, len, rule, expected)| {
                let ok = match rule {
                    LenRule::Max(max) => len <= max,
                    LenRule::Exact(exact) => len == exact,
                };
                ok.then_some(())
                    .ok_or(ModelError::InvalidField { field, expected })
            })?;

        (self.session_expires_at != 0)
            .then_some(())
            .ok_or(ModelError::InvalidField {
                field: "session_expires_at",
                expected: "non-zero expiration timestamp",
            })
    }

    #[must_use]
    pub fn signature_preimage(&self) -> String {
        let filter = self.canonical_filter_list();
        let mut expires_buf = itoa::Buffer::new();
        let expires = expires_buf.format(self.session_expires_at);
        [
            self.session_id.as_str(),
            &self.device_id,
            &self.public_key,
            &filter,
            &self.server_nonce,
            &self.resume_token,
            &self.resume_secret,
            &self.resume_channel_id,
            &self.resume_channel_seed,
            &self.report_channel_id,
            &self.report_channel_seed,
            expires,
        ]
        .join("\n")
    }

    pub(crate) fn verify_signature_only(
        &self,
        server_verifying_key: &[u8; 32],
    ) -> Result<(), ModelError> {
        let sig_bytes: [u8; 64] = decode_field_hex(
            "signature",
            &self.signature,
            "64-byte hexadecimal Ed25519 signature",
        )?;
        let vk = VerifyingKey::from_bytes(server_verifying_key)
            .map_err(|_| ModelError::InvalidSignature)?;
        vk.verify(
            self.signature_preimage().as_bytes(),
            &Signature::from_bytes(&sig_bytes),
        )
        .map_err(|_| ModelError::InvalidSignature)
    }

    pub fn verify_signature(&self, server_verifying_key: &[u8; 32]) -> Result<(), ModelError> {
        self.validate_non_empty_fields()?;
        self.verify_signature_only(server_verifying_key)
    }

    pub fn resume_channel(&self) -> Result<ResumeChannel, ModelError> {
        Ok(ResumeChannel {
            kid: self.resume_channel_id.clone(),
            secret: crypto::decode_secret(&self.resume_channel_seed)?,
        })
    }

    pub fn report_keys(
        &self,
        seed: &[u8; 32],
        client_nonce: &str,
    ) -> Result<ReportKeys, ModelError> {
        let server_public: [u8; 32] = decode_field_hex(
            "public_key",
            &self.public_key,
            "32-byte hexadecimal server public key",
        )?;
        let sk = Zeroizing::new(hmac_sha256(seed, b"exchange/x25519"));
        let shared = Zeroizing::new(x25519_dalek::x25519(*sk, server_public));

        if bool::from(shared.ct_eq(&[0u8; 32])) {
            return Err(ModelError::InvalidField {
                field: "public_key",
                expected: "contributory X25519 server public key",
            });
        }

        Ok(ReportKeys::derive(
            &shared,
            &self.session_id,
            client_nonce,
            &self.server_nonce,
        ))
    }
}

pub trait ReportKeyDeriver {
    fn derive_exchange(
        &self,
        exchange: &ExchangeResponse,
        seed: &[u8; 32],
        client_nonce: &str,
    ) -> Result<ReportKeys, ModelError>;
}

#[derive(Clone, PartialEq, Eq)]
pub struct ReportKeys {
    pub enc_key: [u8; 32],
    pub mac_key: [u8; 32],
}

impl Drop for ReportKeys {
    fn drop(&mut self) {
        self.enc_key.zeroize();
        self.mac_key.zeroize();
    }
}

impl fmt::Debug for ReportKeys {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ReportKeys")
            .field("enc_key", &"[REDACTED]")
            .field("mac_key", &"[REDACTED]")
            .finish()
    }
}

impl ReportKeys {
    #[must_use]
    pub fn derive(z: &[u8; 32], session_id: &str, client_nonce: &str, server_nonce: &str) -> Self {
        let key_for = |tag: &[u8]| {
            hmac_sha256_slices(
                z,
                &[
                    tag,
                    b"\n",
                    session_id.as_bytes(),
                    b"\n",
                    client_nonce.as_bytes(),
                    b"\n",
                    server_nonce.as_bytes(),
                ],
            )
        };
        Self {
            enc_key: key_for(b"enc"),
            mac_key: key_for(b"mac"),
        }
    }
}

#[derive(Debug, Clone, Copy, Default)]
pub struct SessionReportKeyDeriver;

impl ReportKeyDeriver for SessionReportKeyDeriver {
    fn derive_exchange(
        &self,
        exchange: &ExchangeResponse,
        seed: &[u8; 32],
        client_nonce: &str,
    ) -> Result<ReportKeys, ModelError> {
        exchange.report_keys(seed, client_nonce)
    }
}

#[derive(Clone, PartialEq, Eq)]
pub struct ReportChannel {
    pub kid: String,
    pub secret: [u8; 32],
    pub keys: ReportKeys,
}

impl Drop for ReportChannel {
    fn drop(&mut self) {
        self.secret.zeroize();
    }
}

impl fmt::Debug for ReportChannel {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ReportChannel")
            .field("kid", &self.kid)
            .field("secret", &"[REDACTED]")
            .field("keys", &self.keys)
            .finish()
    }
}

impl ReportChannel {
    #[must_use]
    pub fn with_keys(kid: impl Into<String>, secret: [u8; 32], keys: ReportKeys) -> Self {
        Self {
            kid: kid.into(),
            secret,
            keys,
        }
    }
}
