use serde::{Deserialize, Serialize};

use super::{ModelError, require_hex};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReportRequest {
    pub device_id: String,
    pub h2_cantor: String,
    pub nonce: String,
    pub report_packet: String,
    pub seq: u64,
    pub session_id: String,
    pub sv: u64,
    pub timestamp: u64,
}

impl ReportRequest {
    pub fn new(
        session_id: impl Into<String>,
        device_id: impl Into<String>,
        seq: u64,
        timestamp: u64,
        nonce: impl Into<String>,
        report_packet: impl Into<String>,
        h2_cantor: impl Into<String>,
    ) -> Result<Self, ModelError> {
        let nonce = nonce.into();
        require_hex("nonce", &nonce, 32, "32 hex characters")?;
        Ok(Self {
            device_id: device_id.into(),
            h2_cantor: h2_cantor.into(),
            nonce: nonce.to_ascii_lowercase(),
            report_packet: report_packet.into(),
            seq,
            session_id: session_id.into(),
            sv: 3,
            timestamp,
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReportResponse {
    pub acked_seq: u64,
    #[serde(default)]
    pub server_time: u64,
    #[serde(default)]
    pub reexchange_required: bool,
    #[serde(flatten)]
    pub extra: serde_json::Map<String, serde_json::Value>,
}
