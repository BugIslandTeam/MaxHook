mod active;
mod controller;

use thiserror::Error;

use crate::accept::{AcceptError, AdmissionPrefix};
use crate::model::ModelError;
use crate::session::{ReportCall, SessionError};

pub use controller::SyncTokenController;

pub const MAX_PENDING_REPORTS: usize = 256;
pub const MAX_RECENT_HISTORY: usize = 16;
pub const MAX_CONTROLLER_EVENTS: usize = 256;

pub const SESSION_PROACTIVE_RENEW_LEAD_MS: u64 = 60_000;

#[derive(Debug, Error)]
pub enum SyncTokenError {
    #[error("SyncToken runtime is not initialized (timed out waiting for readiness)")]
    NotReady,

    #[error("SyncToken runtime is shutting down (exit_code={exit_code})")]
    ShuttingDown { exit_code: i32 },

    #[error("SyncToken.accept rejected empty or blank admission string")]
    EmptyToken,

    #[error("SyncToken.accept ignored duplicate active token")]
    DuplicateActiveToken,

    #[error("no active session; call SyncToken.accept first")]
    NotActive,

    #[error("pending report queue is full (capacity={capacity})")]
    QueueFull { capacity: usize },

    #[error("admission model error: {0}")]
    Model(#[from] ModelError),

    #[error("admission envelope error: {0}")]
    Accept(#[from] AcceptError),

    #[error("admission opener rejected token: {0}")]
    OpenerRejected(String),

    #[error("session handshake/report failed: {0}")]
    Session(#[from] SessionError),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SyncTokenState {
    Uninitialized,
    Idle,
    Active {
        session_id: String,
        device_id: String,
        prefix: AdmissionPrefix,
        report_channel_kid: String,
        next_seq: u64,
    },
    LoggedOut,
    ShuttingDown {
        exit_code: i32,
    },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AcceptOutcome {
    pub prefix: AdmissionPrefix,
    pub replaced_previous_session: bool,
    pub kid: String,
    pub bootstrap_id: String,
    pub session_id: String,
    pub device_id: String,
    pub report_channel_kid: String,
    pub session_expires_at: u64,
}

#[derive(Debug, Clone)]
pub struct ReportOutcome {
    pub call: ReportCall,
    pub resumed_on_401: bool,
    pub proactively_resumed: bool,
    pub current_session_id: String,
    pub next_seq: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LogoutOutcome {
    pub had_active_session: bool,
    pub previous_session_id: Option<String>,
    pub flushed_reports: u64,
}
