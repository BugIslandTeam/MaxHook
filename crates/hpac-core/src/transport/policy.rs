use std::time::Duration;

use crate::model::{EXCHANGE_PATH, REDEEM_PATH};

use super::TransportError;

#[must_use]
pub const fn is_retryable_http_status(status: u16) -> bool {
    matches!(status, 408 | 429) || status >= 500
}

#[must_use]
pub const fn is_retryable_error(err: &TransportError) -> bool {
    match err {
        TransportError::Timeout(_) | TransportError::Network(_) => true,
        TransportError::Status { status, .. } => is_retryable_http_status(*status),
        TransportError::Message(_) => false,
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RetryPolicy {
    pub max_attempts: usize,
    pub exchange_timeout_secs: u64,
    pub report_timeout_secs: u64,
    pub retry_delay: Duration,
}

impl Default for RetryPolicy {
    fn default() -> Self {
        Self {
            max_attempts: 3,
            exchange_timeout_secs: 10,
            report_timeout_secs: 5,
            retry_delay: Duration::ZERO,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum RetryDecision {
    Retry { next_index: usize, delay: Duration },
    Stop { next_index: usize },
}

impl RetryPolicy {
    #[must_use]
    pub fn timeout_for_path(self, path: &str) -> Duration {
        let secs = match path {
            REDEEM_PATH | EXCHANGE_PATH => self.exchange_timeout_secs,
            _ => self.report_timeout_secs,
        };
        Duration::from_secs(secs)
    }

    #[must_use]
    pub(crate) const fn on_error(
        self,
        attempt: usize,
        current_index: usize,
        pool_len: usize,
        err: &TransportError,
    ) -> RetryDecision {
        let max_attempts = if self.max_attempts == 0 {
            1
        } else {
            self.max_attempts
        };
        if !is_retryable_error(err) {
            return RetryDecision::Stop {
                next_index: current_index,
            };
        }
        let next_index = if pool_len > 1 {
            (current_index + 1) % pool_len
        } else {
            current_index
        };
        if attempt + 1 < max_attempts {
            RetryDecision::Retry {
                next_index,
                delay: self.retry_delay,
            }
        } else {
            RetryDecision::Stop { next_index }
        }
    }
}
