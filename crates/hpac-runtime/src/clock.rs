use std::sync::Arc;
use std::time::Instant;

use hpac_utils::time::{duration_as_millis_u64, unix_now_ms};

pub type WakeCallback = Arc<dyn Fn() + Send + Sync>;

pub trait Clock: Send + Sync {
    fn now_utc_ms(&self) -> u64;
    fn uptime_ms(&self) -> u64;

    fn subscribe_time_change(&self, _wake: WakeCallback) {}
}

#[derive(Debug, Clone)]
pub struct SystemClock {
    started_at: Instant,
}

impl Default for SystemClock {
    fn default() -> Self {
        Self::new()
    }
}

impl SystemClock {
    #[must_use]
    pub fn new() -> Self {
        Self {
            started_at: Instant::now(),
        }
    }
}

impl Clock for SystemClock {
    fn now_utc_ms(&self) -> u64 {
        unix_now_ms()
    }

    fn uptime_ms(&self) -> u64 {
        duration_as_millis_u64(self.started_at.elapsed())
    }
}
