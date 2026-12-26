use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Status {
    pub uptime_ms: u64,
    pub failure_count: u64,
    pub last_acked_seq: u64,
    pub score: u64,
    pub rd_count: u64,
    pub actually_rd_count: u64,
    pub recent_reports: String,
    pub last_failed_reports: String,
}

impl Status {
    #[must_use]
    pub fn heartbeat(
        uptime_ms: u64,
        failure_count: u64,
        last_acked_seq: u64,
        recent_reports: impl Into<String>,
        last_failed_reports: impl Into<String>,
    ) -> Self {
        Self {
            uptime_ms,
            failure_count,
            last_acked_seq,
            score: 0,
            rd_count: 0,
            actually_rd_count: 0,
            recent_reports: recent_reports.into(),
            last_failed_reports: last_failed_reports.into(),
        }
    }

    #[must_use]
    pub const fn with_score(mut self, score: u64) -> Self {
        self.score = score;
        self
    }

    #[must_use]
    pub const fn with_rd_counts(mut self, rd_count: u64, actually_rd_count: u64) -> Self {
        self.rd_count = rd_count;
        self.actually_rd_count = actually_rd_count;
        self
    }
}
