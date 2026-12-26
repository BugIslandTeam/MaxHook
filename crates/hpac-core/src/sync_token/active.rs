use std::collections::VecDeque;

use hpac_packets::Status;
use hpac_utils::BoundedRing;
use serde::{Serialize, Serializer};

use crate::accept::AdmissionPrefix;
use crate::report::{ReportBody, ReportType};
use crate::session::{Exchanged, HeadlessClient, Transport};

use super::{
    MAX_RECENT_HISTORY, ReportOutcome, SESSION_PROACTIVE_RENEW_LEAD_MS, SyncTokenError,
    SyncTokenState,
};

struct RingSeq<'a, T>(&'a BoundedRing<T>);

impl<T: Serialize> Serialize for RingSeq<'_, T> {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.collect_seq(self.0.iter())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum PreRenewalDecision {
    Skip,
    BestEffort,
    Mandatory,
}

const fn evaluate_pre_renewal(
    expires_at: u64,
    effective_now: u64,
    lead_ms: u64,
) -> PreRenewalDecision {
    if expires_at == 0 || effective_now.saturating_add(lead_ms) < expires_at {
        PreRenewalDecision::Skip
    } else if effective_now >= expires_at {
        PreRenewalDecision::Mandatory
    } else {
        PreRenewalDecision::BestEffort
    }
}

#[derive(Serialize)]
#[serde(untagged)]
enum ReportDetailSummary {
    Environment {
        module_count: usize,
    },
    ClassSources {
        source_count: usize,
    },
    HWID {
        account_count: usize,
        disk_count: usize,
        mac_count: usize,
    },
    Network {
        risk_flags: u64,
        scan_counter: u64,
    },
    Empty {},
}

impl ReportDetailSummary {
    const fn from_body(body: &ReportBody) -> Self {
        match body {
            ReportBody::EnvironmentInfo { detail, .. } => Self::Environment {
                module_count: detail.loaded_modules.len(),
            },
            ReportBody::ModuleList { detail, .. } => Self::ClassSources {
                source_count: detail.snapshot.sources.len(),
            },
            ReportBody::ClassLoaded { detail, .. } => Self::ClassSources {
                source_count: detail.sources.len(),
            },
            ReportBody::HWIDInfo { detail, .. } => Self::HWID {
                account_count: detail.local_accounts.len(),
                disk_count: detail.disk_info.len(),
                mac_count: detail.mac_info.len(),
            },
            ReportBody::NetworkAttestation { detail, .. } => Self::Network {
                risk_flags: detail.risk_flags,
                scan_counter: detail.scan_counter,
            },
            _ => Self::Empty {},
        }
    }
}

#[derive(Serialize)]
struct RecentReportEntry {
    detail: ReportDetailSummary,
    seq: u64,
    #[serde(rename = "type")]
    code: u32,
    type_name: &'static str,
}

#[derive(Serialize)]
struct FailedReportEntry {
    error: String,
    #[serde(rename = "type")]
    code: u32,
    type_name: &'static str,
}

pub(super) struct ActiveSession<T: Transport> {
    pub(super) client: HeadlessClient<T, Exchanged>,
    pub(super) prefix: AdmissionPrefix,
    pub(super) active_token: String,
    pub(super) sent_count: u64,
    pub(super) pending: VecDeque<(ReportBody, u64)>,
    pub(super) failure_count: u64,
    recent_reports: BoundedRing<RecentReportEntry>,
    last_failed_reports: BoundedRing<FailedReportEntry>,
    last_server_sync: Option<(u64, u64)>,
}

impl<T: Transport> ActiveSession<T> {
    pub(super) fn new(
        client: HeadlessClient<T, Exchanged>,
        prefix: AdmissionPrefix,
        active_token: String,
    ) -> Self {
        Self {
            client,
            prefix,
            active_token,
            sent_count: 0,
            pending: VecDeque::new(),
            failure_count: 0,
            recent_reports: BoundedRing::new(MAX_RECENT_HISTORY),
            last_failed_reports: BoundedRing::new(MAX_RECENT_HISTORY),
            last_server_sync: None,
        }
    }

    fn record_failure(&mut self, rtype: ReportType, error: String) {
        self.failure_count = self.failure_count.saturating_add(1);
        self.last_failed_reports.push(FailedReportEntry {
            error,
            code: rtype.code(),
            type_name: rtype.native_name(),
        });
    }

    const fn effective_server_time_ms(&self, client_ts_ms: u64) -> u64 {
        match self.last_server_sync {
            Some((server_ms, client_ms)) => {
                server_ms.saturating_add(client_ts_ms.saturating_sub(client_ms))
            }
            None => client_ts_ms,
        }
    }

    fn maybe_proactive_renew(
        &mut self,
        rtype: ReportType,
        timestamp: u64,
        events: &mut BoundedRing<String>,
    ) -> Result<bool, SyncTokenError> {
        let expires_at = self.client.exchange_response().session_expires_at;
        let effective_now = self.effective_server_time_ms(timestamp);
        let decision =
            evaluate_pre_renewal(expires_at, effective_now, SESSION_PROACTIVE_RENEW_LEAD_MS);
        if decision == PreRenewalDecision::Skip {
            return Ok(false);
        }

        match self.client.resume_in_place() {
            Ok(_) => {
                self.last_server_sync = None;
                events.push(format!(
                    "##report:expiry_proactive_resumed:{}",
                    self.client.exchange_response().session_id
                ));
                Ok(true)
            }
            Err(err) if decision == PreRenewalDecision::Mandatory => {
                self.record_failure(rtype, format!("expiry_resume:{err}"));
                Err(SyncTokenError::Session(err))
            }
            Err(_) => Ok(false),
        }
    }

    pub(super) fn dispatch(
        &mut self,
        body: &ReportBody,
        timestamp: u64,
        events: &mut BoundedRing<String>,
    ) -> Result<ReportOutcome, SyncTokenError> {
        let rtype = body.event_type();
        let mut proactively_resumed = self.maybe_proactive_renew(rtype, timestamp, events)?;

        let (call, resumed_on_401) = self
            .client
            .report_with_auto_resume(body, timestamp)
            .map_err(|err| {
                self.record_failure(rtype, err.to_string());
                SyncTokenError::Session(err)
            })?;
        self.sent_count = self.sent_count.saturating_add(1);
        let server_time = self.client.last_server_time();
        if server_time > 0 {
            self.last_server_sync = Some((server_time, timestamp));
        }
        self.recent_reports.push(RecentReportEntry {
            detail: ReportDetailSummary::from_body(body),
            seq: self.client.last_acked_seq(),
            code: rtype.code(),
            type_name: rtype.native_name(),
        });
        if resumed_on_401 {
            events.push(format!(
                "##report:http401_resumed:{}",
                self.client.exchange_response().session_id
            ));
        }

        if call.reexchange_required {
            self.client.resume_in_place().map_err(|err| {
                self.record_failure(rtype, format!("reexchange:{err}"));
                SyncTokenError::Session(err)
            })?;
            self.last_server_sync = None;
            events.push(format!(
                "##report:reexchange_resumed:{}",
                self.client.exchange_response().session_id
            ));
            proactively_resumed = true;
        }

        Ok(ReportOutcome {
            call,
            resumed_on_401,
            proactively_resumed,
            current_session_id: self.client.exchange_response().session_id.clone(),
            next_seq: self.client.next_seq(),
        })
    }

    pub(super) fn flush_strict(
        &mut self,
        events: &mut BoundedRing<String>,
    ) -> Result<usize, SyncTokenError> {
        let mut flushed = 0usize;
        while let Some((body, ts)) = self.pending.pop_front() {
            if let Err(err) = self.dispatch(&body, ts, events) {
                self.pending.push_front((body, ts));
                return Err(err);
            }
            flushed += 1;
        }
        if flushed > 0 {
            events.push(format!("#queue:flushed={flushed}"));
        }
        Ok(flushed)
    }

    pub(super) fn drain_best_effort(
        mut self,
        events: &mut BoundedRing<String>,
    ) -> (T, String, u64) {
        while let Some((body, ts)) = self.pending.pop_front() {
            let _ = self.dispatch(&body, ts, events);
        }
        let sid = self.client.exchange_response().session_id.clone();
        (self.client.into_transport(), sid, self.sent_count)
    }

    pub(super) fn build_status(&self, uptime_ms: u64) -> Status {
        Status::heartbeat(
            uptime_ms,
            self.failure_count,
            self.client.last_acked_seq(),
            serde_json::to_string(&RingSeq(&self.recent_reports)).unwrap_or_else(|_| "[]".into()),
            serde_json::to_string(&RingSeq(&self.last_failed_reports))
                .unwrap_or_else(|_| "[]".into()),
        )
    }

    pub(super) fn snapshot(&self) -> SyncTokenState {
        let ex = self.client.exchange_response();
        SyncTokenState::Active {
            session_id: ex.session_id.clone(),
            device_id: ex.device_id.clone(),
            prefix: self.prefix,
            report_channel_kid: self.client.report_channel().kid.clone(),
            next_seq: self.client.next_seq(),
        }
    }
}
