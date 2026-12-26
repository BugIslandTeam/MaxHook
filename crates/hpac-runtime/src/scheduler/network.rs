use std::time::Duration;

use hpac_packets::NetworkAttestation;
use hpac_packets::common::sensor_status;
use hpac_packets::network_attestation::{API_INTEGRITY_PARTIAL_BIT, API_INTEGRITY_TAMPER_MASK};
use hpac_utils::time::{duration_as_millis_u64, is_interval_due};

pub const NETWORK_POLL_INTERVAL_MS: u64 = 10_000;

pub const NETWORK_ACTIVE_RESCAN_MS: u64 = 45_000;

pub const NETWORK_API_RECHECK_MS: u64 = 30_000;

pub const NETWORK_CHANGE_MIN_INTERVAL_MS: u64 = 60_000;

pub const NETWORK_RISKY_REPORT_INTERVAL_MS: u64 = 60_000;

pub const NETWORK_BASELINE_REPORT_INTERVAL_MS: u64 = 300_000;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NetworkSchedulePolicy {
    pub poll_interval: Duration,
    pub active_rescan_interval: Duration,
    pub api_recheck_interval: Duration,
    pub change_min_interval: Duration,
    pub risky_report_interval: Duration,
    pub baseline_report_interval: Duration,
}

impl Default for NetworkSchedulePolicy {
    fn default() -> Self {
        Self {
            poll_interval: Duration::from_millis(NETWORK_POLL_INTERVAL_MS),
            active_rescan_interval: Duration::from_millis(NETWORK_ACTIVE_RESCAN_MS),
            api_recheck_interval: Duration::from_millis(NETWORK_API_RECHECK_MS),
            change_min_interval: Duration::from_millis(NETWORK_CHANGE_MIN_INTERVAL_MS),
            risky_report_interval: Duration::from_millis(NETWORK_RISKY_REPORT_INTERVAL_MS),
            baseline_report_interval: Duration::from_millis(NETWORK_BASELINE_REPORT_INTERVAL_MS),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NetworkFingerprint {
    pub sensor_status: String,
    pub risk_flags: u64,
    pub listen_count: u64,
    pub loopback_count: u64,
    pub established_count: u64,
    pub peer_count: u64,
    pub cross_process_loopback_count: u64,
    pub self_loopback_pair_count: u64,
    pub self_loopback_unpaired_count: u64,
    pub truncated: bool,
    pub groups_json: String,
}

impl NetworkFingerprint {
    #[must_use]
    pub fn of(snap: &NetworkAttestation) -> Self {
        Self {
            sensor_status: snap.sensor_status.clone(),
            risk_flags: snap.risk_flags,
            listen_count: snap.listen_count,
            loopback_count: snap.loopback_count,
            established_count: snap.established_count,
            peer_count: snap.peer_count,
            cross_process_loopback_count: snap.cross_process_loopback_count,
            self_loopback_pair_count: snap.self_loopback_pair_count,
            self_loopback_unpaired_count: snap.self_loopback_unpaired_count,
            truncated: snap.truncated,
            groups_json: snap.self_loopback_groups.to_string(),
        }
    }

    #[must_use]
    pub fn is_risky(&self) -> bool {
        self.risk_flags != 0 || self.sensor_status != sensor_status::OK
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[allow(clippy::struct_excessive_bools)]
pub struct NetworkEmissionDecision {
    pub should_emit: bool,
    pub is_risky: bool,
    pub changed: bool,
    pub urgent: bool,
    pub active_cadence_ms: u64,
}

#[derive(Debug, Clone, Default)]
pub struct NetworkScheduleState {
    pub scan_counter: u64,
    pub last_scan_ms: Option<u64>,
    pub last_emitted_ms: Option<u64>,
    pub next_api_recheck_ms: u64,
    pub active_rescan_mode: bool,
    pub last_fingerprint: Option<NetworkFingerprint>,
}

impl NetworkScheduleState {
    pub fn reset(&mut self) {
        *self = Self::default();
    }

    #[must_use]
    pub const fn next_scan_interval(&self, policy: NetworkSchedulePolicy) -> Duration {
        if self.active_rescan_mode {
            policy.active_rescan_interval
        } else {
            policy.poll_interval
        }
    }

    #[must_use]
    pub fn is_scan_due(&self, now_ms: u64, policy: NetworkSchedulePolicy) -> bool {
        is_interval_due(self.last_scan_ms, now_ms, self.next_scan_interval(policy))
    }

    pub fn check_and_advance_api_recheck(
        &mut self,
        api_integrity_flags: u64,
        now_ms: u64,
        policy: NetworkSchedulePolicy,
    ) -> bool {
        let partial_set = (api_integrity_flags & API_INTEGRITY_PARTIAL_BIT) != 0;
        let tamper_clear = (api_integrity_flags & API_INTEGRITY_TAMPER_MASK) == 0;

        if partial_set && tamper_clear && now_ms >= self.next_api_recheck_ms {
            self.next_api_recheck_ms =
                now_ms.saturating_add(duration_as_millis_u64(policy.api_recheck_interval));
            true
        } else {
            false
        }
    }

    #[must_use]
    pub fn evaluate_emission(
        &self,
        snap: &NetworkAttestation,
        now_ms: u64,
        force_emit: bool,
        policy: NetworkSchedulePolicy,
    ) -> NetworkEmissionDecision {
        let fp = NetworkFingerprint::of(snap);
        self.evaluate_fingerprint(&fp, now_ms, force_emit, policy)
    }

    #[must_use]
    pub(crate) fn evaluate_fingerprint(
        &self,
        fp: &NetworkFingerprint,
        now_ms: u64,
        force_emit: bool,
        policy: NetworkSchedulePolicy,
    ) -> NetworkEmissionDecision {
        let is_risky = fp.is_risky();
        let active_cadence_ms = if is_risky {
            duration_as_millis_u64(policy.risky_report_interval)
        } else {
            duration_as_millis_u64(policy.baseline_report_interval)
        };

        let Some(last_ms) = self.last_emitted_ms else {
            return NetworkEmissionDecision {
                should_emit: true,
                is_risky,
                changed: true,
                urgent: true,
                active_cadence_ms,
            };
        };

        let elapsed = now_ms.saturating_sub(last_ms);
        let changed = self.last_fingerprint.as_ref() != Some(fp);
        let prev_is_risky = self
            .last_fingerprint
            .as_ref()
            .is_some_and(NetworkFingerprint::is_risky);
        let prev_risk = self.last_fingerprint.as_ref().map_or(0, |p| p.risk_flags);
        let escalated_bits = fp.risk_flags & !prev_risk;
        let urgent = changed && (is_risky != prev_is_risky || escalated_bits != 0);

        let rescan_ready = !self.active_rescan_mode
            || elapsed >= duration_as_millis_u64(policy.active_rescan_interval);
        let should_emit = if rescan_ready {
            let change_min_ms = duration_as_millis_u64(policy.change_min_interval);
            let change_trigger = changed && (urgent || elapsed >= change_min_ms);
            force_emit || change_trigger || elapsed >= active_cadence_ms
        } else {
            force_emit
        };

        NetworkEmissionDecision {
            should_emit,
            is_risky,
            changed,
            urgent,
            active_cadence_ms,
        }
    }

    pub const fn record_scan(&mut self, now_ms: u64) -> u64 {
        self.scan_counter = self.scan_counter.saturating_add(1);
        self.last_scan_ms = Some(now_ms);
        self.scan_counter
    }

    pub fn record_emission(&mut self, snap: &NetworkAttestation, now_ms: u64) {
        self.record_emission_fingerprint(NetworkFingerprint::of(snap), now_ms);
    }

    pub(crate) fn record_emission_fingerprint(&mut self, fp: NetworkFingerprint, now_ms: u64) {
        self.active_rescan_mode = true;
        self.last_emitted_ms = Some(now_ms);
        self.last_fingerprint = Some(fp);
    }
}
