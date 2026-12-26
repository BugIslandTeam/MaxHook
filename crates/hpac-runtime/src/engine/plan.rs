use std::time::Duration;

use hpac_collectors_abstraction::{JvmSensorReport, SensorSuite};
use hpac_core::model::ClassFilter;
use hpac_core::report::{ReportBody, ReportType};
use hpac_packets::{ClassSnapshot, ModuleList};
use hpac_utils::time::duration_as_millis_u64;

use crate::clock::Clock;
use crate::scheduler::ScheduledTask;

use super::EngineConfiguration;

#[derive(Debug, Default, Clone, Copy)]
enum CursorState {
    #[default]
    Empty,
    Floor(u64),
    Emitted(u64),
}

#[derive(Debug, Default, Clone, Copy)]
pub(super) struct MonotonicClockCursor {
    state: CursorState,
}

impl MonotonicClockCursor {
    pub(super) const fn new() -> Self {
        Self {
            state: CursorState::Empty,
        }
    }

    pub(super) const fn seeded(floor_ms: u64) -> Self {
        Self {
            state: CursorState::Floor(floor_ms),
        }
    }

    pub(super) fn next<C: Clock>(&mut self, clock: &C) -> u64 {
        let live_ms = clock.now_utc_ms();
        let ts = match self.state {
            CursorState::Empty => live_ms,
            CursorState::Floor(floor) => live_ms.max(floor),
            CursorState::Emitted(prev) => live_ms.max(prev.saturating_add(1)),
        };
        self.state = CursorState::Emitted(ts);
        ts
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum WaitDecision {
    RunImmediately,
    Park(Option<Duration>),
}

pub(super) const fn compute_reactor_wait(
    now_ms: u64,
    next_deadline: Option<u64>,
    had_transient_error: bool,
    error_backoff: Duration,
) -> WaitDecision {
    match next_deadline {
        Some(deadline) if deadline <= now_ms => {
            if had_transient_error {
                WaitDecision::Park(Some(error_backoff))
            } else {
                WaitDecision::RunImmediately
            }
        }
        Some(deadline) => WaitDecision::Park(Some(Duration::from_millis(deadline - now_ms))),
        None => WaitDecision::Park(None),
    }
}

#[derive(Debug, Clone, Copy)]
pub(super) struct TimerSpec {
    pub(super) task: ScheduledTask,
    pub(super) initial_delay_ms: u64,
    pub(super) repeat: Option<Duration>,
    pub(super) jvm_only: bool,
}

pub(super) fn session_timer_specs(cfg: EngineConfiguration) -> [TimerSpec; 8] {
    [
        TimerSpec {
            task: ScheduledTask::NetworkScan,
            initial_delay_ms: 0,
            repeat: None,
            jvm_only: false,
        },
        TimerSpec {
            task: ScheduledTask::IntegrityCheck,
            initial_delay_ms: 0,
            repeat: Some(cfg.integrity_check_interval),
            jvm_only: false,
        },
        TimerSpec {
            task: ScheduledTask::Heartbeat,
            initial_delay_ms: 0,
            repeat: Some(cfg.heartbeat_interval),
            jvm_only: false,
        },
        TimerSpec {
            task: ScheduledTask::JvmClassLoadedScan,
            initial_delay_ms: 0,
            repeat: None,
            jvm_only: true,
        },
        TimerSpec {
            task: ScheduledTask::JvmClassRedefineScan,
            initial_delay_ms: 0,
            repeat: None,
            jvm_only: true,
        },
        TimerSpec {
            task: ScheduledTask::JvmInjectionCheck,
            initial_delay_ms: 0,
            repeat: Some(cfg.jvm_injection_check_interval),
            jvm_only: true,
        },
        TimerSpec {
            task: ScheduledTask::JvmAllocSample,
            initial_delay_ms: duration_as_millis_u64(cfg.jvm_alloc_interval),
            repeat: Some(cfg.jvm_alloc_interval),
            jvm_only: true,
        },
        TimerSpec {
            task: ScheduledTask::JvmJniFlush,
            initial_delay_ms: duration_as_millis_u64(cfg.jvm_jni_interval),
            repeat: Some(cfg.jvm_jni_interval),
            jvm_only: true,
        },
    ]
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum BaselineReportKind {
    Environment,
    Hwid,
}

pub(super) const BASELINE_REPORT_SEQUENCE: [BaselineReportKind; 2] =
    [BaselineReportKind::Environment, BaselineReportKind::Hwid];

impl BaselineReportKind {
    pub(super) fn collect<S: SensorSuite>(self, sensors: &S) -> ReportBody {
        let pid = sensors.process_id();
        match self {
            Self::Environment => ReportBody::environment_info(pid, &sensors.collect_environment()),
            Self::Hwid => ReportBody::hwid_info(pid, &sensors.collect_hwid()),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum ClassScanKind {
    Loaded,
    Redefine,
}

impl ClassScanKind {
    pub(super) const fn task(self) -> ScheduledTask {
        match self {
            Self::Loaded => ScheduledTask::JvmClassLoadedScan,
            Self::Redefine => ScheduledTask::JvmClassRedefineScan,
        }
    }

    pub(super) const fn steady_interval(self, cfg: EngineConfiguration) -> Duration {
        match self {
            Self::Loaded => cfg.jvm_class_loaded_interval,
            Self::Redefine => cfg.jvm_class_redefine_interval,
        }
    }

    pub(super) fn collect_chunk<S: SensorSuite>(
        self,
        sensors: &S,
        now_ms: u64,
    ) -> (Option<ClassSnapshot>, bool) {
        match self {
            Self::Loaded => sensors.collect_jvm_class_loaded(now_ms),
            Self::Redefine => {
                let (m, more) = sensors.collect_jvm_class_redefine(now_ms);
                (m.map(|ml| ml.snapshot), more)
            }
        }
    }

    pub(super) fn into_report_body(self, pid: u32, snap: ClassSnapshot) -> ReportBody {
        match self {
            Self::Loaded => ReportBody::class_loaded(pid, &snap),
            Self::Redefine => ReportBody::module_list(pid, &ModuleList::from_snapshot(snap)),
        }
    }
}

pub(super) fn filter_class_snapshot(
    filter: &ClassFilter,
    snap: &ClassSnapshot,
) -> Option<ClassSnapshot> {
    let filtered = filter.filter_snapshot(snap);
    (!filtered.sources.is_empty()).then_some(filtered)
}

pub(super) const fn jvm_report_type(report: &JvmSensorReport) -> ReportType {
    match report {
        JvmSensorReport::InjectionDetected(_) => ReportType::InjectionDetected,
        JvmSensorReport::VMStructAccess(_) => ReportType::VMStructAccess,
        JvmSensorReport::ClassRedefine(_) => ReportType::ModuleList,
        JvmSensorReport::ClassLoaded(_) => ReportType::ClassLoaded,
        JvmSensorReport::AllocAnomaly(_) | JvmSensorReport::MemoryRegionAnomaly(_) => {
            ReportType::AllocAnomaly
        }
        JvmSensorReport::JNICallSensitive(_) => ReportType::JNICallSensitive,
    }
}

pub(super) fn jvm_report_to_body(
    process_id: u32,
    filter: &ClassFilter,
    report: &JvmSensorReport,
) -> Option<ReportBody> {
    match report {
        JvmSensorReport::InjectionDetected(p) => {
            Some(ReportBody::injection_detected(process_id, p))
        }
        JvmSensorReport::VMStructAccess(p) => Some(ReportBody::vm_struct_access(process_id, p)),
        JvmSensorReport::ClassRedefine(modlist) => filter_class_snapshot(filter, &modlist.snapshot)
            .map(|s| ReportBody::module_list(process_id, &ModuleList::from_snapshot(s))),
        JvmSensorReport::ClassLoaded(snap) => {
            filter_class_snapshot(filter, snap).map(|s| ReportBody::class_loaded(process_id, &s))
        }
        JvmSensorReport::AllocAnomaly(p) => Some(ReportBody::alloc_anomaly(process_id, p)),
        JvmSensorReport::MemoryRegionAnomaly(p) => {
            Some(ReportBody::memory_region_anomaly(process_id, p))
        }
        JvmSensorReport::JNICallSensitive(p) => Some(ReportBody::jni_call_sensitive(process_id, p)),
    }
}
