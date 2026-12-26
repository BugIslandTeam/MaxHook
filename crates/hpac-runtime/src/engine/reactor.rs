use std::collections::VecDeque;

use hpac_collectors_abstraction::{JvmSensorReport, SensorSuite};
use hpac_core::accept::AdmissionOpener;
use hpac_core::report::ReportBody;
use hpac_core::sync_token::{SyncTokenController, SyncTokenError, SyncTokenState};
use hpac_core::transport::Transport;
use hpac_utils::time::duration_as_millis_u64;
use parking_lot::Mutex;

use crate::bus::{DispatchedReport, EngineEvent, EngineSignal, EventBus};
use crate::clock::Clock;
use crate::scheduler::{NetworkFingerprint, NetworkScheduleState, ScheduledTask, TimerScheduler};

use super::plan::{
    ClassScanKind, MonotonicClockCursor, filter_class_snapshot, jvm_report_to_body,
    session_timer_specs,
};
use super::wake::ReactorWake;
use super::{CycleOutcome, EngineConfiguration};

pub(super) const MAX_PENDING_JVM_PASSIVE: usize = 1024;

#[derive(Default)]
pub(super) struct EngineState {
    pub(super) scheduler: TimerScheduler,
    pub(super) network: NetworkScheduleState,
    pub(super) integrity_tick: u64,
    pub(super) pending_jvm_passive: VecDeque<(JvmSensorReport, u64)>,
}

impl EngineState {
    pub(super) fn clear_session(&mut self) {
        self.scheduler.clear();
        self.network.reset();
        self.integrity_tick = 0;
        self.pending_jvm_passive.clear();
    }

    pub(super) fn push_jvm_passive_bounded(&mut self, report: JvmSensorReport, ts: u64) -> usize {
        if self.pending_jvm_passive.len() >= MAX_PENDING_JVM_PASSIVE {
            let _ = self.pending_jvm_passive.pop_front();
        }
        self.pending_jvm_passive.push_back((report, ts));
        self.pending_jvm_passive.len()
    }

    pub(super) fn arm_session_timers(&mut self, now_ms: u64, configuration: EngineConfiguration) {
        self.clear_session();

        for spec in session_timer_specs(configuration)
            .into_iter()
            .filter(|spec| !spec.jvm_only || configuration.enable_jvm_reports)
        {
            let first_deadline = now_ms.saturating_add(spec.initial_delay_ms);
            match spec.repeat {
                Some(interval) => {
                    self.scheduler
                        .schedule_every(first_deadline, interval, spec.task);
                }
                None => {
                    self.scheduler.schedule_at(first_deadline, spec.task);
                }
            }
        }
    }

    fn rearm_one_shot(&mut self, task: ScheduledTask, deadline_ms: u64) {
        self.scheduler.cancel_task(task);
        self.scheduler.schedule_at(deadline_ms, task);
    }
}

pub(super) struct ReactorContext<'a, T, O, S>
where
    T: Transport,
    O: AdmissionOpener,
    S: SensorSuite,
{
    pub(super) controller: &'a SyncTokenController<T, O>,
    pub(super) sensors: &'a S,
    pub(super) bus: &'a EventBus,
    pub(super) engine: &'a Mutex<EngineState>,
    pub(super) configuration: EngineConfiguration,
}

fn current_session_id<T: Transport, O: AdmissionOpener>(
    controller: &SyncTokenController<T, O>,
) -> Option<String> {
    match controller.state_snapshot() {
        SyncTokenState::Active { session_id, .. } => Some(session_id),
        _ => None,
    }
}

pub(super) fn send_and_publish<T: Transport, O: AdmissionOpener>(
    controller: &SyncTokenController<T, O>,
    bus: &EventBus,
    body: &ReportBody,
    now_ms: u64,
    prev_session_id: Option<&str>,
) -> Result<DispatchedReport, SyncTokenError> {
    let report_type = body.event_type();

    match controller.send_report(body, now_ms) {
        Ok(outcome) => {
            if outcome.resumed_on_401 || outcome.proactively_resumed {
                bus.publish(EngineEvent::SessionResumed {
                    previous_session_id: prev_session_id.map(str::to_owned),
                    current_session_id: outcome.current_session_id.clone(),
                    proactive: outcome.proactively_resumed && !outcome.resumed_on_401,
                });
            }

            let dispatched = DispatchedReport::from_outcome(body, outcome);
            bus.publish(EngineEvent::ReportDispatched(dispatched.clone()));
            Ok(dispatched)
        }
        Err(err) => {
            bus.publish(EngineEvent::ReportFailed {
                report_type,
                reason: err.to_string(),
            });
            Err(err)
        }
    }
}

fn reschedule_network_scan_locked(
    st: &mut EngineState,
    now_ms: u64,
    net_policy: crate::scheduler::NetworkSchedulePolicy,
    reschedule_scan: bool,
) -> u64 {
    let delay = st.network.next_scan_interval(net_policy);
    let next = now_ms.saturating_add(duration_as_millis_u64(delay));
    if reschedule_scan {
        st.rearm_one_shot(ScheduledTask::NetworkScan, next);
    }
    next
}

fn execute_network_scan<T, O, S, C>(
    ctx: &ReactorContext<'_, T, O, S>,
    clock: &C,
    ts_cursor: &mut MonotonicClockCursor,
    force_emit: bool,
    reschedule_scan: bool,
) -> Result<Option<DispatchedReport>, SyncTokenError>
where
    T: Transport,
    O: AdmissionOpener,
    S: SensorSuite,
    C: Clock,
{
    let now_ms = clock.now_utc_ms();
    let net_policy = ctx.configuration.network_policy;
    let scan_counter = ctx.engine.lock().network.record_scan(now_ms);
    let snap = ctx.sensors.collect_network(scan_counter);
    let fp = NetworkFingerprint::of(&snap);

    let (decision, recheck_scheduled_ms, early_next_scan_ms) = {
        let mut st = ctx.engine.lock();
        let recheck =
            st.network
                .check_and_advance_api_recheck(snap.api_integrity_flags, now_ms, net_policy);
        let recheck_ms = recheck.then_some(st.network.next_api_recheck_ms);

        if let Some(deadline) = recheck_ms {
            st.rearm_one_shot(ScheduledTask::NetworkAPIRecheck, deadline);
        }

        let decision = st
            .network
            .evaluate_fingerprint(&fp, now_ms, force_emit, net_policy);

        let next_ms = (!decision.should_emit)
            .then(|| reschedule_network_scan_locked(&mut st, now_ms, net_policy, reschedule_scan));

        (decision, recheck_ms, next_ms)
    };

    if let Some(next_recheck_ms) = recheck_scheduled_ms {
        ctx.bus
            .publish(EngineEvent::NetworkAPIRecheckScheduled { next_recheck_ms });
    }

    let (dispatched, next_scan_ms) = if decision.should_emit {
        let prev_sid = current_session_id(ctx.controller);
        let body = ReportBody::network_attestation(ctx.sensors.process_id(), &snap);
        let report_ts = ts_cursor.next(clock);
        match send_and_publish(
            ctx.controller,
            ctx.bus,
            &body,
            report_ts,
            prev_sid.as_deref(),
        ) {
            Ok(report) => {
                let mut st = ctx.engine.lock();
                st.network.record_emission_fingerprint(fp, now_ms);
                let next_ms =
                    reschedule_network_scan_locked(&mut st, now_ms, net_policy, reschedule_scan);
                (Some(report), next_ms)
            }
            Err(err) => {
                if reschedule_scan {
                    let mut st = ctx.engine.lock();
                    let _ = reschedule_network_scan_locked(&mut st, now_ms, net_policy, true);
                }
                return Err(err);
            }
        }
    } else {
        (None, early_next_scan_ms.unwrap_or(now_ms))
    };

    ctx.bus.publish(EngineEvent::NetworkScanned {
        scan_counter,
        risky: decision.is_risky,
        changed: decision.changed,
        urgent: decision.urgent,
        should_emit: decision.should_emit,
        next_scan_ms,
    });

    Ok(dispatched)
}

fn send_body<T, O, S, C>(
    ctx: &ReactorContext<'_, T, O, S>,
    clock: &C,
    body: &ReportBody,
    ts_cursor: &mut MonotonicClockCursor,
    outcome: &mut CycleOutcome,
) -> Result<(), SyncTokenError>
where
    T: Transport,
    O: AdmissionOpener,
    S: SensorSuite,
    C: Clock,
{
    let prev_sid = current_session_id(ctx.controller);
    let report_ts = ts_cursor.next(clock);
    let report = send_and_publish(
        ctx.controller,
        ctx.bus,
        body,
        report_ts,
        prev_sid.as_deref(),
    )?;
    outcome.emitted.push(report);
    Ok(())
}

fn flush_jvm_passive<T, O, S, C>(
    ctx: &ReactorContext<'_, T, O, S>,
    clock: &C,
    ts_cursor: &mut MonotonicClockCursor,
    outcome: &mut CycleOutcome,
) -> Result<(), SyncTokenError>
where
    T: Transport,
    O: AdmissionOpener,
    S: SensorSuite,
    C: Clock,
{
    let filter = ctx.controller.active_class_filter().unwrap_or_default();
    let pid = ctx.sensors.process_id();
    loop {
        let next = ctx.engine.lock().pending_jvm_passive.pop_front();
        let Some((report, ts)) = next else {
            break;
        };
        let Some(body) = jvm_report_to_body(pid, &filter, &report) else {
            continue;
        };
        if let Err(err) = send_body(ctx, clock, &body, ts_cursor, outcome) {
            ctx.engine
                .lock()
                .pending_jvm_passive
                .push_front((report, ts));
            return Err(err);
        }
    }
    Ok(())
}

fn dispatch_chunked_class_task<T, O, S, C>(
    ctx: &ReactorContext<'_, T, O, S>,
    clock: &C,
    kind: ClassScanKind,
    ts_cursor: &mut MonotonicClockCursor,
    outcome: &mut CycleOutcome,
) -> Result<(), SyncTokenError>
where
    T: Transport,
    O: AdmissionOpener,
    S: SensorSuite,
    C: Clock,
{
    let task = kind.task();
    let steady_interval = kind.steady_interval(ctx.configuration);
    let filter = ctx.controller.active_class_filter().unwrap_or_default();
    let pid = ctx.sensors.process_id();

    loop {
        let now_ms = clock.now_utc_ms();
        let (maybe_snap, has_more) = kind.collect_chunk(ctx.sensors, now_ms);
        let delay = if has_more {
            ctx.configuration.jvm_chunk_interval
        } else {
            steady_interval
        };
        let next_ms = now_ms.saturating_add(duration_as_millis_u64(delay));

        let Some(snap) = maybe_snap else {
            ctx.engine.lock().rearm_one_shot(task, next_ms);
            return Ok(());
        };

        let filtered = filter_class_snapshot(&filter, &snap);
        if filtered.is_none() && has_more {
            continue;
        }

        ctx.engine.lock().rearm_one_shot(task, next_ms);

        if let Some(filtered_snap) = filtered {
            let body = kind.into_report_body(pid, filtered_snap);
            send_body(ctx, clock, &body, ts_cursor, outcome)?;
        }
        return Ok(());
    }
}

fn collect_simple_task_body<T, O, S, C>(
    ctx: &ReactorContext<'_, T, O, S>,
    clock: &C,
    task: ScheduledTask,
) -> Result<Option<ReportBody>, SyncTokenError>
where
    T: Transport,
    O: AdmissionOpener,
    S: SensorSuite,
    C: Clock,
{
    let pid = ctx.sensors.process_id();
    let now_ms = clock.now_utc_ms();
    match task {
        ScheduledTask::IntegrityCheck => {
            let tick = {
                let mut st = ctx.engine.lock();
                st.integrity_tick = st.integrity_tick.saturating_add(1);
                st.integrity_tick
            };
            Ok(ctx.sensors.check_integrity(tick).map(|iv| {
                ctx.bus.publish(EngineEvent::IntegrityViolationDetected(iv));
                ReportBody::integrity_violation(pid, &iv)
            }))
        }
        ScheduledTask::JvmAllocSample => Ok(ctx
            .sensors
            .collect_jvm_alloc_anomaly(now_ms)
            .map(|alloc| ReportBody::alloc_anomaly(pid, &alloc))),
        ScheduledTask::JvmJniFlush => Ok(ctx
            .sensors
            .collect_jvm_jni_call_sensitive(now_ms)
            .map(|jni| ReportBody::jni_call_sensitive(pid, &jni))),
        ScheduledTask::JvmInjectionCheck => Ok(ctx
            .sensors
            .check_jvm_injection(now_ms)
            .map(|inj| ReportBody::injection_detected(pid, &inj))),
        ScheduledTask::Heartbeat => {
            let mut status = ctx.controller.build_heartbeat_status(clock.uptime_ms())?;
            let (rd, actual) = ctx.sensors.jvm_detector_counts();
            if rd > 0 || actual > 0 {
                status = status.with_rd_counts(rd, actual);
            }
            Ok(Some(ReportBody::status(pid, &status)))
        }
        _ => Ok(None),
    }
}

fn dispatch_task<T, O, S, C>(
    ctx: &ReactorContext<'_, T, O, S>,
    clock: &C,
    task: ScheduledTask,
    ts_cursor: &mut MonotonicClockCursor,
    outcome: &mut CycleOutcome,
) -> Result<(), SyncTokenError>
where
    T: Transport,
    O: AdmissionOpener,
    S: SensorSuite,
    C: Clock,
{
    match task {
        ScheduledTask::FlushPendingReports => {
            outcome.flushed_pending += ctx.controller.flush_pending_reports()?;
        }
        ScheduledTask::NetworkScan => {
            if let Some(report) = execute_network_scan(ctx, clock, ts_cursor, false, true)? {
                outcome.emitted.push(report);
            }
        }
        ScheduledTask::NetworkAPIRecheck => {
            if let Some(report) = execute_network_scan(ctx, clock, ts_cursor, false, false)? {
                outcome.emitted.push(report);
            }
        }
        ScheduledTask::JvmClassLoadedScan => {
            dispatch_chunked_class_task(ctx, clock, ClassScanKind::Loaded, ts_cursor, outcome)?;
        }
        ScheduledTask::JvmClassRedefineScan => {
            dispatch_chunked_class_task(ctx, clock, ClassScanKind::Redefine, ts_cursor, outcome)?;
        }
        ScheduledTask::IntegrityCheck
        | ScheduledTask::JvmAllocSample
        | ScheduledTask::JvmJniFlush
        | ScheduledTask::JvmInjectionCheck
        | ScheduledTask::Heartbeat => {
            if let Some(body) = collect_simple_task_body(ctx, clock, task)? {
                send_body(ctx, clock, &body, ts_cursor, outcome)?;
            }
        }
        ScheduledTask::Custom(_) => {}
    }

    Ok(())
}

pub(super) fn drive_once<T, O, S, C>(
    ctx: &ReactorContext<'_, T, O, S>,
    clock: &C,
    wake: &ReactorWake,
) -> Result<CycleOutcome, SyncTokenError>
where
    T: Transport,
    O: AdmissionOpener,
    S: SensorSuite,
    C: Clock,
{
    let mut ts_cursor = MonotonicClockCursor::new();
    let mut outcome = CycleOutcome {
        flushed_pending: ctx.controller.flush_pending_reports()?,
        ..Default::default()
    };

    for signal in wake.drain_signals() {
        outcome.signals_processed += 1;

        match signal {
            EngineSignal::FlushPending => {
                outcome.flushed_pending += ctx.controller.flush_pending_reports()?;
            }
            EngineSignal::FlushJvmPassive => {
                flush_jvm_passive(ctx, clock, &mut ts_cursor, &mut outcome)?;
            }
            EngineSignal::TriggerTask(task) => {
                dispatch_task(ctx, clock, task, &mut ts_cursor, &mut outcome)?;
            }
            EngineSignal::ForceNetworkEmit => {
                if let Some(report) = execute_network_scan(ctx, clock, &mut ts_cursor, true, true)?
                {
                    outcome.emitted.push(report);
                }
            }
        }

        ctx.bus.publish(EngineEvent::SignalProcessed { signal });
    }

    let now_ms = clock.now_utc_ms();
    let due_timers = ctx.engine.lock().scheduler.pop_due(now_ms);

    for due in due_timers {
        outcome.timers_fired += 1;
        let fired_at_ms = clock.now_utc_ms();
        ctx.bus.publish(EngineEvent::TimerFired {
            task: due.task,
            scheduled_at_ms: due.deadline_ms,
            fired_at_ms,
        });
        dispatch_task(ctx, clock, due.task, &mut ts_cursor, &mut outcome)?;
    }

    flush_jvm_passive(ctx, clock, &mut ts_cursor, &mut outcome)?;

    Ok(outcome)
}
