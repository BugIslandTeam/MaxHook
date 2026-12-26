mod plan;
mod reactor;
mod wake;

use std::fmt;
use std::sync::{Arc, Weak};
use std::thread::{self, JoinHandle};
use std::time::Duration;

use hpac_collectors_abstraction::{JvmSensorReport, SensorSuite};
use hpac_core::accept::AdmissionOpener;
use hpac_core::model::ClassFilter;
use hpac_core::report::ReportBody;
use hpac_core::sync_token::{
    AcceptOutcome, LogoutOutcome, SyncTokenController, SyncTokenError, SyncTokenState,
};
use hpac_core::transport::Transport;
use hpac_packets::Status;
use parking_lot::Mutex;

use crate::bus::{DispatchedReport, EngineEvent, EngineSignal, EventBus};
use crate::clock::{Clock, SystemClock};
use crate::scheduler::{NetworkSchedulePolicy, NetworkScheduleState, ScheduledTask, TimerId};

use plan::{
    BASELINE_REPORT_SEQUENCE, MonotonicClockCursor, WaitDecision, compute_reactor_wait,
    jvm_report_type,
};
use reactor::{EngineState, ReactorContext, drive_once, send_and_publish};
use wake::ReactorWake;

fn push_jvm_passive(
    engine: &Mutex<EngineState>,
    wake: &ReactorWake,
    bus: &EventBus,
    ts: u64,
    report: JvmSensorReport,
) {
    let event_type = jvm_report_type(&report);
    let queue_len = engine.lock().push_jvm_passive_bounded(report, ts);
    bus.publish(EngineEvent::JvmPassiveQueued {
        event_type,
        queue_len,
    });
    wake.push_signal(EngineSignal::FlushJvmPassive);
}

const TRANSIENT_ERROR_BACKOFF: Duration = Duration::from_secs(1);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EngineConfiguration {
    pub heartbeat_interval: Duration,

    pub network_policy: NetworkSchedulePolicy,

    pub integrity_check_interval: Duration,

    pub enable_jvm_reports: bool,

    pub jvm_chunk_interval: Duration,

    pub jvm_class_loaded_interval: Duration,

    pub jvm_class_redefine_interval: Duration,

    pub jvm_alloc_interval: Duration,

    pub jvm_jni_interval: Duration,

    pub jvm_injection_check_interval: Duration,
}

impl Default for EngineConfiguration {
    fn default() -> Self {
        Self {
            heartbeat_interval: Duration::from_secs(15),
            network_policy: NetworkSchedulePolicy::default(),
            integrity_check_interval: Duration::from_secs(60),
            enable_jvm_reports: true,
            jvm_chunk_interval: Duration::from_secs(2),
            jvm_class_loaded_interval: Duration::from_secs(300),
            jvm_class_redefine_interval: Duration::from_secs(30),
            jvm_alloc_interval: Duration::from_secs(30),
            jvm_jni_interval: Duration::from_secs(5),
            jvm_injection_check_interval: Duration::from_secs(30),
        }
    }
}

#[derive(Debug, Clone)]
pub struct AcceptChainOutcome {
    pub accept: AcceptOutcome,
    pub initial_reports: Vec<DispatchedReport>,
}

#[derive(Debug, Clone, Default)]
pub struct CycleOutcome {
    pub signals_processed: usize,
    pub timers_fired: usize,
    pub flushed_pending: usize,
    pub emitted: Vec<DispatchedReport>,
}

pub struct HPACEngine<T, O, S, C = SystemClock>
where
    T: Transport + Send + 'static,
    O: AdmissionOpener + Send + Sync + 'static,
    S: SensorSuite + 'static,
    C: Clock + 'static,
{
    controller: Arc<SyncTokenController<T, O>>,
    sensors: Arc<S>,
    clock: Arc<C>,
    configuration: EngineConfiguration,
    bus: EventBus,
    engine: Arc<Mutex<EngineState>>,
    wake: Arc<ReactorWake>,
    reactor_thread: Mutex<Option<JoinHandle<()>>>,
}

impl<T, O, S, C> fmt::Debug for HPACEngine<T, O, S, C>
where
    T: Transport + Send + 'static,
    O: AdmissionOpener + Send + Sync + 'static,
    S: SensorSuite + 'static,
    C: Clock + 'static,
{
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HPACEngine")
            .field("configuration", &self.configuration)
            .field("process_id", &self.sensors.process_id())
            .field("bus", &self.bus)
            .finish_non_exhaustive()
    }
}

impl<T, O, S> HPACEngine<T, O, S, SystemClock>
where
    T: Transport + Send + 'static,
    O: AdmissionOpener + Send + Sync + 'static,
    S: SensorSuite + 'static,
{
    #[must_use]
    pub fn new(transport: T, opener: O, sensors: S, configuration: EngineConfiguration) -> Self {
        Self::from_controller(
            SyncTokenController::new(transport, opener),
            sensors,
            configuration,
        )
    }

    #[must_use]
    pub fn new_uninitialized(
        transport: T,
        opener: O,
        sensors: S,
        configuration: EngineConfiguration,
    ) -> Self {
        Self::from_controller(
            SyncTokenController::new_uninitialized(transport, opener),
            sensors,
            configuration,
        )
    }

    #[must_use]
    pub fn from_controller(
        controller: SyncTokenController<T, O>,
        sensors: S,
        configuration: EngineConfiguration,
    ) -> Self {
        Self::with_clock(controller, sensors, SystemClock::new(), configuration)
    }
}

impl<T, O, S, C> HPACEngine<T, O, S, C>
where
    T: Transport + Send + 'static,
    O: AdmissionOpener + Send + Sync + 'static,
    S: SensorSuite + 'static,
    C: Clock + 'static,
{
    #[must_use]
    pub fn with_clock(
        controller: SyncTokenController<T, O>,
        sensors: S,
        clock: C,
        configuration: EngineConfiguration,
    ) -> Self {
        let clock = Arc::new(clock);
        let wake = Arc::new(ReactorWake::new());

        let wake_on_clock = Arc::clone(&wake);
        clock.subscribe_time_change(Arc::new(move || wake_on_clock.notify()));

        Self {
            controller: Arc::new(controller),
            sensors: Arc::new(sensors),
            clock,
            configuration,
            bus: EventBus::new(),
            engine: Arc::new(Mutex::new(EngineState::default())),
            wake,
            reactor_thread: Mutex::new(None),
        }
    }

    #[must_use]
    pub const fn controller(&self) -> &Arc<SyncTokenController<T, O>> {
        &self.controller
    }

    #[must_use]
    pub fn sensors(&self) -> &S {
        &self.sensors
    }

    #[must_use]
    pub fn clock(&self) -> &C {
        &self.clock
    }

    #[must_use]
    pub const fn configuration(&self) -> EngineConfiguration {
        self.configuration
    }

    #[must_use]
    pub const fn bus(&self) -> &EventBus {
        &self.bus
    }

    pub fn mark_ready(&self) {
        self.controller.mark_ready();
        self.wake.notify();
    }

    #[must_use]
    pub fn state_snapshot(&self) -> SyncTokenState {
        self.controller.state_snapshot()
    }

    #[must_use]
    pub fn active_class_filter(&self) -> Option<ClassFilter> {
        self.controller.active_class_filter()
    }

    #[must_use]
    pub fn events(&self) -> Vec<String> {
        self.controller.events()
    }

    pub fn with_transport<F, R>(&self, f: F) -> R
    where
        F: FnOnce(&mut T) -> R,
    {
        self.controller.with_transport(f)
    }

    pub fn enqueue_report(
        &self,
        body: ReportBody,
        timestamp: u64,
    ) -> Result<usize, SyncTokenError> {
        let report_type = body.event_type();
        let queue_len = self.controller.enqueue_report(body, timestamp)?;
        self.bus.publish(EngineEvent::ReportQueued {
            report_type,
            queue_len,
        });
        self.wake.push_signal(EngineSignal::FlushPending);
        Ok(queue_len)
    }

    pub fn flush_pending_reports(&self) -> Result<usize, SyncTokenError> {
        self.controller.flush_pending_reports()
    }

    pub fn build_heartbeat_status(&self, uptime_ms: u64) -> Result<Status, SyncTokenError> {
        self.controller.build_heartbeat_status(uptime_ms)
    }

    #[must_use]
    pub fn network_schedule_snapshot(&self) -> NetworkScheduleState {
        self.engine.lock().network.clone()
    }

    pub fn schedule_at(&self, deadline_ms: u64, task: ScheduledTask) -> TimerId {
        let id = self.engine.lock().scheduler.schedule_at(deadline_ms, task);
        self.wake.notify();
        id
    }

    pub fn schedule_every(
        &self,
        first_deadline_ms: u64,
        interval: Duration,
        task: ScheduledTask,
    ) -> TimerId {
        let id = self
            .engine
            .lock()
            .scheduler
            .schedule_every(first_deadline_ms, interval, task);
        self.wake.notify();
        id
    }

    pub fn cancel_timer(&self, id: TimerId) -> bool {
        let removed = self.engine.lock().scheduler.cancel(id);
        if removed {
            self.wake.notify();
        }
        removed
    }

    #[must_use]
    pub fn next_deadline_ms(&self) -> Option<u64> {
        self.engine.lock().scheduler.next_deadline_ms()
    }

    pub fn emit_signal(&self, signal: EngineSignal) {
        self.wake.push_signal(signal);
    }

    pub fn submit_jvm_report(&self, report: JvmSensorReport) {
        let ts = self.clock.now_utc_ms();
        push_jvm_passive(&self.engine, &self.wake, &self.bus, ts, report);
    }

    fn arm_jvm_passive_hook(&self) {
        if !self.configuration.enable_jvm_reports {
            self.sensors.stop_jvm_passive();
            return;
        }
        let weak_engine: Weak<Mutex<EngineState>> = Arc::downgrade(&self.engine);
        let weak_wake: Weak<ReactorWake> = Arc::downgrade(&self.wake);
        let weak_clock: Weak<C> = Arc::downgrade(&self.clock);
        let bus = self.bus.clone();
        self.sensors.start_jvm_passive(Arc::new(move |report| {
            let (Some(engine), Some(wake), Some(clock)) = (
                weak_engine.upgrade(),
                weak_wake.upgrade(),
                weak_clock.upgrade(),
            ) else {
                return;
            };
            push_jvm_passive(&engine, &wake, &bus, clock.now_utc_ms(), report);
        }));
    }

    pub fn wake(&self) {
        self.wake.notify();
    }

    pub fn accept(&self, raw_utf8: &str) -> Result<AcceptChainOutcome, SyncTokenError> {
        let now_ms = self.clock.now_utc_ms();
        let accept = self
            .controller
            .accept(raw_utf8, now_ms)?;

        self.engine.lock().clear_session();
        self.sensors.reset_jvm_session();
        self.arm_jvm_passive_hook();

        self.bus.publish(EngineEvent::SessionAccepted {
            session_id: accept.session_id.clone(),
            device_id: accept.device_id.clone(),
            prefix: accept.prefix,
            report_channel_kid: accept.report_channel_kid.clone(),
            replaced_previous: accept.replaced_previous_session,
        });

        let mut ts_cursor = MonotonicClockCursor::seeded(now_ms);
        let mut prev_sid = accept.session_id.clone();
        let initial_reports = BASELINE_REPORT_SEQUENCE
            .into_iter()
            .map(|step| {
                let body = step.collect(&*self.sensors);
                let ts = ts_cursor.next(&*self.clock);
                let out =
                    send_and_publish(&self.controller, &self.bus, &body, ts, Some(&prev_sid))?;
                prev_sid.clone_from(&out.current_session_id);
                Ok(out)
            })
            .collect::<Result<Vec<_>, SyncTokenError>>()?;

        let arm_ts = self.clock.now_utc_ms();
        self.engine
            .lock()
            .arm_session_timers(arm_ts, self.configuration);
        self.wake.notify();

        Ok(AcceptChainOutcome {
            accept,
            initial_reports,
        })
    }

    pub fn drive_due(&self) -> Result<CycleOutcome, SyncTokenError> {
        let ctx = ReactorContext {
            controller: &self.controller,
            sensors: &*self.sensors,
            bus: &self.bus,
            engine: &self.engine,
            configuration: self.configuration,
        };
        drive_once(&ctx, &*self.clock, &self.wake)
    }

    pub fn start(&self) {
        let mut slot = self.reactor_thread.lock();

        if let Some(existing) = slot.as_ref() {
            if !existing.is_finished() {
                self.wake.notify();
                return;
            }
            if let Some(finished) = slot.take()
                && finished.thread().id() != thread::current().id()
            {
                let _ = finished.join();
            }
        }

        let generation = self.wake.start_generation();

        let ctrl = Arc::clone(&self.controller);
        let sensors = Arc::clone(&self.sensors);
        let clock = Arc::clone(&self.clock);
        let bus = self.bus.clone();
        let engine = Arc::clone(&self.engine);
        let wake = Arc::clone(&self.wake);
        let configuration = self.configuration;

        let handle = thread::Builder::new()
            .name("hpac-reactor".to_owned())
            .spawn(move || {
                let ctx = ReactorContext {
                    controller: &ctrl,
                    sensors: &*sensors,
                    bus: &bus,
                    engine: &engine,
                    configuration,
                };

                loop {
                    if wake.is_generation_stopped(generation) {
                        break;
                    }

                    let seen_epoch = wake.current_epoch();
                    let had_transient_error = match drive_once(&ctx, &*clock, &wake) {
                        Ok(_) => false,
                        Err(SyncTokenError::ShuttingDown { .. }) => {
                            break;
                        }
                        Err(SyncTokenError::NotActive | SyncTokenError::NotReady) => {
                            wake.wait_if_unchanged(generation, seen_epoch, None);
                            continue;
                        }
                        Err(_) => true,
                    };

                    if wake.is_generation_stopped(generation) {
                        break;
                    }

                    let now_ms = clock.now_utc_ms();
                    let next_deadline = engine.lock().scheduler.next_deadline_ms();

                    if let WaitDecision::Park(wait_dur) = compute_reactor_wait(
                        now_ms,
                        next_deadline,
                        had_transient_error,
                        TRANSIENT_ERROR_BACKOFF,
                    ) {
                        wake.wait_if_unchanged(generation, seen_epoch, wait_dur);
                    }
                }
            })
            .expect("failed to spawn hpac-reactor thread");

        *slot = Some(handle);
    }

    pub fn stop(&self) {
        let handle = {
            let mut slot = self.reactor_thread.lock();
            self.wake.signal_stop();
            slot.take()
        };

        if let Some(handle) = handle
            && handle.thread().id() != thread::current().id()
        {
            let _ = handle.join();
        }
    }

    fn reset_engine(&self) {
        self.engine.lock().clear_session();
    }

    pub fn logout(&self) -> Result<LogoutOutcome, SyncTokenError> {
        self.stop();
        self.sensors.stop_jvm_passive();
        self.reset_engine();

        let outcome = self.controller.logout()?;
        self.bus.publish(EngineEvent::SessionLoggedOut {
            previous_session_id: outcome.previous_session_id.clone(),
            flushed_reports: outcome.flushed_reports,
        });
        Ok(outcome)
    }

    #[must_use]
    pub fn shutdown(&self, exit_code: i32) -> LogoutOutcome {
        self.stop();
        self.sensors.stop_jvm_passive();
        self.reset_engine();

        let outcome = self.controller.shutdown(exit_code);
        self.bus.publish(EngineEvent::SessionShutDown {
            exit_code,
            previous_session_id: outcome.previous_session_id.clone(),
            flushed_reports: outcome.flushed_reports,
        });
        outcome
    }
}

impl<T, O, S, C> Drop for HPACEngine<T, O, S, C>
where
    T: Transport + Send + 'static,
    O: AdmissionOpener + Send + Sync + 'static,
    S: SensorSuite + 'static,
    C: Clock + 'static,
{
    fn drop(&mut self) {
        self.stop();
        self.sensors.stop_jvm_passive();
    }
}
