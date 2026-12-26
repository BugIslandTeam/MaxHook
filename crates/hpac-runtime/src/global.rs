use std::sync::Arc;

use hpac_collectors_abstraction::SensorSuite;
use hpac_core::accept::AdmissionOpener;
use hpac_core::report::ReportBody;
use hpac_core::sync_token::{LogoutOutcome, SyncTokenError, SyncTokenState};
use hpac_core::transport::Transport;
use hpac_packets::Status;
use parking_lot::Mutex;

use crate::bus::{EngineSignal, EventBus};
use crate::clock::Clock;
use crate::engine::HPACEngine;

pub trait EngineHost: Send + Sync {
    fn init(&self) {}
    fn accept(&self, raw_utf8: &str) -> Result<(), SyncTokenError>;
    fn logout(&self) -> Result<LogoutOutcome, SyncTokenError>;
    fn shutdown(&self, exit_code: i32) -> LogoutOutcome;
    fn state_snapshot(&self) -> SyncTokenState;
    fn events(&self) -> Vec<String>;
    fn bus(&self) -> EventBus;
    fn enqueue_report(&self, body: ReportBody, timestamp: u64) -> Result<usize, SyncTokenError>;
    fn flush_pending_reports(&self) -> Result<usize, SyncTokenError>;
    fn build_heartbeat_status(&self, uptime_ms: u64) -> Result<Status, SyncTokenError>;
    fn emit_signal(&self, signal: EngineSignal);
}

impl<T, O, S, C> EngineHost for HPACEngine<T, O, S, C>
where
    T: Transport + Send + 'static,
    O: AdmissionOpener + Send + Sync + 'static,
    S: SensorSuite + 'static,
    C: Clock + 'static,
{
    fn init(&self) {
        let _ = self.sensors().collect_hwid();
    }

    fn accept(&self, raw_utf8: &str) -> Result<(), SyncTokenError> {
        Self::accept(self, raw_utf8)?;
        Self::start(self);
        Ok(())
    }

    fn logout(&self) -> Result<LogoutOutcome, SyncTokenError> {
        Self::logout(self)
    }

    fn shutdown(&self, exit_code: i32) -> LogoutOutcome {
        Self::shutdown(self, exit_code)
    }

    fn state_snapshot(&self) -> SyncTokenState {
        Self::state_snapshot(self)
    }

    fn events(&self) -> Vec<String> {
        Self::events(self)
    }

    fn bus(&self) -> EventBus {
        Self::bus(self).clone()
    }

    fn enqueue_report(&self, body: ReportBody, timestamp: u64) -> Result<usize, SyncTokenError> {
        Self::enqueue_report(self, body, timestamp)
    }

    fn flush_pending_reports(&self) -> Result<usize, SyncTokenError> {
        Self::flush_pending_reports(self)
    }

    fn build_heartbeat_status(&self, uptime_ms: u64) -> Result<Status, SyncTokenError> {
        Self::build_heartbeat_status(self, uptime_ms)
    }

    fn emit_signal(&self, signal: EngineSignal) {
        Self::emit_signal(self, signal);
    }
}

fn new_default_host() -> Arc<dyn EngineHost> {
    panic!(
        "hpac-runtime has no default collector; call hpac_runtime::global::install before use"
    );
}

static GLOBAL_HOST: Mutex<Option<Arc<dyn EngineHost>>> = Mutex::new(None);

fn current_host() -> Arc<dyn EngineHost> {
    let mut guard = GLOBAL_HOST.lock();
    Arc::clone(guard.get_or_insert_with(new_default_host))
}

pub fn install(host: Box<dyn EngineHost>) {
    let prev = GLOBAL_HOST.lock().replace(Arc::from(host));
    drop(prev);
}

pub fn reset_default() {
    let prev = GLOBAL_HOST.lock().replace(new_default_host());
    drop(prev);
}

pub fn init() {
    current_host().init();
}

pub fn accept(raw_utf8: &str) -> Result<(), SyncTokenError> {
    current_host().accept(raw_utf8)
}

pub fn logout() -> Result<LogoutOutcome, SyncTokenError> {
    current_host().logout()
}

#[must_use]
pub fn shutdown(exit_code: i32) -> LogoutOutcome {
    current_host().shutdown(exit_code)
}

#[must_use]
pub fn state_snapshot() -> SyncTokenState {
    current_host().state_snapshot()
}

#[must_use]
pub fn events() -> Vec<String> {
    current_host().events()
}

#[must_use]
pub fn bus() -> EventBus {
    current_host().bus()
}

pub fn enqueue_report(body: ReportBody, timestamp: u64) -> Result<usize, SyncTokenError> {
    current_host().enqueue_report(body, timestamp)
}

pub fn flush_pending_reports() -> Result<usize, SyncTokenError> {
    current_host().flush_pending_reports()
}

pub fn build_heartbeat_status(uptime_ms: u64) -> Result<Status, SyncTokenError> {
    current_host().build_heartbeat_status(uptime_ms)
}

pub fn emit_signal(signal: EngineSignal) {
    current_host().emit_signal(signal);
}
