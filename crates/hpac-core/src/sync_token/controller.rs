use std::fmt;
use std::time::{Duration, Instant};

use hpac_packets::Status;
use hpac_utils::BoundedRing;
use parking_lot::{Condvar, Mutex, MutexGuard};

use crate::accept::{
    AdmissionOpener, AdmissionPrefix, HPAC5_CLOCK_SKEW_TOLERANCE_MS, ParsedAdmission,
};
use crate::model::{
    AcceptToken, BootstrapRequest, ClassFilter, Credentials, PRODUCTION_SERVER_VERIFYING_KEY,
};
use crate::report::ReportBody;
use crate::session::{HeadlessClient, Transport};

use super::active::ActiveSession;
use super::{
    AcceptOutcome, LogoutOutcome, MAX_CONTROLLER_EVENTS, MAX_PENDING_REPORTS, ReportOutcome,
    SyncTokenError, SyncTokenState,
};

enum Slot<T: Transport> {
    Idle { transport: T, logged_out: bool },
    Active(Box<ActiveSession<T>>),
    ShuttingDown { transport: T, exit_code: i32 },
    Transitioning,
}

impl<T: Transport> Slot<T> {
    const fn active_mut(&mut self) -> Result<&mut ActiveSession<T>, SyncTokenError> {
        match self {
            Self::Active(session) => Ok(session),
            Self::ShuttingDown { exit_code, .. } => Err(SyncTokenError::ShuttingDown {
                exit_code: *exit_code,
            }),
            Self::Idle { .. } | Self::Transitioning => Err(SyncTokenError::NotActive),
        }
    }

    const fn active_ref(&self) -> Result<&ActiveSession<T>, SyncTokenError> {
        match self {
            Self::Active(session) => Ok(session),
            Self::ShuttingDown { exit_code, .. } => Err(SyncTokenError::ShuttingDown {
                exit_code: *exit_code,
            }),
            Self::Idle { .. } | Self::Transitioning => Err(SyncTokenError::NotActive),
        }
    }
}

struct ControllerInner<T: Transport> {
    ready: bool,
    slot: Slot<T>,
    events: BoundedRing<String>,
}

pub struct SyncTokenController<T: Transport, O: AdmissionOpener> {
    inner: Mutex<ControllerInner<T>>,
    ready_cv: Condvar,
    opener: O,
    server_verifying_key: Option<[u8; 32]>,
    ready_wait_timeout: Duration,
}

impl<T: Transport, O: AdmissionOpener> fmt::Debug for SyncTokenController<T, O> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SyncTokenController")
            .field("has_server_vk", &self.server_verifying_key.is_some())
            .field("ready_wait_timeout", &self.ready_wait_timeout)
            .finish_non_exhaustive()
    }
}

impl<T: Transport, O: AdmissionOpener> SyncTokenController<T, O> {
    fn create(transport: T, opener: O, ready: bool) -> Self {
        let mut events = BoundedRing::new(MAX_CONTROLLER_EVENTS);
        events.push(
            if ready {
                "#init:ready"
            } else {
                "#init:pending"
            }
            .to_owned(),
        );
        Self {
            inner: Mutex::new(ControllerInner {
                ready,
                slot: Slot::Idle {
                    transport,
                    logged_out: false,
                },
                events,
            }),
            ready_cv: Condvar::new(),
            opener,
            server_verifying_key: Some(PRODUCTION_SERVER_VERIFYING_KEY),
            ready_wait_timeout: Duration::from_millis(250),
        }
    }

    #[must_use]
    pub fn new(transport: T, opener: O) -> Self {
        Self::create(transport, opener, true)
    }

    #[must_use]
    pub fn new_uninitialized(transport: T, opener: O) -> Self {
        Self::create(transport, opener, false)
    }

    #[must_use]
    pub const fn with_server_verifying_key(mut self, verifying_key: [u8; 32]) -> Self {
        self.server_verifying_key = Some(verifying_key);
        self
    }

    #[must_use]
    pub const fn with_ready_wait_timeout(mut self, timeout: Duration) -> Self {
        self.ready_wait_timeout = timeout;
        self
    }

    pub fn mark_ready(&self) {
        let mut guard = self.inner.lock();
        if !guard.ready {
            guard.ready = true;
            guard.events.push("#init:ready".to_owned());
            drop(guard);
            self.ready_cv.notify_all();
        }
    }

    #[must_use]
    pub fn state_snapshot(&self) -> SyncTokenState {
        let guard = self.inner.lock();
        if !guard.ready {
            return SyncTokenState::Uninitialized;
        }

        match &guard.slot {
            Slot::Idle {
                logged_out: false, ..
            }
            | Slot::Transitioning => SyncTokenState::Idle,
            Slot::Idle {
                logged_out: true, ..
            } => SyncTokenState::LoggedOut,
            Slot::Active(session) => session.snapshot(),
            Slot::ShuttingDown { exit_code, .. } => SyncTokenState::ShuttingDown {
                exit_code: *exit_code,
            },
        }
    }

    #[must_use]
    pub fn active_class_filter(&self) -> Option<ClassFilter> {
        self.inner
            .lock()
            .slot
            .active_ref()
            .ok()
            .map(|s| s.client.class_filter())
    }

    #[must_use]
    pub fn pending_report_count(&self) -> usize {
        self.inner
            .lock()
            .slot
            .active_ref()
            .map_or(0, |s| s.pending.len())
    }

    pub fn enqueue_report(
        &self,
        body: ReportBody,
        timestamp: u64,
    ) -> Result<usize, SyncTokenError> {
        let mut guard = self.inner.lock();
        let session = guard.slot.active_mut()?;
        if session.pending.len() >= MAX_PENDING_REPORTS {
            return Err(SyncTokenError::QueueFull {
                capacity: MAX_PENDING_REPORTS,
            });
        }
        session.pending.push_back((body, timestamp));
        Ok(session.pending.len())
    }

    pub fn flush_pending_reports(&self) -> Result<usize, SyncTokenError> {
        let mut guard = self.inner.lock();
        let ControllerInner { slot, events, .. } = &mut *guard;
        slot.active_mut()?.flush_strict(events)
    }

    pub fn build_heartbeat_status(&self, uptime_ms: u64) -> Result<Status, SyncTokenError> {
        self.inner
            .lock()
            .slot
            .active_ref()
            .map(|s| s.build_status(uptime_ms))
    }

    #[must_use]
    pub fn events(&self) -> Vec<String> {
        self.inner.lock().events.to_vec()
    }

    pub fn with_transport<F, R>(&self, f: F) -> R
    where
        F: FnOnce(&mut T) -> R,
    {
        let mut guard = self.inner.lock();
        match &mut guard.slot {
            Slot::Idle { transport, .. } | Slot::ShuttingDown { transport, .. } => f(transport),
            Slot::Active(session) => f(session.client.transport_mut()),
            Slot::Transitioning => unreachable!("slot never left in Transitioning"),
        }
    }

    fn parse_and_open_admission(
        &self,
        raw_utf8: &str,
        now_ms: u64,
    ) -> Result<(AcceptToken, AdmissionPrefix, Credentials), SyncTokenError> {
        let trimmed = raw_utf8.trim();
        if trimmed.is_empty() {
            return Err(SyncTokenError::EmptyToken);
        }

        let token = AcceptToken::parse(trimmed)?;

        let parsed = token.parse_admission()?;

        let (prefix, creds) = match parsed {
            ParsedAdmission::HPAC5(pkt) => {
                pkt.validate_at_with_skew(now_ms, HPAC5_CLOCK_SKEW_TOLERANCE_MS)?;
                let creds = self.opener.open_hpac5(&pkt).map_err(|err| {
                    SyncTokenError::OpenerRejected(err.to_string())
                })?;
                (AdmissionPrefix::HPAC5, creds)
            }
            ParsedAdmission::HPAC4(pkt) => {
                let creds = self.opener.open_hpac4(&pkt).map_err(|err| {
                    SyncTokenError::OpenerRejected(err.to_string())
                })?;
                (AdmissionPrefix::HPAC4, creds)
            }
        };

        Ok((token, prefix, creds))
    }

    fn wait_until_ready<'a>(
        &self,
        mut guard: MutexGuard<'a, ControllerInner<T>>,
    ) -> Result<MutexGuard<'a, ControllerInner<T>>, SyncTokenError> {
        if guard.ready {
            return Ok(guard);
        }

        let deadline = Instant::now() + self.ready_wait_timeout;
        while !guard.ready {
            if self.ready_cv.wait_until(&mut guard, deadline).timed_out() {
                break;
            }
        }

        if !guard.ready {
            return Err(SyncTokenError::NotReady);
        }

        Ok(guard)
    }

    pub fn accept(&self, raw_utf8: &str, now_ms: u64) -> Result<AcceptOutcome, SyncTokenError> {
        let (token, prefix, creds) = self.parse_and_open_admission(raw_utf8, now_ms)?;

        let mut guard = self.wait_until_ready(self.inner.lock())?;

        match &guard.slot {
            Slot::ShuttingDown { exit_code, .. } => {
                return Err(SyncTokenError::ShuttingDown {
                    exit_code: *exit_code,
                });
            }
            Slot::Active(s) if s.active_token.eq_ignore_ascii_case(token.as_str()) => {
                guard.events.push("@accept:duplicate_ignored".to_owned());
                return Err(SyncTokenError::DuplicateActiveToken);
            }
            Slot::Transitioning => return Err(SyncTokenError::NotActive),
            _ => {}
        }

        let (transport, replaced_previous_session) = match std::mem::replace(
            &mut guard.slot,
            Slot::Transitioning,
        ) {
            Slot::Idle { transport, .. } => {
                (transport, false)
            }
            Slot::Active(s) => {
                let prev_sid = s.client.exchange_response().session_id.clone();
                guard
                    .events
                    .push(format!("##accept:replace_session:{prev_sid}"));
                (s.client.into_transport(), true)
            }
            Slot::ShuttingDown { .. } | Slot::Transitioning => unreachable!(),
        };

        self.execute_handshake(
            &mut guard,
            transport,
            (token, prefix, creds),
            replaced_previous_session,
        )
    }

    fn execute_handshake(
        &self,
        inner: &mut ControllerInner<T>,
        transport: T,
        (token, prefix, mut creds): (AcceptToken, AdmissionPrefix, Credentials),
        replaced_previous_session: bool,
    ) -> Result<AcceptOutcome, SyncTokenError> {
        let bootstrap_handle = if let Some((token_handle, exact_kid)) =
            crate::accept::take_admission_bootstrap_context(&creds.kid)
        {
            creds.kid = exact_kid;
            token_handle
        } else {
            BootstrapRequest::generate().bootstrap_handle
        };

        let kid = creds.kid.clone();
        let mut accepted = HeadlessClient::new(
            transport,
            creds,
            token.clone(),
            rand::random(),
            bootstrap_handle,
        );
        if let Some(vk) = self.server_verifying_key {
            accepted = accepted.with_server_verifying_key(vk);
        }

        let (bootstrapped, _) = match accepted.redeem_preserving_transport() {
            Ok(ok) => ok,
            Err((transport, err)) => {
                return Err(restore_idle_after_handshake_failure(
                    inner,
                    transport,
                    err,
                    "@accept:redeem_failed",
                ));
            }
        };
        let bootstrap_id = bootstrapped.bootstrap_response().bootstrap_id.clone();

        let (exchanged, _) = match bootstrapped.exchange_preserving_transport() {
            Ok(ok) => ok,
            Err((transport, err)) => {
                return Err(restore_idle_after_handshake_failure(
                    inner,
                    transport,
                    err,
                    "@accept:exchange_failed",
                ));
            }
        };

        let ex = exchanged.exchange_response();
        let outcome = AcceptOutcome {
            prefix,
            replaced_previous_session,
            kid,
            bootstrap_id,
            session_id: ex.session_id.clone(),
            device_id: ex.device_id.clone(),
            report_channel_kid: exchanged.report_channel().kid.clone(),
            session_expires_at: ex.session_expires_at,
        };
        inner.events.push(format!(
            "#accept:active:{}:{}",
            prefix.as_str().trim_end_matches('.'),
            outcome.session_id
        ));
        inner.slot = Slot::Active(Box::new(ActiveSession::new(
            exchanged,
            prefix,
            token.into_inner(),
        )));

        Ok(outcome)
    }

    pub fn send_report(
        &self,
        body: &ReportBody,
        timestamp: u64,
    ) -> Result<ReportOutcome, SyncTokenError> {
        let mut guard = self.inner.lock();
        let ControllerInner { slot, events, .. } = &mut *guard;
        slot.active_mut()?.dispatch(body, timestamp, events)
    }

    pub fn logout(&self) -> Result<LogoutOutcome, SyncTokenError> {
        let mut guard = self.inner.lock();
        if let Slot::ShuttingDown { exit_code, .. } = &guard.slot {
            return Err(SyncTokenError::ShuttingDown {
                exit_code: *exit_code,
            });
        }

        let (transport, outcome) = teardown_slot(&mut guard, None);
        if let Some(transport) = transport {
            guard.slot = Slot::Idle {
                transport,
                logged_out: true,
            };
        }
        Ok(outcome)
    }

    #[must_use]
    pub fn shutdown(&self, exit_code: i32) -> LogoutOutcome {
        let mut guard = self.inner.lock();
        let (transport, outcome) = teardown_slot(&mut guard, Some(exit_code));
        guard.ready = true;
        if let Some(transport) = transport {
            guard.slot = Slot::ShuttingDown {
                transport,
                exit_code,
            };
        }
        drop(guard);
        self.ready_cv.notify_all();
        outcome
    }
}

fn restore_idle_after_handshake_failure<T: Transport>(
    inner: &mut ControllerInner<T>,
    transport: T,
    err: crate::session::SessionError,
    event_marker: &'static str,
) -> SyncTokenError {
    inner.slot = Slot::Idle {
        transport,
        logged_out: false,
    };
    inner.events.push(event_marker.to_owned());
    SyncTokenError::Session(err)
}

const fn idle_logout_outcome() -> LogoutOutcome {
    LogoutOutcome {
        had_active_session: false,
        previous_session_id: None,
        flushed_reports: 0,
    }
}

fn teardown_slot<T: Transport>(
    guard: &mut ControllerInner<T>,
    shutdown_exit: Option<i32>,
) -> (Option<T>, LogoutOutcome) {
    match std::mem::replace(&mut guard.slot, Slot::Transitioning) {
        Slot::Active(session) => {
            let (transport, sid, flushed) = session.drain_best_effort(&mut guard.events);
            let marker = shutdown_exit.map_or_else(
                || format!("#logout:cleared:{sid}:flushed={flushed}"),
                |code| format!("#shutdown:exit={code}:cleared={sid}:flushed={flushed}"),
            );
            guard.events.push(marker);
            (
                Some(transport),
                LogoutOutcome {
                    had_active_session: true,
                    previous_session_id: Some(sid),
                    flushed_reports: flushed,
                },
            )
        }
        Slot::Idle { transport, .. } => {
            let marker = shutdown_exit.map_or_else(
                || "#logout:already_idle".to_owned(),
                |code| format!("#shutdown:exit={code}"),
            );
            guard.events.push(marker);
            (Some(transport), idle_logout_outcome())
        }
        Slot::ShuttingDown { transport, .. } => (Some(transport), idle_logout_outcome()),
        Slot::Transitioning => (None, idle_logout_outcome()),
    }
}
