use std::fmt;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, mpsc};

use hpac_core::accept::AdmissionPrefix;
use hpac_core::report::{ReportBody, ReportType};
use hpac_core::summary::summarize_report;
use hpac_core::sync_token::ReportOutcome;
use hpac_packets::IntegrityViolation;
use hpac_utils::BoundedRing;
use parking_lot::Mutex;

use crate::scheduler::ScheduledTask;

pub const DEFAULT_EVENT_HISTORY_CAPACITY: usize = 256;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct SubscriptionId(pub u64);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EngineSignal {
    FlushPending,
    FlushJvmPassive,
    TriggerTask(ScheduledTask),
    ForceNetworkEmit,
}

#[derive(Debug, Clone)]
pub struct DispatchedReport {
    pub report_type: ReportType,
    pub summary: serde_json::Value,
    pub current_session_id: String,
    pub next_seq: u64,
    pub resumed_on_401: bool,
    pub proactively_resumed: bool,
}

impl DispatchedReport {
    pub(crate) fn from_outcome(body: &ReportBody, outcome: ReportOutcome) -> Self {
        Self {
            report_type: body.event_type(),
            summary: summarize_report(body),
            current_session_id: outcome.current_session_id,
            next_seq: outcome.next_seq,
            resumed_on_401: outcome.resumed_on_401,
            proactively_resumed: outcome.proactively_resumed,
        }
    }
}

#[derive(Debug, Clone)]
pub enum EngineEvent {
    SessionAccepted {
        session_id: String,
        device_id: String,
        prefix: AdmissionPrefix,
        report_channel_kid: String,
        replaced_previous: bool,
    },
    SessionResumed {
        previous_session_id: Option<String>,
        current_session_id: String,
        proactive: bool,
    },
    SessionLoggedOut {
        previous_session_id: Option<String>,
        flushed_reports: u64,
    },
    SessionShutDown {
        exit_code: i32,
        previous_session_id: Option<String>,
        flushed_reports: u64,
    },
    ReportQueued {
        report_type: ReportType,
        queue_len: usize,
    },
    JvmPassiveQueued {
        event_type: ReportType,
        queue_len: usize,
    },
    ReportDispatched(DispatchedReport),
    ReportFailed {
        report_type: ReportType,
        reason: String,
    },
    NetworkScanned {
        scan_counter: u64,
        risky: bool,
        changed: bool,
        urgent: bool,
        should_emit: bool,
        next_scan_ms: u64,
    },
    NetworkAPIRecheckScheduled {
        next_recheck_ms: u64,
    },
    IntegrityViolationDetected(IntegrityViolation),
    TimerFired {
        task: ScheduledTask,
        scheduled_at_ms: u64,
        fired_at_ms: u64,
    },
    SignalProcessed {
        signal: EngineSignal,
    },
}

type EventHandler = Arc<dyn Fn(&EngineEvent) + Send + Sync>;

struct BusState {
    channels: Vec<mpsc::Sender<EngineEvent>>,
    handlers: Vec<(SubscriptionId, EventHandler)>,
    history: BoundedRing<EngineEvent>,
}

#[derive(Clone)]
pub struct EventBus {
    state: Arc<Mutex<BusState>>,
    next_id: Arc<AtomicU64>,
}

impl fmt::Debug for EventBus {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("EventBus")
            .field("subscribers", &self.subscriber_count())
            .finish()
    }
}

impl Default for EventBus {
    fn default() -> Self {
        Self::new()
    }
}

impl EventBus {
    #[must_use]
    pub fn new() -> Self {
        Self::with_history_capacity(DEFAULT_EVENT_HISTORY_CAPACITY)
    }

    #[must_use]
    pub fn with_history_capacity(history_cap: usize) -> Self {
        Self {
            state: Arc::new(Mutex::new(BusState {
                channels: Vec::new(),
                handlers: Vec::new(),
                history: BoundedRing::new(history_cap),
            })),
            next_id: Arc::new(AtomicU64::new(1)),
        }
    }

    #[must_use]
    pub fn subscribe(&self) -> mpsc::Receiver<EngineEvent> {
        let (tx, rx) = mpsc::channel();
        self.state.lock().channels.push(tx);
        rx
    }

    pub fn on_event<F>(&self, handler: F) -> SubscriptionId
    where
        F: Fn(&EngineEvent) + Send + Sync + 'static,
    {
        let id = SubscriptionId(self.next_id.fetch_add(1, Ordering::Relaxed));
        self.state.lock().handlers.push((id, Arc::new(handler)));
        id
    }

    #[must_use]
    pub fn unsubscribe(&self, id: SubscriptionId) -> bool {
        let mut st = self.state.lock();
        let before = st.handlers.len();
        st.handlers.retain(|(existing, _)| *existing != id);
        st.handlers.len() < before
    }

    pub fn publish(&self, event: EngineEvent) {
        let handlers: Vec<EventHandler> = {
            let mut st = self.state.lock();

            st.channels.retain(|tx| tx.send(event.clone()).is_ok());

            if st.handlers.is_empty() {
                st.history.push(event);
                return;
            }

            st.history.push(event.clone());
            st.handlers.iter().map(|(_, h)| Arc::clone(h)).collect()
        };

        for handler in &handlers {
            handler(&event);
        }
    }

    #[must_use]
    pub fn history(&self) -> Vec<EngineEvent> {
        self.state.lock().history.to_vec()
    }

    #[must_use]
    pub fn subscriber_count(&self) -> usize {
        let st = self.state.lock();
        st.channels.len() + st.handlers.len()
    }
}
