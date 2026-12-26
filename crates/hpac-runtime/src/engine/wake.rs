use std::collections::VecDeque;
use std::time::{Duration, Instant};

use parking_lot::{Condvar, Mutex};

use crate::bus::EngineSignal;

struct WakeState {
    epoch: u64,
    next_generation: u64,
    active_generation: Option<u64>,
    signals: VecDeque<EngineSignal>,
}

pub(super) struct ReactorWake {
    state: Mutex<WakeState>,
    cv: Condvar,
}

impl ReactorWake {
    pub(super) const fn new() -> Self {
        Self {
            state: Mutex::new(WakeState {
                epoch: 0,
                next_generation: 0,
                active_generation: None,
                signals: VecDeque::new(),
            }),
            cv: Condvar::new(),
        }
    }

    fn bump_and_notify(&self, state: &mut WakeState) {
        state.epoch = state.epoch.wrapping_add(1);
        self.cv.notify_all();
    }

    pub(super) fn current_epoch(&self) -> u64 {
        self.state.lock().epoch
    }

    pub(super) fn is_generation_stopped(&self, generation: u64) -> bool {
        self.state.lock().active_generation != Some(generation)
    }

    pub(super) fn start_generation(&self) -> u64 {
        let mut st = self.state.lock();
        st.next_generation = st.next_generation.wrapping_add(1);
        let generation = st.next_generation;
        st.active_generation = Some(generation);
        self.bump_and_notify(&mut st);
        generation
    }

    pub(super) fn notify(&self) {
        let mut st = self.state.lock();
        self.bump_and_notify(&mut st);
    }

    pub(super) fn push_signal(&self, signal: EngineSignal) {
        let mut st = self.state.lock();
        st.signals.push_back(signal);
        self.bump_and_notify(&mut st);
    }

    pub(super) fn drain_signals(&self) -> Vec<EngineSignal> {
        self.state.lock().signals.drain(..).collect()
    }

    pub(super) fn signal_stop(&self) {
        let mut st = self.state.lock();
        st.active_generation = None;
        self.bump_and_notify(&mut st);
    }

    pub(super) fn wait_if_unchanged(
        &self,
        generation: u64,
        seen_epoch: u64,
        wait_duration: Option<Duration>,
    ) {
        let mut guard = self.state.lock();
        let should_wait = |st: &WakeState| {
            st.active_generation == Some(generation)
                && st.epoch == seen_epoch
                && st.signals.is_empty()
        };

        match wait_duration {
            Some(dur) => {
                let deadline = Instant::now() + dur;
                while should_wait(&guard) {
                    if self.cv.wait_until(&mut guard, deadline).timed_out() {
                        break;
                    }
                }
            }
            None => {
                while should_wait(&guard) {
                    self.cv.wait(&mut guard);
                }
            }
        }
    }
}
