use std::cmp::{Ordering, Reverse};
use std::collections::{BinaryHeap, HashMap};
use std::iter;
use std::time::Duration;

use hpac_utils::time::duration_as_millis_u64;

const HEAP_COMPACTION_MIN_LEN: usize = 64;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct TimerId(pub u64);

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ScheduledTask {
    Heartbeat,
    NetworkScan,
    NetworkAPIRecheck,
    IntegrityCheck,
    JvmClassLoadedScan,
    JvmClassRedefineScan,
    JvmAllocSample,
    JvmJniFlush,
    JvmInjectionCheck,
    FlushPendingReports,
    Custom(u64),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DueTimer {
    pub id: TimerId,
    pub task: ScheduledTask,
    pub deadline_ms: u64,
    pub interval_ms: Option<u64>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct TimerEntry {
    deadline_ms: u64,
    seq: u64,
    id: TimerId,
    task: ScheduledTask,
    interval_ms: Option<u64>,
}

impl Ord for TimerEntry {
    fn cmp(&self, other: &Self) -> Ordering {
        self.deadline_ms
            .cmp(&other.deadline_ms)
            .then_with(|| self.seq.cmp(&other.seq))
    }
}

impl PartialOrd for TimerEntry {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

#[derive(Debug, Default)]
pub struct TimerScheduler {
    heap: BinaryHeap<Reverse<TimerEntry>>,
    active: HashMap<TimerId, ScheduledTask>,
    next_id: u64,
    next_seq: u64,
}

impl TimerScheduler {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    const fn alloc_id(&mut self) -> TimerId {
        self.next_id = self.next_id.saturating_add(1);
        TimerId(self.next_id)
    }

    const fn alloc_seq(&mut self) -> u64 {
        self.next_seq = self.next_seq.saturating_add(1);
        self.next_seq
    }

    fn maybe_compact_heap(&mut self) {
        if self.heap.len() >= HEAP_COMPACTION_MIN_LEN
            && self.heap.len() > self.active.len().saturating_mul(4)
        {
            self.heap
                .retain(|Reverse(entry)| self.active.contains_key(&entry.id));
        }
    }

    fn push_entry(
        &mut self,
        id: TimerId,
        deadline_ms: u64,
        task: ScheduledTask,
        interval_ms: Option<u64>,
    ) {
        let seq = self.alloc_seq();
        self.active.insert(id, task);
        self.heap.push(Reverse(TimerEntry {
            deadline_ms,
            seq,
            id,
            task,
            interval_ms,
        }));
    }

    pub fn schedule_at(&mut self, deadline_ms: u64, task: ScheduledTask) -> TimerId {
        let id = self.alloc_id();
        self.push_entry(id, deadline_ms, task, None);
        id
    }

    pub fn schedule_after(&mut self, now_ms: u64, delay: Duration, task: ScheduledTask) -> TimerId {
        let deadline_ms = now_ms.saturating_add(duration_as_millis_u64(delay));
        self.schedule_at(deadline_ms, task)
    }

    pub fn schedule_every(
        &mut self,
        first_deadline_ms: u64,
        interval: Duration,
        task: ScheduledTask,
    ) -> TimerId {
        let id = self.alloc_id();
        let interval_ms = duration_as_millis_u64(interval).max(1);
        self.push_entry(id, first_deadline_ms, task, Some(interval_ms));
        id
    }

    pub fn cancel(&mut self, id: TimerId) -> bool {
        let removed = self.active.remove(&id).is_some();
        if removed {
            self.maybe_compact_heap();
        }
        removed
    }

    pub fn cancel_task(&mut self, task: ScheduledTask) -> usize {
        let before = self.active.len();
        self.active.retain(|_, t| *t != task);
        let removed = before - self.active.len();
        if removed > 0 {
            self.maybe_compact_heap();
        }
        removed
    }

    pub fn clear(&mut self) {
        self.heap.clear();
        self.active.clear();
    }

    #[must_use]
    pub fn pending_count(&self) -> usize {
        self.active.len()
    }

    #[must_use]
    pub fn heap_len(&self) -> usize {
        self.heap.len()
    }

    fn purge_cancelled_top(&mut self) {
        while let Some(Reverse(top)) = self.heap.peek() {
            if self.active.contains_key(&top.id) {
                break;
            }
            self.heap.pop();
        }
    }

    pub fn next_deadline_ms(&mut self) -> Option<u64> {
        self.purge_cancelled_top();
        self.heap.peek().map(|Reverse(e)| e.deadline_ms)
    }

    fn pop_next_due_entry(&mut self, now_ms: u64) -> Option<DueTimer> {
        loop {
            self.purge_cancelled_top();
            if self.heap.peek()?.0.deadline_ms > now_ms {
                return None;
            }
            let Reverse(entry) = self.heap.pop()?;
            if self.active.remove(&entry.id).is_some() {
                return Some(DueTimer {
                    id: entry.id,
                    task: entry.task,
                    deadline_ms: entry.deadline_ms,
                    interval_ms: entry.interval_ms,
                });
            }
        }
    }

    pub fn pop_due(&mut self, now_ms: u64) -> Vec<DueTimer> {
        let due: Vec<DueTimer> = iter::from_fn(|| self.pop_next_due_entry(now_ms)).collect();
        for timer in &due {
            if let Some(interval_ms) = timer.interval_ms {
                self.push_entry(
                    timer.id,
                    now_ms.saturating_add(interval_ms),
                    timer.task,
                    Some(interval_ms),
                );
            }
        }
        due
    }
}
