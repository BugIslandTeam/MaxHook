use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct HookDetected {
    pub address: u64,
    pub length: u64,
    pub tick: u64,
    pub thread_id: u32,
}

impl HookDetected {
    #[must_use]
    pub const fn new(address: u64, length: u64, tick: u64, thread_id: u32) -> Self {
        Self {
            address,
            length,
            tick,
            thread_id,
        }
    }
}
