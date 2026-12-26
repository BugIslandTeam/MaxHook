use serde::{Deserialize, Serialize};

use crate::common::ClassCount;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AllocAnomaly {
    pub sample_count: u64,
    pub sample_interval: u64,
    pub tick: u64,
    pub classes: Vec<ClassCount>,
}

impl AllocAnomaly {
    #[must_use]
    pub const fn new(
        sample_count: u64,
        sample_interval: u64,
        tick: u64,
        classes: Vec<ClassCount>,
    ) -> Self {
        Self {
            sample_count,
            sample_interval,
            tick,
            classes,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct MemoryRegionAnomaly {
    pub address: u64,
    pub length: u64,
    pub tick: u64,
    pub thread_id: u32,
}

impl MemoryRegionAnomaly {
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
