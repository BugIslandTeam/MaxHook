use serde::{Deserialize, Serialize};

pub const TARGET_HOTSPOT_VM_STRUCTS: &str = "gHotSpotVMStructs";
pub const TARGET_HOTSPOT_VM_TYPES: &str = "gHotSpotVMTypes";

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VMStructAccess {
    pub target: String,
    pub caller_rip: u64,
    pub thread_id: u32,
    pub tick: u64,
}

impl VMStructAccess {
    #[must_use]
    pub fn new(target: impl Into<String>, caller_rip: u64, thread_id: u32, tick: u64) -> Self {
        Self {
            target: target.into(),
            caller_rip,
            thread_id,
            tick,
        }
    }
}
