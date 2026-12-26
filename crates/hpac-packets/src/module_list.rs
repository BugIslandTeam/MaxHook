use serde::{Deserialize, Serialize};

use crate::class_loaded::ClassSnapshot;
use crate::common::ClassSource;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(transparent)]
pub struct ModuleList {
    pub snapshot: ClassSnapshot,
}

pub type ClassRedefine = ModuleList;

impl ModuleList {
    #[must_use]
    pub const fn new(
        schema_version: u64,
        thread_id: u32,
        tick: u64,
        sources: Vec<ClassSource>,
    ) -> Self {
        Self {
            snapshot: ClassSnapshot::new(schema_version, thread_id, tick, sources),
        }
    }

    #[must_use]
    pub const fn from_snapshot(snapshot: ClassSnapshot) -> Self {
        Self { snapshot }
    }
}
