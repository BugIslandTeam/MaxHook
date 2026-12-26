use serde::ser::SerializeStruct;
use serde::{Deserialize, Serialize, Serializer};

use crate::common::ClassSource;

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct ClassSnapshot {
    pub schema_version: u64,
    pub thread_id: u32,
    pub tick: u64,
    pub sources: Vec<ClassSource>,
}

pub type ClassLoaded = ClassSnapshot;

impl ClassSnapshot {
    #[must_use]
    pub const fn new(
        schema_version: u64,
        thread_id: u32,
        tick: u64,
        sources: Vec<ClassSource>,
    ) -> Self {
        Self {
            schema_version,
            thread_id,
            tick,
            sources,
        }
    }

    #[must_use]
    pub fn class_count(&self) -> u64 {
        self.sources
            .iter()
            .map(|source| source.classes.len() as u64)
            .sum()
    }
}

impl Serialize for ClassSnapshot {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        let mut state = serializer.serialize_struct("ClassSnapshot", 6)?;
        state.serialize_field("schema_version", &self.schema_version)?;
        state.serialize_field("source_count", &(self.sources.len() as u64))?;
        state.serialize_field("class_count", &self.class_count())?;
        state.serialize_field("thread_id", &self.thread_id)?;
        state.serialize_field("tick", &self.tick)?;
        state.serialize_field("sources", &self.sources)?;
        state.end()
    }
}
