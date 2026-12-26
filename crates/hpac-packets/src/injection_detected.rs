use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct InjectionDetected {
    #[serde(default)]
    pub cmd: String,
    #[serde(default)]
    pub args: serde_json::Value,
    #[serde(default)]
    pub thread_id: u32,
    #[serde(default)]
    pub tick: u64,
    #[serde(flatten)]
    pub extra: serde_json::Map<String, serde_json::Value>,
}

impl InjectionDetected {
    #[must_use]
    pub fn new(cmd: impl Into<String>, args: serde_json::Value, thread_id: u32, tick: u64) -> Self {
        Self {
            cmd: cmd.into(),
            args,
            thread_id,
            tick,
            extra: serde_json::Map::new(),
        }
    }
}
