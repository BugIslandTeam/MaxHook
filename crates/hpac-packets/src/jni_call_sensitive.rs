use serde::{Deserialize, Serialize};

use crate::common::JNIMethodCount;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct JNICallSensitive {
    pub sample_count: u64,
    pub tick: u64,
    pub methods: Vec<JNIMethodCount>,
}

impl JNICallSensitive {
    #[must_use]
    pub const fn new(sample_count: u64, tick: u64, methods: Vec<JNIMethodCount>) -> Self {
        Self {
            sample_count,
            tick,
            methods,
        }
    }
}
