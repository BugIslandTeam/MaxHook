use serde::{Deserialize, Serialize};

pub const REASON_UNMAPPED_START: &str =
    "start_address not in any loaded module (possible remote thread / shellcode)";

pub const REASON_SENSITIVE_API_START: &str = "thread start is sensitive API (possible injection)";

pub const REASON_UNMAPPED_APC: &str = "APC routine not in any loaded module";

pub const REASON_SENSITIVE_API_APC: &str = "APC dispatching sensitive API";

macro_rules! define_suspicious_event {
    (
        $(#[$meta:meta])*
        pub struct $name:ident {
            $entry_field:ident,
            $arg_field:ident,
        }
    ) => {
        $(#[$meta])*
        #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
        pub struct $name {
            pub thread_id: u32,
            pub $entry_field: u64,
            pub $arg_field: u64,
            #[serde(default, skip_serializing_if = "Option::is_none")]
            pub module: Option<String>,
            #[serde(default, skip_serializing_if = "Option::is_none")]
            pub export: Option<String>,
            pub tick: u64,
            pub reason: String,
            #[serde(default, skip_serializing_if = "Option::is_none")]
            pub loaded_dll: Option<String>,
        }

        impl $name {
            #[must_use]
            pub fn new(
                thread_id: u32,
                $entry_field: u64,
                $arg_field: u64,
                tick: u64,
                reason: impl Into<String>,
            ) -> Self {
                Self {
                    thread_id,
                    $entry_field,
                    $arg_field,
                    module: None,
                    export: None,
                    tick,
                    reason: reason.into(),
                    loaded_dll: None,
                }
            }

            #[must_use]
            pub fn with_sensitive_api(
                mut self,
                module: impl Into<String>,
                export: impl Into<String>,
                loaded_dll: Option<String>,
            ) -> Self {
                self.module = Some(module.into());
                self.export = Some(export.into());
                self.loaded_dll = loaded_dll;
                self
            }
        }
    };
}

define_suspicious_event! {
    pub struct SuspiciousThread {
        start_address,
        param,
    }
}

define_suspicious_event! {
    pub struct SuspiciousAPC {
        apc_routine,
        apc_argument,
    }
}
