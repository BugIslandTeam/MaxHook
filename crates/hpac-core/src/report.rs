use std::io::Cursor;

use hpac_packets::{
    AllocAnomaly, ClassSnapshot, EnvironmentInfo, HWIDInfo, HookDetected, InjectionDetected,
    IntegrityViolation, JNICallSensitive, MemoryRegionAnomaly, ModuleList, NetworkAttestation,
    OpaqueEventDetail, Status, SuspiciousAPC, SuspiciousThread, VMStructAccess,
};
use hpac_wire::inner::InnerError;
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};

pub const REPORT_WIRE_VERSION: u64 = 3;

macro_rules! define_event_registry {
    ($(($code:literal, $native:ident, $report:ident, $name:literal)),+ $(,)?) => {
        #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
        pub enum NativeEventType {
            $($native),+
        }

        #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
        pub enum ReportType {
            $($report),+
        }

        impl NativeEventType {
            #[must_use]
            pub const fn code(self) -> u32 {
                match self {
                    $(Self::$native => $code),+
                }
            }

            #[must_use]
            pub const fn name(self) -> &'static str {
                match self {
                    $(Self::$native => $name),+
                }
            }

            #[must_use]
            pub const fn from_code(code: u32) -> Option<Self> {
                match code {
                    $($code => Some(Self::$native),)+
                    _ => None,
                }
            }

            #[must_use]
            pub const fn name_for_code(code: u32) -> &'static str {
                match Self::from_code(code) {
                    Some(ev) => ev.name(),
                    None => "unknown",
                }
            }
        }

        impl ReportType {
            #[must_use]
            pub const fn code(self) -> u32 {
                match self {
                    $(Self::$report => $code),+
                }
            }

            #[must_use]
            pub const fn name(self) -> &'static str {
                match self {
                    $(Self::$report => $name),+
                }
            }

            #[must_use]
            pub const fn native_event_type(self) -> NativeEventType {
                match self {
                    $(Self::$report => NativeEventType::$native),+
                }
            }

            #[must_use]
            pub const fn native_name(self) -> &'static str {
                self.native_event_type().name()
            }

            #[must_use]
            pub const fn from_code(code: u32) -> Option<Self> {
                match code {
                    $($code => Some(Self::$report),)+
                    _ => None,
                }
            }
        }
    };
}

define_event_registry! {
    (0x00, Heartbeat,          Status,             "heartbeat"),
    (0x01, DebuggerDetected,   DebuggerDetected,   "debugger_detected"),
    (0x02, InjectionDetected,  InjectionDetected,  "injection_detected"),
    (0x03, HookDetected,       HookDetected,       "hook_detected"),
    (0x04, IntegrityViolation, IntegrityViolation, "integrity_violation"),
    (0x05, EnvironmentInfo,    EnvironmentInfo,    "environment_info"),
    (0x06, VMStructAccess,     VMStructAccess,     "vm_struct_access"),
    (0x07, ClassRedefine,      ModuleList,         "class_redefine"),
    (0x08, ClassLoaded,        ClassLoaded,        "class_loaded"),
    (0x09, AllocAnomaly,       AllocAnomaly,       "alloc_anomaly"),
    (0x0A, SuspiciousThread,   SuspiciousThread,   "suspicious_thread"),
    (0x0B, HWIDInfo,           HWIDInfo,           "hwid_info"),
    (0x0C, JNICallSensitive,   JNICallSensitive,   "jni_call_sensitive"),
    (0x10, NetworkAttestation, NetworkAttestation, "network_attestation"),
}

#[derive(Serialize)]
struct InnerReportJSON<'a, D> {
    detail: &'a D,
    packet_id: &'a str,
    process_id: u32,
    #[serde(rename = "type")]
    event_type: u32,
    version: u64,
}

macro_rules! define_report_body {
    ($(($variant:ident, $ctor:ident, $ty:ty, $stored:ty, $wrap:expr, $rtype:ident)),+ $(,)?) => {
        #[derive(Debug, Clone, PartialEq, Eq)]
        pub enum ReportBody {
            $($variant { process_id: u32, detail: $stored }),+
        }

        impl ReportBody {
            $(
                #[must_use]
                pub fn $ctor(process_id: u32, detail: &$ty) -> Self {
                    Self::$variant {
                        process_id,
                        detail: ($wrap)(detail.clone()),
                    }
                }
            )+

            #[must_use]
            pub const fn event_type(&self) -> ReportType {
                match self {
                    $(Self::$variant { .. } => ReportType::$rtype),+
                }
            }

            #[must_use]
            pub const fn process_id(&self) -> u32 {
                match self {
                    $(Self::$variant { process_id, .. } => *process_id),+
                }
            }

            #[must_use]
            pub fn to_messagepack(&self, packet_id: &str) -> Vec<u8> {
                let mut out = Vec::with_capacity(256);
                let mut ser = rmp_serde::Serializer::new(&mut out).with_struct_map();
                REPORT_WIRE_VERSION.serialize(&mut ser).expect("Vec write");
                packet_id.serialize(&mut ser).expect("Vec write");
                self.event_type().code().serialize(&mut ser).expect("Vec write");
                self.process_id().serialize(&mut ser).expect("Vec write");
                match self {
                    $(Self::$variant { detail, .. } => detail.serialize(&mut ser)),+
                }
                .expect("Vec write");
                out
            }

            pub fn to_inner_json(&self, packet_id: &str) -> Result<String, serde_json::Error> {
                let event_type = self.event_type().code();
                let process_id = self.process_id();
                match self {
                    $(Self::$variant { detail, .. } => serde_json::to_string(&InnerReportJSON {
                        detail,
                        packet_id,
                        process_id,
                        event_type,
                        version: REPORT_WIRE_VERSION,
                    })),+
                }
            }
        }
    };
}

define_report_body! {
    (Status,              status,                Status,              Status,              std::convert::identity, Status),
    (DebuggerDetected,    debugger_detected,     OpaqueEventDetail,   OpaqueEventDetail,   std::convert::identity, DebuggerDetected),
    (InjectionDetected,   injection_detected,    InjectionDetected,   InjectionDetected,   std::convert::identity, InjectionDetected),
    (HookDetected,        hook_detected,         HookDetected,        HookDetected,        std::convert::identity, HookDetected),
    (IntegrityViolation,  integrity_violation,   IntegrityViolation,  IntegrityViolation,  std::convert::identity, IntegrityViolation),
    (EnvironmentInfo,     environment_info,      EnvironmentInfo,     EnvironmentInfo,     std::convert::identity, EnvironmentInfo),
    (VMStructAccess,      vm_struct_access,      VMStructAccess,      VMStructAccess,      std::convert::identity, VMStructAccess),
    (ModuleList,          module_list,           ModuleList,          ModuleList,          std::convert::identity, ModuleList),
    (ClassLoaded,         class_loaded,          ClassSnapshot,       ClassSnapshot,       std::convert::identity, ClassLoaded),
    (AllocAnomaly,        alloc_anomaly,         AllocAnomaly,        AllocAnomaly,        std::convert::identity, AllocAnomaly),
    (MemoryRegionAnomaly, memory_region_anomaly, MemoryRegionAnomaly, MemoryRegionAnomaly, std::convert::identity, AllocAnomaly),
    (SuspiciousThread,    suspicious_thread,     SuspiciousThread,    SuspiciousThread,    std::convert::identity, SuspiciousThread),
    (SuspiciousAPC,       suspicious_apc,        SuspiciousAPC,       SuspiciousAPC,       std::convert::identity, SuspiciousThread),
    (HWIDInfo,            hwid_info,             HWIDInfo,            Box<HWIDInfo>,       Box::new,               HWIDInfo),
    (JNICallSensitive,    jni_call_sensitive,    JNICallSensitive,    JNICallSensitive,    std::convert::identity, JNICallSensitive),
    (NetworkAttestation,  network_attestation,   NetworkAttestation,  NetworkAttestation,  std::convert::identity, NetworkAttestation),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DecodedReport {
    pub version: u64,
    pub packet_id: String,
    pub event_type: u32,
    pub process_id: u32,
    pub detail: serde_json::Value,
}

impl DecodedReport {
    #[must_use]
    pub const fn native_event_type(&self) -> Option<NativeEventType> {
        NativeEventType::from_code(self.event_type)
    }

    #[must_use]
    pub const fn report_type(&self) -> Option<ReportType> {
        ReportType::from_code(self.event_type)
    }

    pub fn decode_detail<T: DeserializeOwned>(&self) -> Result<T, InnerError> {
        serde_json::from_value(self.detail.clone()).map_err(|e| InnerError::MsgPack(e.to_string()))
    }
}

pub fn decode_report(body: &[u8]) -> Result<DecodedReport, InnerError> {
    let mut cursor = Cursor::new(body);
    let mut de = rmp_serde::Deserializer::new(&mut cursor);
    let map_err = |e: rmp_serde::decode::Error| InnerError::MsgPack(e.to_string());

    let version: u64 = Deserialize::deserialize(&mut de).map_err(map_err)?;
    if version != REPORT_WIRE_VERSION {
        return Err(InnerError::MsgPack(format!(
            "unsupported report wire version: {version} (expected {REPORT_WIRE_VERSION})"
        )));
    }

    let packet_id: String = Deserialize::deserialize(&mut de).map_err(map_err)?;
    if packet_id.is_empty() {
        return Err(InnerError::MsgPack(
            "report packet_id must be non-empty".into(),
        ));
    }

    let event_type: u32 = Deserialize::deserialize(&mut de).map_err(map_err)?;
    let process_id: u32 = Deserialize::deserialize(&mut de).map_err(map_err)?;
    let detail: serde_json::Value = Deserialize::deserialize(&mut de).map_err(map_err)?;

    let consumed = usize::try_from(cursor.position()).unwrap_or(usize::MAX);
    if consumed != body.len() {
        return Err(InnerError::MsgPack(format!(
            "unexpected trailing bytes in report stream: consumed {consumed} of {} bytes",
            body.len()
        )));
    }

    Ok(DecodedReport {
        version,
        packet_id,
        event_type,
        process_id,
        detail,
    })
}
