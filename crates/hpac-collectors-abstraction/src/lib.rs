use std::sync::{Arc, OnceLock};

use aho_corasick::AhoCorasick;
use hpac_packets::environment_info::ENVIRONMENT_SCHEMA_VERSION_V2;
use hpac_packets::{
    AllocAnomaly, ClassLoaded, EnvironmentInfo, HWIDInfo, InjectionDetected, IntegrityViolation,
    JNICallSensitive, MemoryRegionAnomaly, ModuleList, NetworkAttestation, VMStructAccess,
};
use hpac_utils::encoding::encode_hex_into;

pub const ENVIRONMENT_SCHEMA_VERSION: u64 = ENVIRONMENT_SCHEMA_VERSION_V2;

pub const MODULE_EXCLUDED_GLOBS: [&str; 22] = [
    "*\\MCLDownload\\Game\\.minecraft\\bin\\d4abd45eda44d8516fe1c7a0c4f47a1dd04ab0d1\\*",
    "*\\windows\\system32\\*",
    "*\\windows\\System32\\*",
    "*\\windows\\SYSTEM32\\*",
    "*\\Windows\\system32\\*",
    "*\\Windows\\System32\\*",
    "*\\Windows\\SYSTEM32\\*",
    "*\\WINDOWS\\system32\\*",
    "*\\WINDOWS\\System32\\*",
    "*\\WINDOWS\\SYSTEM32\\*",
    "*\\WINDOWS\\WinSxS\\*",
    "*\\Windows\\WinSxS\\*",
    "*\\SogouInput\\*",
    "*\\sogoupinyin\\*",
    "*\\SogouWBInput\\*",
    "*\\360Safe\\*",
    "*\\iFlytek\\*",
    "*\\BaiduPinyin\\*",
    "*\\iFlyIME\\*",
    "*\\ProgramData\\A-Volute\\*",
    "*\\ProgramData\\Microsoft\\Windows Defender\\Platform\\*",
    "\\MCLDownload\\ext\\jre-v64-220420\\jdk17\\bin\\*",
];

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum JvmSensorReport {
    InjectionDetected(InjectionDetected),
    VMStructAccess(VMStructAccess),
    ClassRedefine(ModuleList),
    ClassLoaded(ClassLoaded),
    AllocAnomaly(AllocAnomaly),
    MemoryRegionAnomaly(MemoryRegionAnomaly),
    JNICallSensitive(JNICallSensitive),
}

pub type JvmReportSink = Arc<dyn Fn(JvmSensorReport) + Send + Sync>;

pub trait SensorSuite: Send + Sync {
    fn process_id(&self) -> u32 {
        std::process::id()
    }

    fn collect_environment(&self) -> EnvironmentInfo;
    fn collect_hwid(&self) -> HWIDInfo;
    fn collect_network(&self, scan_counter: u64) -> NetworkAttestation;
    fn check_integrity(&self, tick: u64) -> Option<IntegrityViolation>;

    fn start_jvm_passive(&self, _sink: JvmReportSink) {}

    fn stop_jvm_passive(&self) {}

    fn reset_jvm_session(&self) {}

    fn collect_jvm_class_loaded(&self, _tick: u64) -> (Option<ClassLoaded>, bool) {
        (None, false)
    }

    fn collect_jvm_class_redefine(&self, _tick: u64) -> (Option<ModuleList>, bool) {
        (None, false)
    }

    fn collect_jvm_alloc_anomaly(&self, _tick: u64) -> Option<AllocAnomaly> {
        None
    }

    fn collect_jvm_jni_call_sensitive(&self, _tick: u64) -> Option<JNICallSensitive> {
        None
    }

    fn check_jvm_injection(&self, _tick: u64) -> Option<InjectionDetected> {
        None
    }

    fn jvm_detector_counts(&self) -> (u64, u64) {
        (0, 0)
    }
}

macro_rules! impl_sensor_suite_deref {
    ($($wrapper:ident),+ $(,)?) => {
        $(
            impl<T: SensorSuite + ?Sized> SensorSuite for $wrapper<T> {
                fn process_id(&self) -> u32 {
                    (**self).process_id()
                }
                fn collect_environment(&self) -> EnvironmentInfo {
                    (**self).collect_environment()
                }
                fn collect_hwid(&self) -> HWIDInfo {
                    (**self).collect_hwid()
                }
                fn collect_network(&self, scan_counter: u64) -> NetworkAttestation {
                    (**self).collect_network(scan_counter)
                }
                fn check_integrity(&self, tick: u64) -> Option<IntegrityViolation> {
                    (**self).check_integrity(tick)
                }
                fn start_jvm_passive(&self, sink: JvmReportSink) {
                    (**self).start_jvm_passive(sink);
                }
                fn stop_jvm_passive(&self) {
                    (**self).stop_jvm_passive();
                }
                fn reset_jvm_session(&self) {
                    (**self).reset_jvm_session();
                }
                fn collect_jvm_class_loaded(&self, tick: u64) -> (Option<ClassLoaded>, bool) {
                    (**self).collect_jvm_class_loaded(tick)
                }
                fn collect_jvm_class_redefine(&self, tick: u64) -> (Option<ModuleList>, bool) {
                    (**self).collect_jvm_class_redefine(tick)
                }
                fn collect_jvm_alloc_anomaly(&self, tick: u64) -> Option<AllocAnomaly> {
                    (**self).collect_jvm_alloc_anomaly(tick)
                }
                fn collect_jvm_jni_call_sensitive(&self, tick: u64) -> Option<JNICallSensitive> {
                    (**self).collect_jvm_jni_call_sensitive(tick)
                }
                fn check_jvm_injection(&self, tick: u64) -> Option<InjectionDetected> {
                    (**self).check_jvm_injection(tick)
                }
                fn jvm_detector_counts(&self) -> (u64, u64) {
                    (**self).jvm_detector_counts()
                }
            }
        )+
    };
}

impl_sensor_suite_deref!(Box, Arc);

struct ModuleExclusionMatcher {
    prefixes: Vec<&'static str>,
    substrings: AhoCorasick,
}

fn module_exclusion_matcher() -> &'static ModuleExclusionMatcher {
    static MATCHER: OnceLock<ModuleExclusionMatcher> = OnceLock::new();
    MATCHER.get_or_init(|| {
        let mut prefixes = Vec::new();
        let mut substrings = Vec::new();
        for glob in MODULE_EXCLUDED_GLOBS {
            if let Some(mid) = glob.strip_prefix('*').and_then(|s| s.strip_suffix('*')) {
                substrings.push(mid);
            } else if let Some(prefix) = glob.strip_suffix('*') {
                prefixes.push(prefix);
            }
        }
        ModuleExclusionMatcher {
            prefixes,
            substrings: AhoCorasick::new(substrings)
                .expect("static module exclusion patterns are valid"),
        }
    })
}

#[inline]
fn strip_drive_prefix(path: &str) -> &str {
    let bytes = path.as_bytes();
    if bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':' {
        &path[2..]
    } else {
        path
    }
}

#[must_use]
pub fn is_excluded_module_path(path: &str) -> bool {
    let normalized = strip_drive_prefix(path);
    let matcher = module_exclusion_matcher();
    matcher
        .prefixes
        .iter()
        .any(|prefix| normalized.starts_with(prefix))
        || matcher.substrings.is_match(normalized)
}

#[must_use]
pub fn format_mac_colon_lower(bytes: &[u8]) -> String {
    if bytes.is_empty() {
        return String::new();
    }
    let mut out = String::with_capacity(bytes.len().saturating_mul(3).saturating_sub(1));
    for (idx, byte) in bytes.iter().enumerate() {
        if idx > 0 {
            out.push(':');
        }
        encode_hex_into(std::slice::from_ref(byte), &mut out, false);
    }
    out
}

#[must_use]
pub fn format_ip_list(addrs: &[String]) -> String {
    let mut out = String::with_capacity(2 + addrs.iter().map(|s| s.len() + 2).sum::<usize>());
    out.push('[');
    for (idx, addr) in addrs.iter().enumerate() {
        if idx > 0 {
            out.push_str(", ");
        }
        out.push_str(addr);
    }
    out.push(']');
    out
}
