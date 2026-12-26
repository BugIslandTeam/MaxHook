use hpac_packets::smbios::smbios_status;
use serde_json::{Value, json};

use crate::report::ReportBody;

#[must_use]
pub fn summarize_report(body: &ReportBody) -> Value {
    match body {
        ReportBody::Status { detail, .. } => json!({
            "type": "heartbeat",
            "uptime_ms": detail.uptime_ms,
            "failure_count": detail.failure_count,
            "last_acked_seq": detail.last_acked_seq,
            "score": detail.score,
            "rd_count": detail.rd_count,
            "actually_rd_count": detail.actually_rd_count,
        }),
        ReportBody::DebuggerDetected { detail, .. } => json!({
            "type": body.event_type().name(),
            "field_count": detail.fields.len(),
        }),
        ReportBody::HookDetected { detail, .. } => json!({
            "type": "hook_detected",
            "address": detail.address,
            "length": detail.length,
            "tick": detail.tick,
            "thread_id": detail.thread_id,
        }),
        ReportBody::InjectionDetected { detail, .. } => json!({
            "type": "injection_detected",
            "cmd": detail.cmd,
            "thread_id": detail.thread_id,
            "tick": detail.tick,
        }),
        ReportBody::IntegrityViolation { detail, .. } => json!({
            "type": "integrity_violation",
            "expected_crc": detail.expected_crc,
            "current_crc": detail.current_crc,
            "text_size": detail.text_size,
        }),
        ReportBody::EnvironmentInfo { detail, .. } => json!({
            "type": "environment_info",
            "module_count": detail.module_count(),
            "integrity": detail.integrity,
        }),
        ReportBody::VMStructAccess { detail, .. } => json!({
            "type": "vm_struct_access",
            "target": detail.target,
            "thread_id": detail.thread_id,
        }),
        ReportBody::ModuleList { detail, .. } => json!({
            "type": "class_redefine",
            "source_count": detail.snapshot.sources.len(),
            "class_count": detail.snapshot.class_count(),
        }),
        ReportBody::ClassLoaded { detail, .. } => json!({
            "type": "class_loaded",
            "source_count": detail.sources.len(),
            "class_count": detail.class_count(),
        }),
        ReportBody::AllocAnomaly { detail, .. } => json!({
            "type": "alloc_anomaly",
            "sample_count": detail.sample_count,
            "class_count": detail.classes.len(),
        }),
        ReportBody::MemoryRegionAnomaly { detail, .. } => json!({
            "type": "alloc_anomaly",
            "address": detail.address,
            "length": detail.length,
            "thread_id": detail.thread_id,
        }),
        ReportBody::SuspiciousThread { detail, .. } => json!({
            "type": "suspicious_thread",
            "thread_id": detail.thread_id,
            "reason": detail.reason,
        }),
        ReportBody::SuspiciousAPC { detail, .. } => json!({
            "type": "suspicious_thread",
            "thread_id": detail.thread_id,
            "reason": detail.reason,
        }),
        ReportBody::HWIDInfo { detail, .. } => json!({
            "mac_count": detail.mac_info.len(),
            "disk_count": detail.disk_info.len(),
            "cpu_count": usize::from(!detail.cpu_info.0.is_empty() || !detail.cpu_info.1.is_empty()),
            "motherboard_count": usize::from(!detail.motherboard_info.0.is_empty() || !detail.motherboard_info.1.is_empty()),
            "account_count": detail.local_accounts.len(),
            "smbios_status": detail.smbios_info.as_ref().map_or(smbios_status::UNAVAILABLE, |s| s.status.as_str()),
        }),
        ReportBody::JNICallSensitive { detail, .. } => json!({
            "type": "jni_call_sensitive",
            "sample_count": detail.sample_count,
            "method_count": detail.methods.len(),
        }),
        ReportBody::NetworkAttestation { detail, .. } => json!({
            "type": "network_attestation",
            "row_count": detail.row_count,
            "peer_count": detail.peer_count,
            "risk_flags": detail.risk_flags,
            "sensor_status": detail.sensor_status,
            "truncated": detail.truncated,
        }),
    }
}
