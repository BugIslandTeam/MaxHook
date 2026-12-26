pub mod scoring;

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

pub use crate::common::{AF_IPV4, AF_IPV6, evidence_flags};
use crate::common::{EvidenceRow, PeerProcess, SelfLoopbackGroup, TCPRow};
pub use scoring::{
    API_INTEGRITY_PARTIAL_BIT, API_INTEGRITY_TAMPER_MASK, RiskMetrics, compute_evidence_flags,
    compute_risk_flags, derive_sensor_status, group_self_loopback, risk_flags,
};

pub const DETAIL_SCHEMA_V4: u64 = 4;
pub const MAX_EVIDENCE_ROWS: usize = 32;
pub const MAX_PEER_PROCESSES: usize = 64;
pub const SCAN_INTERVAL_MS: u64 = 30_000;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NetworkScanContext {
    pub self_pid: Option<u32>,
    pub scan_counter: u64,
    pub duration_us: u64,
    pub source_mask: u64,
    pub api_integrity_flags: u64,
    pub win32_error_v4: u64,
    pub win32_error_v6: u64,
    pub total_peer_count: Option<u64>,
}

impl Default for NetworkScanContext {
    fn default() -> Self {
        Self::new(0, 0)
    }
}

impl NetworkScanContext {
    #[must_use]
    pub const fn new(scan_counter: u64, duration_us: u64) -> Self {
        Self {
            self_pid: None,
            scan_counter,
            duration_us,
            source_mask: 3,
            api_integrity_flags: 0,
            win32_error_v4: 0,
            win32_error_v6: 0,
            total_peer_count: None,
        }
    }

    #[must_use]
    pub const fn with_self_pid(mut self, self_pid: Option<u32>) -> Self {
        self.self_pid = self_pid;
        self
    }

    #[must_use]
    pub const fn with_source_mask(mut self, source_mask: u64) -> Self {
        self.source_mask = source_mask;
        self
    }

    #[must_use]
    pub const fn with_api_integrity_flags(mut self, api_integrity_flags: u64) -> Self {
        self.api_integrity_flags = api_integrity_flags;
        self
    }

    #[must_use]
    pub const fn with_win32_errors(mut self, v4: u64, v6: u64) -> Self {
        self.win32_error_v4 = v4;
        self.win32_error_v6 = v6;
        self
    }

    #[must_use]
    pub const fn with_total_peer_count(mut self, total_peer_count: u64) -> Self {
        self.total_peer_count = Some(total_peer_count);
        self
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NetworkAttestation {
    pub detail_schema: u64,
    pub scan_counter: u64,
    pub duration_us: u64,
    pub sensor_status: String,
    pub source_mask: u64,
    pub api_integrity_flags: u64,
    pub win32_error_v4: u64,
    pub win32_error_v6: u64,
    pub row_count: u64,
    pub listen_count: u64,
    pub loopback_count: u64,
    pub peer_count: u64,
    pub self_loopback_pair_count: u64,
    pub self_loopback_unpaired_count: u64,
    pub cross_process_loopback_count: u64,
    pub self_loopback_groups: serde_json::Value,
    pub established_count: u64,
    pub risk_flags: u64,
    pub truncated: bool,
    pub evidence: Vec<EvidenceRow>,
    pub peer_processes: Vec<PeerProcess>,
}

struct RowSummary {
    listen_count: u64,
    established_count: u64,
    loopback_count: u64,
    cross_process_loopback_count: u64,
    eligible_count: usize,
    evidence: Vec<EvidenceRow>,
    self_loopback_by_af: BTreeMap<u8, Vec<(u16, u16)>>,
}

impl NetworkAttestation {
    #[must_use]
    pub fn collect_from_rows(
        rows: &[TCPRow],
        peers: Vec<PeerProcess>,
        ctx: NetworkScanContext,
    ) -> Self {
        let initial = RowSummary {
            listen_count: 0,
            established_count: 0,
            loopback_count: 0,
            cross_process_loopback_count: 0,
            eligible_count: 0,
            evidence: Vec::with_capacity(rows.len().min(MAX_EVIDENCE_ROWS)),
            self_loopback_by_af: BTreeMap::new(),
        };

        let summary = rows.iter().fold(initial, |mut acc, row| {
            acc.listen_count += u64::from(row.is_listen());
            acc.established_count += u64::from(row.is_established());

            let flags = compute_evidence_flags(row, ctx.self_pid);
            if (flags & evidence_flags::LOOPBACK) != 0 {
                acc.loopback_count += 1;
                if (flags & evidence_flags::CROSS_PROCESS_PEER) != 0 {
                    acc.cross_process_loopback_count += 1;
                }
            }
            if (flags & evidence_flags::SELF_LOOPBACK) == 0 {
                acc.eligible_count += 1;
                if acc.evidence.len() < MAX_EVIDENCE_ROWS {
                    acc.evidence.push(EvidenceRow::from_tcp_row(row, flags));
                }
            } else {
                acc.self_loopback_by_af
                    .entry(row.af)
                    .or_default()
                    .push((row.local_port, row.remote_port));
            }
            acc
        });

        let peer_count = ctx
            .total_peer_count
            .map_or(peers.len() as u64, |total| total.max(peers.len() as u64));
        let truncated =
            summary.eligible_count > MAX_EVIDENCE_ROWS || peer_count > MAX_PEER_PROCESSES as u64;
        let peer_processes = peers.into_iter().take(MAX_PEER_PROCESSES).collect();

        let groups: Vec<SelfLoopbackGroup> = summary
            .self_loopback_by_af
            .into_iter()
            .map(|(af, endpoints)| scoring::summarize_af_loopback(af, endpoints))
            .collect();
        let (self_loopback_pair_count, self_loopback_unpaired_count, self_loopback_groups) =
            scoring::summarize_loopback_groups(groups);

        let risk = compute_risk_flags(RiskMetrics {
            loopback_count: summary.loopback_count,
            peer_count,
            cross_process_loopback_count: summary.cross_process_loopback_count,
            established_count: summary.established_count,
            source_mask: ctx.source_mask,
            api_integrity_flags: ctx.api_integrity_flags,
            truncated,
        });
        let status = derive_sensor_status(risk, ctx.api_integrity_flags);

        Self {
            detail_schema: DETAIL_SCHEMA_V4,
            scan_counter: ctx.scan_counter,
            duration_us: ctx.duration_us,
            sensor_status: status.to_owned(),
            source_mask: ctx.source_mask,
            api_integrity_flags: ctx.api_integrity_flags,
            win32_error_v4: ctx.win32_error_v4,
            win32_error_v6: ctx.win32_error_v6,
            row_count: rows.len() as u64,
            listen_count: summary.listen_count,
            loopback_count: summary.loopback_count,
            peer_count,
            self_loopback_pair_count,
            self_loopback_unpaired_count,
            cross_process_loopback_count: summary.cross_process_loopback_count,
            self_loopback_groups,
            established_count: summary.established_count,
            risk_flags: risk,
            truncated,
            evidence: summary.evidence,
            peer_processes,
        }
    }

    #[must_use]
    pub fn from_rows(
        rows: &[TCPRow],
        peers: Vec<PeerProcess>,
        scan_counter: u64,
        duration_us: u64,
    ) -> Self {
        Self::collect_from_rows(
            rows,
            peers,
            NetworkScanContext::new(scan_counter, duration_us),
        )
    }

    #[must_use]
    pub fn with_self_loopback_groups(mut self, groups: Vec<SelfLoopbackGroup>) -> Self {
        let (pair_count, unpaired_count, json) = scoring::summarize_loopback_groups(groups);
        self.self_loopback_pair_count = pair_count;
        self.self_loopback_unpaired_count = unpaired_count;
        self.self_loopback_groups = json;
        self
    }
}
