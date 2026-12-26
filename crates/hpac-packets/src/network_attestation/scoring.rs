use std::collections::{BTreeMap, HashMap};
use std::io::{self, Write};
use std::net::IpAddr;
use std::ops::BitOr;

use serde::Serialize;
use sha2::{Digest, Sha256};

use crate::common::{SelfLoopbackGroup, TCPRow, evidence_flags, sensor_status};

pub const API_INTEGRITY_TAMPER_MASK: u64 = 0x7ef;

pub const API_INTEGRITY_PARTIAL_BIT: u64 = 0x10;

pub mod risk_flags {
    pub const HAS_LOOPBACK: u64 = 0x01;
    pub const HAS_PEER: u64 = 0x02;
    pub const HAS_CROSS_PROCESS_LOOPBACK: u64 = 0x04;
    pub const SENSOR_PARTIAL: u64 = 0x08;
    pub const SENSOR_FAILED: u64 = 0x10;
    pub const API_TAMPERED: u64 = 0x20;
    pub const EVIDENCE_TRUNCATED: u64 = 0x40;
    pub const NO_ESTABLISHED: u64 = 0x80;
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct RiskMetrics {
    pub loopback_count: u64,
    pub peer_count: u64,
    pub cross_process_loopback_count: u64,
    pub established_count: u64,
    pub source_mask: u64,
    pub api_integrity_flags: u64,
    pub truncated: bool,
}

#[inline]
fn apply_flag_rules<T: BitOr<Output = T> + Copy>(init: T, rules: &[(bool, T)]) -> T {
    rules
        .iter()
        .filter_map(|&(cond, bit)| cond.then_some(bit))
        .fold(init, BitOr::bitor)
}

#[must_use]
pub fn compute_risk_flags(metrics: RiskMetrics) -> u64 {
    apply_flag_rules(
        0u64,
        &[
            (metrics.loopback_count > 0, risk_flags::HAS_LOOPBACK),
            (metrics.peer_count > 0, risk_flags::HAS_PEER),
            (
                metrics.cross_process_loopback_count > 0,
                risk_flags::HAS_CROSS_PROCESS_LOOPBACK,
            ),
            (metrics.source_mask == 0, risk_flags::SENSOR_FAILED),
            (
                metrics.source_mask != 0 && metrics.source_mask != 3,
                risk_flags::SENSOR_PARTIAL,
            ),
            (
                (metrics.api_integrity_flags & API_INTEGRITY_TAMPER_MASK) != 0,
                risk_flags::API_TAMPERED,
            ),
            (metrics.truncated, risk_flags::EVIDENCE_TRUNCATED),
            (
                metrics.source_mask == 3 && metrics.established_count == 0,
                risk_flags::NO_ESTABLISHED,
            ),
        ],
    )
}

#[must_use]
pub const fn derive_sensor_status(risk_flags: u64, api_integrity_flags: u64) -> &'static str {
    let rules = [
        (
            (risk_flags & risk_flags::API_TAMPERED) != 0,
            sensor_status::TAMPERED,
        ),
        (
            (risk_flags & risk_flags::SENSOR_FAILED) != 0,
            sensor_status::FAILED,
        ),
        (
            (risk_flags & risk_flags::SENSOR_PARTIAL) != 0
                || (api_integrity_flags & API_INTEGRITY_PARTIAL_BIT) != 0,
            sensor_status::PARTIAL,
        ),
    ];
    let mut i = 0;
    while i < rules.len() {
        if rules[i].0 {
            return rules[i].1;
        }
        i += 1;
    }
    sensor_status::OK
}

#[must_use]
pub fn compute_evidence_flags(row: &TCPRow, self_pid: Option<u32>) -> u32 {
    let local_ip = row.local_addr.parse::<IpAddr>().ok();
    let remote_ip = row.remote_addr.parse::<IpAddr>().ok();
    let local_is_loopback = local_ip.as_ref().is_some_and(IpAddr::is_loopback);
    let remote_is_loopback = remote_ip.as_ref().is_some_and(IpAddr::is_loopback);
    let local_is_unspecified = local_ip.as_ref().is_some_and(IpAddr::is_unspecified);

    let established = row.is_established();
    let estab_loopback = established && (local_is_loopback || remote_is_loopback);
    let cross_process = established
        && row
            .peer_pid
            .is_some_and(|peer| self_pid.is_none_or(|me| peer != me));
    let self_loopback = established
        && !cross_process
        && local_is_loopback
        && remote_is_loopback
        && self_pid.map_or_else(|| row.peer_pid.is_none(), |me| row.peer_pid == Some(me));

    apply_flag_rules(
        row.flags,
        &[
            (row.is_listen(), evidence_flags::LISTEN),
            (estab_loopback, evidence_flags::LOOPBACK),
            (local_is_unspecified, evidence_flags::UNSPECIFIED_LOCAL),
            (cross_process, evidence_flags::CROSS_PROCESS_PEER),
            (self_loopback, evidence_flags::SELF_LOOPBACK),
        ],
    )
}

struct SHA256Writer(Sha256);

impl Write for SHA256Writer {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.0.update(buf);
        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

#[derive(Serialize)]
struct TopologyDigestPayload<'a> {
    af: u8,
    pairs: &'a [[u16; 2]],
    unpaired: u64,
}

fn digest_self_loopback_topology(af: u8, pairs: &[[u16; 2]], unpaired: u64) -> String {
    let mut writer = SHA256Writer(Sha256::new());
    let payload = TopologyDigestPayload {
        af,
        pairs,
        unpaired,
    };
    let _ = serde_json::to_writer(&mut writer, &payload);
    hex::encode(writer.0.finalize())
}

pub(super) fn summarize_af_loopback(af: u8, endpoints: Vec<(u16, u16)>) -> SelfLoopbackGroup {
    let (counts, mut pairs) = endpoints.into_iter().fold(
        (HashMap::<(u16, u16), usize>::new(), Vec::<[u16; 2]>::new()),
        |(mut counts, mut pairs), (lp, rp)| {
            if let Some(rev) = counts.get_mut(&(rp, lp)).filter(|c| **c > 0) {
                *rev -= 1;
                pairs.push(if lp <= rp { [lp, rp] } else { [rp, lp] });
            } else {
                *counts.entry((lp, rp)).or_default() += 1;
            }
            (counts, pairs)
        },
    );

    pairs.sort_unstable();
    let unpaired: u64 = counts.values().map(|&c| c as u64).sum();
    let digest = digest_self_loopback_topology(af, &pairs, unpaired);
    let sample_pairs = serde_json::to_value(pairs.iter().take(8).copied().collect::<Vec<_>>())
        .unwrap_or_else(|_| serde_json::Value::Array(Vec::new()));
    SelfLoopbackGroup::new(af, pairs.len() as u64, unpaired, sample_pairs, digest)
}

pub(super) fn summarize_loopback_groups(
    groups: Vec<SelfLoopbackGroup>,
) -> (u64, u64, serde_json::Value) {
    let pair_count = groups.iter().map(|g| g.pair_count).sum();
    let unpaired_count = groups.iter().map(|g| g.unpaired_count).sum();
    let json =
        serde_json::to_value(groups).unwrap_or_else(|_| serde_json::Value::Array(Vec::new()));
    (pair_count, unpaired_count, json)
}

#[must_use]
pub fn group_self_loopback(rows: &[TCPRow], self_pid: Option<u32>) -> Vec<SelfLoopbackGroup> {
    let by_af = rows
        .iter()
        .filter(|row| (compute_evidence_flags(row, self_pid) & evidence_flags::SELF_LOOPBACK) != 0)
        .fold(BTreeMap::<u8, Vec<(u16, u16)>>::new(), |mut map, row| {
            map.entry(row.af)
                .or_default()
                .push((row.local_port, row.remote_port));
            map
        });

    by_af
        .into_iter()
        .map(|(af, endpoints)| summarize_af_loopback(af, endpoints))
        .collect()
}
