use std::sync::OnceLock;

use hpac_utils::BoundedRing;
use hpac_utils::encoding::is_hex_len;
use parking_lot::Mutex;
use zeroize::{Zeroize, Zeroizing};

use crate::model::Credentials;

use super::hpac4::open_hpac4_v3_bytes;
use super::hpac5::open_hpac5_inner_hpac4;
use super::{AcceptError, ParsedAdmission, parse_any};

pub const MAX_BOOTSTRAP_CONTEXT_ENTRIES: usize = 64;

struct CachedBootstrapContext {
    key_upper: String,
    bootstrap_handle: String,
    exact_kid: String,
}

impl Drop for CachedBootstrapContext {
    fn drop(&mut self) {
        self.bootstrap_handle.zeroize();
    }
}

fn bootstrap_context_cache() -> &'static Mutex<BoundedRing<CachedBootstrapContext>> {
    static CACHE: OnceLock<Mutex<BoundedRing<CachedBootstrapContext>>> = OnceLock::new();
    CACHE.get_or_init(|| Mutex::new(BoundedRing::new(MAX_BOOTSTRAP_CONTEXT_ENTRIES)))
}

fn record_admission_bootstrap_context(bootstrap_handle: &str, exact_kid: &str) {
    let key_upper = exact_kid.to_ascii_uppercase();
    let mut guard = bootstrap_context_cache().lock();
    let _ = guard.remove_first(|entry| entry.key_upper == key_upper);
    guard.push(CachedBootstrapContext {
        key_upper,
        bootstrap_handle: bootstrap_handle.to_owned(),
        exact_kid: exact_kid.to_owned(),
    });
}

#[must_use]
pub fn take_admission_bootstrap_context(kid: &str) -> Option<(String, String)> {
    let key_upper = kid.to_ascii_uppercase();
    let mut guard = bootstrap_context_cache().lock();
    let entry = guard.remove_first(|e| e.key_upper == key_upper)?;
    Some((entry.bootstrap_handle.clone(), entry.exact_kid.clone()))
}

struct PlaintextSchema {
    min_lines: usize,
    max_lines: usize,
    count_err: &'static str,
    line_specs: &'static [(&'static str, usize)],
}

const ADMISSION_SCHEMA: PlaintextSchema = PlaintextSchema {
    min_lines: 3,
    max_lines: 4,
    count_err: "admission plaintext expected 3 or 4 lines",
    line_specs: &[
        (
            "admission line[0] (bootstrap_handle) must be 64 hex chars",
            64,
        ),
        ("admission line[1] (kid) must be 32 hex chars", 32),
        ("admission line[2] (device_secret) must be 64 hex chars", 64),
        ("admission line[3] must be 64 hex chars", 64),
    ],
};

const BOOTSTRAP_TICKET_SCHEMA: PlaintextSchema = PlaintextSchema {
    min_lines: 4,
    max_lines: 4,
    count_err: "bootstrap_ticket plaintext expected 4 lines",
    line_specs: &[
        (
            "bootstrap_ticket line[0] (exchange_ticket) must be 64 hex chars",
            64,
        ),
        (
            "bootstrap_ticket line[1] (bootstrap_id) must be 32 hex chars",
            32,
        ),
        (
            "bootstrap_ticket line[2] (exchange_secret) must be 64 hex chars",
            64,
        ),
        (
            "bootstrap_ticket line[3] (bootstrap_binding_hash) must be 64 hex chars",
            64,
        ),
    ],
};

fn parse_validated_lines<'a>(
    plaintext: &'a [u8],
    schema: &PlaintextSchema,
) -> Result<Vec<&'a str>, AcceptError> {
    let text = std::str::from_utf8(plaintext)
        .map_err(|_| AcceptError::InvalidPlaintext("admission plaintext is not valid UTF-8"))?;
    let lines: Vec<&str> = text
        .trim_end_matches(['\r', '\n'])
        .split('\n')
        .map(|line| line.trim_end_matches('\r'))
        .collect();
    if !(schema.min_lines..=schema.max_lines).contains(&lines.len()) {
        return Err(AcceptError::InvalidPlaintext(schema.count_err));
    }
    lines
        .iter()
        .zip(schema.line_specs)
        .try_for_each(|(line, &(field, expected_len))| {
            is_hex_len(line, expected_len)
                .then_some(())
                .ok_or(AcceptError::InvalidPlaintext(field))
        })?;
    Ok(lines)
}

pub fn decode_four_line_credentials(plaintext: &[u8]) -> Result<Credentials, AcceptError> {
    let lines = parse_validated_lines(plaintext, &ADMISSION_SCHEMA)?;

    record_admission_bootstrap_context(lines[0], lines[1]);
    Credentials::new(lines[1], lines[2]).map_err(AcceptError::from)
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OpenedBootstrapTicket {
    pub exchange_ticket: String,
    pub bootstrap_id: String,
    pub exchange_secret: String,
    pub bootstrap_binding_hash: String,
    pub bootstrap_issued_at: u64,
    pub bootstrap_expires_at: u64,
}

pub fn open_bootstrap_ticket(raw: &str) -> Result<OpenedBootstrapTicket, AcceptError> {
    let (obs4, pt4_raw) = match parse_any(raw.trim())? {
        ParsedAdmission::HPAC5(packet) => open_hpac5_inner_hpac4(&packet)?,
        ParsedAdmission::HPAC4(packet) => open_hpac4_v3_bytes(&packet)?,
    };
    let pt4 = Zeroizing::new(pt4_raw);

    if !obs4.is_bootstrap_ticket() {
        return Err(AcceptError::InvalidFlags {
            context: "bootstrap_ticket",
            flags: obs4.flags,
        });
    }

    let lines = parse_validated_lines(&pt4, &BOOTSTRAP_TICKET_SCHEMA)?;

    Ok(OpenedBootstrapTicket {
        exchange_ticket: lines[0].to_owned(),
        bootstrap_id: lines[1].to_owned(),
        exchange_secret: lines[2].to_owned(),
        bootstrap_binding_hash: lines[3].to_owned(),
        bootstrap_issued_at: obs4.issued_at_ms,
        bootstrap_expires_at: obs4.expires_at_ms,
    })
}
