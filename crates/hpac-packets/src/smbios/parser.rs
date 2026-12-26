use std::ops::{ControlFlow, Range};

use hpac_utils::encoding::encode_hex_into;
use smbioslib::{
    SMBiosBaseboardInformation, SMBiosData, SMBiosEndOfTable, SMBiosInformation,
    SMBiosMemoryDevice, SMBiosProcessorInformation, SMBiosString, SMBiosStruct,
    SMBiosSystemChassisInformation, SMBiosSystemInformation, SMBiosVersion, UndefinedStruct,
};

use super::{
    MAX_SMBIOS_RECORDS, MAX_SMBIOS_TABLE_BYTES, SMBIOSBIOS, SMBIOSBaseboard, SMBIOSChassis,
    SMBIOSInfo, SMBIOSMemory, SMBIOSProcessor, SMBIOSRecords, SMBIOSSystem, smbios_status,
};

const SMBIOS_PLACEHOLDERS: [&[u8]; 6] = [
    b"unknown",
    b"none",
    b"defaultstring",
    b"tobefilledbyoem",
    b"notapplicable",
    b"systemserialnumber",
];

const fn max_placeholder_len(items: &[&[u8]]) -> usize {
    let mut best = 0;
    let mut i = 0;
    while i < items.len() {
        if items[i].len() > best {
            best = items[i].len();
        }
        i += 1;
    }
    best
}

const MAX_PLACEHOLDER_LEN: usize = max_placeholder_len(&SMBIOS_PLACEHOLDERS);

const UUID_GROUPS: [Range<usize>; 5] = [0..4, 4..6, 6..8, 8..10, 10..16];

#[must_use]
pub fn sanitize_smbios_str(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }

    let normalized = trimmed.bytes().filter(u8::is_ascii_alphanumeric).try_fold(
        ([0u8; MAX_PLACEHOLDER_LEN], 0usize),
        |(mut buf, len), byte| {
            if len >= MAX_PLACEHOLDER_LEN {
                return ControlFlow::Break(());
            }
            buf[len] = byte.to_ascii_lowercase();
            ControlFlow::Continue((buf, len + 1))
        },
    );

    match normalized {
        ControlFlow::Break(()) => Some(trimmed.to_owned()),
        ControlFlow::Continue((buf, len)) => {
            let is_placeholder = len == 0 || SMBIOS_PLACEHOLDERS.contains(&&buf[..len]);
            (!is_placeholder).then(|| trimmed.to_owned())
        }
    }
}

fn clean_smbios_string(raw: SMBiosString) -> Option<String> {
    sanitize_smbios_str(&raw.ok()?)
}

fn format_smbios_uuid_raw(bytes: &[u8]) -> Option<String> {
    if bytes.len() != 16 || bytes.iter().all(|&b| b == 0x00) || bytes.iter().all(|&b| b == 0xFF) {
        return None;
    }

    let mut out = String::with_capacity(36);
    for (idx, range) in UUID_GROUPS.into_iter().enumerate() {
        if idx > 0 {
            out.push('-');
        }
        encode_hex_into(&bytes[range], &mut out, true);
    }
    Some(out)
}

fn entry_wire_len(entry: &UndefinedStruct) -> usize {
    let (count, bytes) = entry
        .strings
        .iter()
        .fold((0usize, 0usize), |(n, sum), s| (n + 1, sum + s.len() + 1));
    let str_area = if count == 0 { 2 } else { bytes + 1 };
    entry.fields.len().saturating_add(str_area)
}

fn extract_bios(bios: &SMBiosInformation<'_>) -> SMBIOSBIOS {
    SMBIOSBIOS {
        vendor: clean_smbios_string(bios.vendor()),
        version: clean_smbios_string(bios.version()),
        release_date: clean_smbios_string(bios.release_date()),
    }
}

fn extract_system(sys: &SMBiosSystemInformation<'_>, raw_fields: &[u8]) -> SMBIOSSystem {
    SMBIOSSystem {
        manufacturer: clean_smbios_string(sys.manufacturer()),
        product: clean_smbios_string(sys.product_name()),
        version: clean_smbios_string(sys.version()),
        serial_number: clean_smbios_string(sys.serial_number()),
        uuid: raw_fields.get(8..24).and_then(format_smbios_uuid_raw),
        sku: clean_smbios_string(sys.sku_number()),
        family: clean_smbios_string(sys.family()),
    }
}

fn extract_baseboard(bb: &SMBiosBaseboardInformation<'_>) -> SMBIOSBaseboard {
    SMBIOSBaseboard {
        manufacturer: clean_smbios_string(bb.manufacturer()),
        product: clean_smbios_string(bb.product()),
        version: clean_smbios_string(bb.version()),
        serial_number: clean_smbios_string(bb.serial_number()),
        asset_tag: clean_smbios_string(bb.asset_tag()),
        location: clean_smbios_string(bb.location_in_chassis()),
    }
}

fn extract_chassis(ch: &SMBiosSystemChassisInformation<'_>) -> SMBIOSChassis {
    SMBIOSChassis {
        manufacturer: clean_smbios_string(ch.manufacturer()),
        version: clean_smbios_string(ch.version()),
        serial_number: clean_smbios_string(ch.serial_number()),
        asset_tag: clean_smbios_string(ch.asset_tag_number()),
        sku: clean_smbios_string(ch.sku_number()),
    }
}

fn extract_processor(cpu: &SMBiosProcessorInformation<'_>) -> SMBIOSProcessor {
    SMBIOSProcessor {
        socket: clean_smbios_string(cpu.socket_designation()),
        manufacturer: clean_smbios_string(cpu.processor_manufacturer()),
        processor_id_raw: cpu.processor_id().map(hex::encode_upper),
        version: clean_smbios_string(cpu.processor_version()),
        serial_number: clean_smbios_string(cpu.serial_number()),
        part_number: clean_smbios_string(cpu.part_number()),
    }
}

fn extract_memory(mem: &SMBiosMemoryDevice<'_>) -> SMBIOSMemory {
    SMBIOSMemory {
        device_locator: clean_smbios_string(mem.device_locator()),
        bank_locator: clean_smbios_string(mem.bank_locator()),
        manufacturer: clean_smbios_string(mem.manufacturer()),
        serial_number: clean_smbios_string(mem.serial_number()),
        part_number: clean_smbios_string(mem.part_number()),
    }
}

fn record_smbios_entry(records: &mut SMBIOSRecords, entry: &UndefinedStruct) {
    match entry.header.struct_type() {
        SMBiosInformation::STRUCT_TYPE => {
            if let Some(bios) = entry.as_type::<SMBiosInformation<'_>>() {
                records.bios = Some(extract_bios(&bios));
            }
        }
        SMBiosSystemInformation::STRUCT_TYPE => {
            if let Some(sys) = entry.as_type::<SMBiosSystemInformation<'_>>() {
                records.system = Some(extract_system(&sys, &entry.fields));
            }
        }
        SMBiosBaseboardInformation::STRUCT_TYPE => {
            if let Some(bb) = entry.as_type::<SMBiosBaseboardInformation<'_>>() {
                records.baseboard = Some(extract_baseboard(&bb));
            }
        }
        SMBiosSystemChassisInformation::STRUCT_TYPE => {
            if let Some(ch) = entry.as_type::<SMBiosSystemChassisInformation<'_>>() {
                records.chassis = Some(extract_chassis(&ch));
            }
        }
        SMBiosProcessorInformation::STRUCT_TYPE => {
            if let Some(cpu) = entry.as_type::<SMBiosProcessorInformation<'_>>() {
                records.processor.push(extract_processor(&cpu));
            }
        }
        SMBiosMemoryDevice::STRUCT_TYPE => {
            if let Some(mem) = entry.as_type::<SMBiosMemoryDevice<'_>>() {
                records.memory.push(extract_memory(&mem));
            }
        }
        _ => {}
    }
}

enum ParseStop {
    LimitExceeded(SMBIOSRecords),
    EndOfTable(SMBIOSRecords),
}

pub(super) fn parse_raw_smbios(raw: &[u8]) -> SMBIOSInfo {
    if raw.is_empty() {
        return SMBIOSInfo::unavailable();
    }
    if raw.len() > MAX_SMBIOS_TABLE_BYTES {
        return SMBIOSInfo::new(
            smbios_status::LIMIT_EXCEEDED,
            0,
            0,
            SMBIOSRecords::default(),
        );
    }
    let Some((header, body)) = raw.split_first_chunk::<8>() else {
        return SMBIOSInfo::new(smbios_status::INVALID_DATA, 0, 0, SMBIOSRecords::default());
    };

    let major = header[1];
    let minor = header[2];
    let revision = header[3];
    let declared_len = u32::from_le_bytes([header[4], header[5], header[6], header[7]]) as usize;

    let Some(table) = body.get(..declared_len).filter(|t| !t.is_empty()) else {
        return SMBIOSInfo::new(
            smbios_status::INVALID_DATA,
            major,
            minor,
            SMBIOSRecords::default(),
        );
    };

    let smbios = SMBiosData::from_vec_and_version(
        table.to_vec(),
        Some(SMBiosVersion::new(major, minor, revision)),
    );

    let fold_result = smbios.iter().enumerate().try_fold(
        (SMBIOSRecords::default(), 0usize),
        |(mut records, consumed), (idx, entry)| {
            if idx + 1 > MAX_SMBIOS_RECORDS {
                return ControlFlow::Break(ParseStop::LimitExceeded(records));
            }

            let next_consumed = consumed.saturating_add(entry_wire_len(entry));
            if entry.header.struct_type() == SMBiosEndOfTable::STRUCT_TYPE {
                return ControlFlow::Break(ParseStop::EndOfTable(records));
            }

            record_smbios_entry(&mut records, entry);
            ControlFlow::Continue((records, next_consumed))
        },
    );

    match fold_result {
        ControlFlow::Break(ParseStop::LimitExceeded(records)) => {
            SMBIOSInfo::new(smbios_status::LIMIT_EXCEEDED, major, minor, records)
        }
        ControlFlow::Break(ParseStop::EndOfTable(records)) => {
            SMBIOSInfo::new(smbios_status::OK, major, minor, records)
        }
        ControlFlow::Continue((records, consumed)) => {
            let status = if declared_len.saturating_sub(consumed) >= 4 {
                smbios_status::INVALID_DATA
            } else {
                smbios_status::OK
            };
            SMBIOSInfo::new(status, major, minor, records)
        }
    }
}
