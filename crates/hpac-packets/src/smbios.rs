mod parser;

use serde::{Deserialize, Serialize};

pub use parser::sanitize_smbios_str;

pub const MAX_SMBIOS_TABLE_BYTES: usize = 4 * 1024 * 1024;

pub const MAX_SMBIOS_RECORDS: usize = 4096;

pub mod smbios_status {
    pub const OK: &str = "ok";
    pub const UNAVAILABLE: &str = "unavailable";
    pub const INVALID_DATA: &str = "invalid_data";
    pub const LIMIT_EXCEEDED: &str = "limit_exceeded";
    pub const COLLECTION_ERROR: &str = "collection_error";
}

macro_rules! define_smbios_record_struct {
    ($name:ident { $($field:ident),+ $(,)? }) => {
        #[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
        pub struct $name {
            $(
                #[serde(default, skip_serializing_if = "Option::is_none")]
                pub $field: Option<String>,
            )+
        }
    };
}

define_smbios_record_struct!(SMBIOSBIOS {
    vendor,
    version,
    release_date,
});

define_smbios_record_struct!(SMBIOSBaseboard {
    manufacturer,
    product,
    version,
    serial_number,
    asset_tag,
    location,
});

define_smbios_record_struct!(SMBIOSSystem {
    manufacturer,
    product,
    version,
    serial_number,
    sku,
    family,
    uuid,
});

define_smbios_record_struct!(SMBIOSChassis {
    manufacturer,
    version,
    serial_number,
    asset_tag,
    sku,
});

define_smbios_record_struct!(SMBIOSProcessor {
    socket,
    manufacturer,
    version,
    serial_number,
    part_number,
    processor_id_raw,
});

define_smbios_record_struct!(SMBIOSMemory {
    device_locator,
    bank_locator,
    manufacturer,
    serial_number,
    part_number,
});

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SMBIOSRecords {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bios: Option<SMBIOSBIOS>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub baseboard: Option<SMBIOSBaseboard>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub system: Option<SMBIOSSystem>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub chassis: Option<SMBIOSChassis>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub processor: Vec<SMBIOSProcessor>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub memory: Vec<SMBIOSMemory>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SMBIOSInfo {
    pub status: String,
    pub major_version: u8,
    pub minor_version: u8,
    pub records: SMBIOSRecords,
}

impl SMBIOSInfo {
    #[must_use]
    pub fn new(
        status: impl Into<String>,
        major_version: u8,
        minor_version: u8,
        records: SMBIOSRecords,
    ) -> Self {
        Self {
            status: status.into(),
            major_version,
            minor_version,
            records,
        }
    }

    #[must_use]
    pub fn unavailable() -> Self {
        Self::new(smbios_status::UNAVAILABLE, 0, 0, SMBIOSRecords::default())
    }

    #[must_use]
    pub fn parse_raw(raw: &[u8]) -> Self {
        parser::parse_raw_smbios(raw)
    }
}
