use std::borrow::Cow;

use base64::Engine;
use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use serde::ser::SerializeStruct;
use serde::{Deserialize, Serialize, Serializer};

pub use crate::smbios::{
    MAX_SMBIOS_RECORDS, MAX_SMBIOS_TABLE_BYTES, SMBIOSBIOS, SMBIOSBaseboard, SMBIOSChassis,
    SMBIOSInfo, SMBIOSMemory, SMBIOSProcessor, SMBIOSRecords, SMBIOSSystem, sanitize_smbios_str,
    smbios_status,
};

pub type MACInfo = (String, String, String, String, String);
pub type DiskInfo = (String, String, String);
pub type CPUInfo = (String, String, String);
pub type MotherboardInfo = (String, String, String, String, String);

pub const LOCAL_ACCOUNT_NULL_B64: &str = "bnVsbA==";

#[must_use]
pub fn encode_local_account(value: Option<&str>) -> String {
    value.filter(|s| !s.is_empty()).map_or_else(
        || LOCAL_ACCOUNT_NULL_B64.to_owned(),
        |s| BASE64_STANDARD.encode(s),
    )
}

#[must_use]
pub fn encode_netease_game_account(subdir_name: &str) -> String {
    Some(subdir_name.trim())
        .filter(|s| !s.is_empty())
        .map_or_else(
            || LOCAL_ACCOUNT_NULL_B64.to_owned(),
            |trimmed| {
                let mut prefixed = String::with_capacity(5 + trimmed.len());
                prefixed.push_str("Game\\");
                prefixed.push_str(trimmed);
                BASE64_STANDARD.encode(prefixed)
            },
        )
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct HWIDInfo {
    pub mac_info: Vec<MACInfo>,
    pub disk_info: Vec<DiskInfo>,
    pub cpu_info: CPUInfo,
    pub motherboard_info: MotherboardInfo,
    #[serde(default)]
    pub local_accounts: Vec<String>,
    #[serde(default)]
    pub smbios_info: Option<SMBIOSInfo>,
}

impl Serialize for HWIDInfo {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let smbios = self
            .smbios_info
            .as_ref()
            .map_or_else(|| Cow::Owned(SMBIOSInfo::unavailable()), Cow::Borrowed);
        let mut state = serializer.serialize_struct("HWIDInfo", 6)?;
        state.serialize_field("mac_info", &self.mac_info)?;
        state.serialize_field("disk_info", &self.disk_info)?;
        state.serialize_field("cpu_info", &self.cpu_info)?;
        state.serialize_field("motherboard_info", &self.motherboard_info)?;
        state.serialize_field("local_accounts", &self.local_accounts)?;
        state.serialize_field("smbios_info", smbios.as_ref())?;
        state.end()
    }
}

impl HWIDInfo {
    #[must_use]
    pub const fn new(
        mac_info: Vec<MACInfo>,
        disk_info: Vec<DiskInfo>,
        cpu_info: CPUInfo,
        motherboard_info: MotherboardInfo,
    ) -> Self {
        Self {
            mac_info,
            disk_info,
            cpu_info,
            motherboard_info,
            local_accounts: Vec::new(),
            smbios_info: None,
        }
    }

    #[must_use]
    pub fn with_local_accounts(mut self, local_accounts: Vec<String>) -> Self {
        self.local_accounts = local_accounts;
        self
    }

    #[must_use]
    pub fn with_smbios_info(mut self, smbios_info: SMBIOSInfo) -> Self {
        self.smbios_info = Some(smbios_info);
        self
    }
}
