use serde::{Deserialize, Serialize};

use crate::common::ModuleInfo;
use crate::hwid_info::LOCAL_ACCOUNT_NULL_B64;

pub const ENVIRONMENT_SCHEMA_VERSION_V2: u64 = 2;

fn default_accounts() -> Vec<String> {
    vec![LOCAL_ACCOUNT_NULL_B64.to_owned()]
}

fn normalize_accounts(accounts: Vec<String>) -> Vec<String> {
    if accounts.is_empty() {
        default_accounts()
    } else {
        accounts
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EnvironmentInfo {
    pub schema_version: u64,
    pub loaded_modules: Vec<ModuleInfo>,
    pub integrity: u64,
    #[serde(default = "default_accounts")]
    pub accounts: Vec<String>,
    #[serde(default)]
    pub game_path: String,
}

impl EnvironmentInfo {
    #[must_use]
    pub fn new(schema_version: u64, loaded_modules: Vec<ModuleInfo>, integrity: u64) -> Self {
        Self {
            schema_version,
            loaded_modules,
            integrity,
            accounts: default_accounts(),
            game_path: String::new(),
        }
    }

    #[must_use]
    pub fn new_v2(
        loaded_modules: Vec<ModuleInfo>,
        integrity: u64,
        accounts: Vec<String>,
        game_path: impl Into<String>,
    ) -> Self {
        Self {
            schema_version: ENVIRONMENT_SCHEMA_VERSION_V2,
            loaded_modules,
            integrity,
            accounts: normalize_accounts(accounts),
            game_path: game_path.into(),
        }
    }

    #[must_use]
    pub fn with_accounts(mut self, accounts: Vec<String>) -> Self {
        self.accounts = normalize_accounts(accounts);
        self
    }

    #[must_use]
    pub fn with_game_path(mut self, game_path: impl Into<String>) -> Self {
        self.game_path = game_path.into();
        self
    }

    #[must_use]
    pub const fn module_count(&self) -> u64 {
        self.loaded_modules.len() as u64
    }
}
