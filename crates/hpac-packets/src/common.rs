use serde::ser::Serializer;
use serde::{Deserialize, Serialize};

pub(crate) use hpac_utils::net::is_loopback_ip as is_loopback;
pub use hpac_utils::path::path_scope;

pub const MIB_TCP_STATE_LISTEN: u32 = 2;
pub const MIB_TCP_STATE_ESTAB: u32 = 5;

pub const AF_IPV4: u8 = 4;
pub const AF_IPV6: u8 = 6;

pub mod evidence_flags {
    pub const LISTEN: u32 = 0x01;
    pub const LOOPBACK: u32 = 0x02;
    pub const UNSPECIFIED_LOCAL: u32 = 0x04;
    pub const CROSS_PROCESS_PEER: u32 = 0x08;
    pub const SELF_LOOPBACK: u32 = 0x10;
}

pub mod sensor_status {
    pub const OK: &str = "ok";
    pub const PARTIAL: &str = "partial";
    pub const FAILED: &str = "failed";
    pub const TAMPERED: &str = "tampered";
    pub const UNAVAILABLE: &str = "unavailable";
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ModuleInfo(
    pub String,
    pub String,
    pub String,
    pub String,
    pub String,
    pub String,
);

impl ModuleInfo {
    #[must_use]
    pub fn new(
        path: impl Into<String>,
        sha256: impl Into<String>,
        name: impl Into<String>,
        company: impl Into<String>,
        description: impl Into<String>,
        version: impl Into<String>,
    ) -> Self {
        Self(
            path.into(),
            sha256.into(),
            name.into(),
            company.into(),
            description.into(),
            version.into(),
        )
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClassSource {
    pub loader: Option<String>,
    pub name: String,
    pub origin: String,
    pub classes: Vec<String>,
}

impl ClassSource {
    #[must_use]
    pub fn new(
        loader: Option<impl Into<String>>,
        name: impl Into<String>,
        origin: impl Into<String>,
        classes: Vec<String>,
    ) -> Self {
        Self {
            loader: loader.map(Into::into),
            name: name.into(),
            origin: origin.into(),
            classes,
        }
    }
}

impl<'de> Deserialize<'de> for ClassSource {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        let (loader, name, origin, classes) =
            <(Option<String>, String, String, Vec<String>)>::deserialize(deserializer)?;
        Ok(Self {
            loader,
            name,
            origin,
            classes,
        })
    }
}

impl Serialize for ClassSource {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        (&self.loader, &self.name, &self.origin, &self.classes).serialize(serializer)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClassCount {
    pub klass: String,
    pub count: u64,
}

impl ClassCount {
    #[must_use]
    pub fn new(klass: impl Into<String>, count: u64) -> Self {
        Self {
            klass: klass.into(),
            count,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct JNIMethodCount {
    pub method: String,
    pub count: u64,
}

impl JNIMethodCount {
    #[must_use]
    pub fn new(method: impl Into<String>, count: u64) -> Self {
        Self {
            method: method.into(),
            count,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TCPRow {
    pub af: u8,
    pub state: u32,
    pub local_addr: String,
    pub local_port: u16,
    pub remote_addr: String,
    pub remote_port: u16,
    pub peer_pid: Option<u32>,
    pub flags: u32,
}

impl TCPRow {
    #[must_use]
    pub fn new(
        af: u8,
        state: u32,
        local_addr: impl Into<String>,
        local_port: u16,
        remote_addr: impl Into<String>,
        remote_port: u16,
    ) -> Self {
        Self {
            af,
            state,
            local_addr: local_addr.into(),
            local_port,
            remote_addr: remote_addr.into(),
            remote_port,
            peer_pid: None,
            flags: 0,
        }
    }

    #[must_use]
    pub const fn with_peer_pid(mut self, peer_pid: Option<u32>) -> Self {
        self.peer_pid = peer_pid;
        self
    }

    #[must_use]
    pub const fn with_flags(mut self, flags: u32) -> Self {
        self.flags = flags;
        self
    }

    #[must_use]
    pub fn is_loopback(&self) -> bool {
        is_loopback(&self.local_addr) || is_loopback(&self.remote_addr)
    }

    #[must_use]
    pub const fn is_listen(&self) -> bool {
        self.state == MIB_TCP_STATE_LISTEN
    }

    #[must_use]
    pub const fn is_established(&self) -> bool {
        self.state == MIB_TCP_STATE_ESTAB
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EvidenceRow {
    pub af: u8,
    pub state: u32,
    pub local_addr: String,
    pub local_port: u16,
    pub remote_addr: String,
    pub remote_port: u16,
    pub peer_pid: Option<u32>,
    pub flags: u32,
}

impl EvidenceRow {
    #[must_use]
    pub fn from_tcp_row(row: &TCPRow, flags: u32) -> Self {
        Self {
            af: row.af,
            state: row.state,
            local_addr: row.local_addr.clone(),
            local_port: row.local_port,
            remote_addr: row.remote_addr.clone(),
            remote_port: row.remote_port,
            peer_pid: row.peer_pid,
            flags,
        }
    }
}

impl From<&TCPRow> for EvidenceRow {
    fn from(row: &TCPRow) -> Self {
        Self::from_tcp_row(row, row.flags)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PeerProcess {
    pub pid: u32,
    pub parent_pid: u32,
    pub creation_time_ms: u64,
    pub info_flags: u32,
    pub image_name: String,
    pub path_scope: String,
    pub sha256: String,
}

impl PeerProcess {
    #[must_use]
    pub fn new(
        pid: u32,
        parent_pid: u32,
        creation_time_ms: u64,
        info_flags: u32,
        image_name: impl Into<String>,
        path_scope: impl Into<String>,
        sha256: impl Into<String>,
    ) -> Self {
        Self {
            pid,
            parent_pid,
            creation_time_ms,
            info_flags,
            image_name: image_name.into(),
            path_scope: path_scope.into(),
            sha256: sha256.into(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SelfLoopbackGroup {
    pub af: u8,
    pub pair_count: u64,
    pub unpaired_count: u64,
    pub sample_pairs: serde_json::Value,
    pub topology_digest: String,
}

impl SelfLoopbackGroup {
    #[must_use]
    pub fn new(
        af: u8,
        pair_count: u64,
        unpaired_count: u64,
        sample_pairs: serde_json::Value,
        topology_digest: impl Into<String>,
    ) -> Self {
        Self {
            af,
            pair_count,
            unpaired_count,
            sample_pairs,
            topology_digest: topology_digest.into(),
        }
    }
}
