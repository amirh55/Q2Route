//! UI <-> service IPC: u32-LE length-prefixed JSON frames over a named pipe.

use crate::config::{
    Action, AppRule, Config, DnsSettings, GroupId, ProfileId, Protocol, ProxyProfile, Rule,
};
use crate::decide::Route;
use crate::proxy::ProxyTestResult;
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::io;
use std::net::{IpAddr, SocketAddr};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

pub const PIPE_NAME: &str = r"\\.\pipe\q2route";
/// Maximum accepted frame body (16 MiB).
pub const MAX_MSG: usize = 16 * 1024 * 1024;

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
pub enum Request {
    GetState,
    SetAppRules(Vec<AppRule>),
    Start,
    Stop,
    SetGroupAction {
        group_id: GroupId,
        action: Action,
    },
    SetGroupEnabled {
        group_id: GroupId,
        enabled: bool,
    },
    UpsertProxy(ProxyProfile),
    DeleteProxy {
        id: ProfileId,
    },
    TestProxy {
        id: ProfileId,
    },
    Subscribe,
    AddGroup {
        name: String,
        action: Action,
    },
    RenameGroup {
        group_id: GroupId,
        name: String,
    },
    DeleteGroup {
        group_id: GroupId,
    },
    MoveGroup {
        group_id: GroupId,
        to: usize,
    },
    SetGroupRules {
        group_id: GroupId,
        rules: Vec<Rule>,
    },
    AddRule {
        group_id: GroupId,
        rule: Rule,
    },
    GetConnections,
    ListProcesses,
    SetDns(DnsSettings),
    FlushDns,
    SetProxyIpv6 {
        enabled: bool,
    },
    SetKillSwitch {
        enabled: bool,
        allow_lan: bool,
        apps: Vec<String>,
    },
    GetUsage,
    SetDataUsage {
        enabled: bool,
    },
    ResetUsage,
    /// Log entries with `seq > after`, oldest first.
    GetLog {
        after: u64,
    },
    GetGeoStatus,
    /// Copies newer geo files from a running proxy program (no download).
    UpdateGeo,
    /// Replaces the whole config (all or nothing; backup kept as `.bak`).
    ImportConfig(Config),
    /// Plaintext credentials are returned only for an explicit backup request.
    ExportConfig {
        include_passwords: bool,
    },
    /// Tests which route a domain, URL, or IP would take and measures connect latency.
    TestDomain {
        target: String,
        #[serde(default)]
        app: Option<String>,
    },
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
pub struct GroupStats {
    pub up_bps: u64,
    pub down_bps: u64,
    pub active: u32,
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
pub struct StateSnapshot {
    pub running: bool,
    /// Kill-switch blocking is currently effective (not merely configured).
    #[serde(default)]
    pub kill_switch_active: bool,
    /// Allowed executable paths the backend could not resolve.
    #[serde(default)]
    pub kill_switch_skipped_apps: Vec<String>,
    pub config: Config,
    pub groups: HashMap<GroupId, GroupStats>,
    pub proxy_up: HashMap<ProfileId, bool>,
    pub total_up_bps: u64,
    pub total_down_bps: u64,
    /// Proxy server names detected from the running proxy client's config
    /// (resolved directly).
    #[serde(default)]
    pub proxy_servers: Vec<String>,
}

// The snapshot embeds Config (now with DNS settings); boxing would ripple through every IPC site.
#[allow(clippy::large_enum_variant)]
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
pub enum Response {
    Ok,
    State(StateSnapshot),
    ProxyTest(ProxyTestResult),
    Error(String),
    ConfigText(String),
    ConfigExport {
        text: String,
        unreadable_passwords: usize,
    },
    Connections(Vec<ConnInfo>),
    Processes(Vec<ProcEntry>),
    Usage(UsageReport),
    Log(Vec<LogEntry>),
    Geo(GeoStatus),
    DomainTest(DomainTestResult),
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
pub struct DomainTestResult {
    pub host: String,
    pub port: u16,
    pub route: Route,
    pub group_id: Option<GroupId>,
    pub group_name: Option<String>,
    pub reason: String,
    #[serde(default)]
    pub app_rule: Option<String>,
    #[serde(default)]
    pub resolved: Vec<IpAddr>,
    #[serde(default)]
    pub connect_ms: Option<u32>,
    #[serde(default)]
    pub error: Option<String>,
}

/// One geo data file on disk.
#[derive(Serialize, Deserialize, Clone, Copy, Debug, PartialEq, Eq)]
pub struct GeoFile {
    pub modified_ms: u64,
    pub size: u64,
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq, Default)]
pub struct GeoStatus {
    pub geoip: Option<GeoFile>,
    pub geosite: Option<GeoFile>,
    /// File names copied in the `UpdateGeo` call that produced this.
    #[serde(default)]
    pub updated: Vec<String>,
}

#[derive(Serialize, Deserialize, Clone, Copy, Debug, PartialEq, Eq)]
pub enum LogLevel {
    Error,
    Warn,
    Info,
    Debug,
    Trace,
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
pub struct LogEntry {
    pub seq: u64,
    /// Unix ms.
    pub ms: u64,
    pub level: LogLevel,
    pub target: String,
    pub msg: String,
}

/// Proxied bytes of one (group, app, proxy).
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
pub struct UsageRow {
    pub group: GroupId,
    /// Lowercase exe file name, or `?`.
    pub app: String,
    pub proxy: ProfileId,
    pub up: u64,
    pub down: u64,
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
pub struct UsageReport {
    pub enabled: bool,
    /// The service's local date `YYYY-MM-DD` (the UI has no clock zone of its own).
    #[serde(default)]
    pub today: String,
    /// Since the service started (or the last reset).
    pub session: Vec<UsageRow>,
    /// Local days `YYYY-MM-DD`, oldest first.
    pub days: Vec<(String, Vec<UsageRow>)>,
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
pub struct ConnInfo {
    pub id: u64,
    pub proto: Protocol,
    pub pid: u32,
    /// File name; "System" / "?" when unknown.
    pub exe: String,
    /// Full executable path from the process tree; empty when unavailable.
    #[serde(default)]
    pub exe_path: String,
    pub local: SocketAddr,
    pub dst: SocketAddr,
    pub domain: Option<String>,
    pub route: Route,
    pub group_id: Option<GroupId>,
    /// "own", "inherited from steam.exe", "catch-all", "always-direct app", "excluded", "no match".
    pub reason: String,
    /// Unix ms.
    pub started_ms: u64,
    /// `None` while active.
    pub ended_ms: Option<u64>,
    /// Bytes; `None` when not relayed.
    pub up: Option<u64>,
    pub down: Option<u64>,
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
pub struct ProcEntry {
    pub pid: u32,
    pub name: String,
    pub path: String,
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
pub enum Event {
    /// Sent ~4x per second after `Subscribe`.
    Snapshot(Box<StateSnapshot>),
    ProxyDown {
        id: ProfileId,
    },
    ProxyUp {
        id: ProfileId,
    },
}

// Short-lived wire messages; boxing would only add an allocation per frame.
#[allow(clippy::large_enum_variant)]
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
pub enum ServerMsg {
    Response(Response),
    Event(Event),
}

pub async fn write_msg<W: AsyncWrite + Unpin, T: Serialize>(w: &mut W, m: &T) -> io::Result<()> {
    let body = serde_json::to_vec(m).map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
    if body.len() > MAX_MSG {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "message too large",
        ));
    }
    let mut frame = Vec::with_capacity(4 + body.len());
    frame.extend_from_slice(&(body.len() as u32).to_le_bytes());
    frame.extend_from_slice(&body);
    w.write_all(&frame).await?;
    w.flush().await
}

/// Not cancel-safe: dropping the future mid-read loses framing. Do not use it
/// directly inside `select!`; run it in a dedicated reader task.
pub async fn read_msg<R: AsyncRead + Unpin, T: DeserializeOwned>(r: &mut R) -> io::Result<T> {
    let mut hdr = [0u8; 4];
    r.read_exact(&mut hdr).await?;
    let len = u32::from_le_bytes(hdr) as usize;
    if len > MAX_MSG {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "message too large",
        ));
    }
    let mut body = vec![0u8; len];
    r.read_exact(&mut body).await?;
    serde_json::from_slice(&body).map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))
}
