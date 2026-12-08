//! Config model: proxies, rule groups, settings, TOML persistence.

use crate::matchers::{AppMatcher, DomainPattern, IpMatcher, MatchError, PortRange};
use serde::{Deserialize, Serialize};
use std::collections::HashSet;
use std::path::Path;

pub type ProfileId = String;
pub type GroupId = String;

/// Platform-neutral protection for persisted proxy credentials.
pub trait SecretCodec {
    fn seal(&self, plain: &str) -> Result<String, String>;
    fn open(&self, sealed: &str) -> Result<String, String>;

    /// Accept only this codec's storage envelope, never arbitrary plaintext.
    /// Codecs supporting foreign/unreadable blobs must override this with
    /// format-only validation so valid ciphertext survives unavailable keys.
    fn validate_sealed(&self, sealed: &str) -> bool {
        self.open(sealed).is_ok()
    }
}

struct NoSecretCodec;
impl SecretCodec for NoSecretCodec {
    fn seal(&self, _: &str) -> Result<String, String> {
        Err("secret codec required".into())
    }
    fn open(&self, _: &str) -> Result<String, String> {
        Err("secret codec required".into())
    }
}

#[derive(Debug, thiserror::Error)]
pub enum ConfigError {
    #[error("io error: {0}")]
    Io(#[from] std::io::Error),
    // TOML diagnostics include source excerpts and invalid values. Never display
    // the underlying error in IPC/UI diagnostics, even for type errors.
    #[error("parse error: invalid TOML configuration")]
    Parse(#[from] toml::de::Error),
    #[error("serialize error: {0}")]
    Serialize(#[from] toml::ser::Error),
    #[error("invalid config: {0}")]
    Invalid(String),
    #[error("secret codec error")]
    Codec,
}

#[derive(Serialize, Deserialize, Clone, Copy, Debug, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum ProxyKind {
    Socks5,
    Socks4,
    Http,
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
pub struct ProxyProfile {
    pub id: ProfileId,
    pub name: String,
    pub kind: ProxyKind,
    pub host: String,
    pub port: u16,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub username: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub password: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub password_enc: Option<String>,
    #[serde(default)]
    pub has_password: bool,
    #[serde(default)]
    pub password_unreadable: bool,
    /// IPC update intent; never persisted.
    #[serde(default)]
    pub clear_password: bool,
}

/// TOML: `"direct"` | `"block"` | `{ proxy = "<id>" }`.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum Action {
    Direct,
    Block,
    Proxy(ProfileId),
}

/// Ordered own-process routing override; children are never inherited.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct AppRule {
    pub app: String,
    pub action: Action,
    pub enabled: bool,
}

#[derive(Serialize, Deserialize, Clone, Copy, Debug, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum Protocol {
    Tcp,
    Udp,
}

fn yes() -> bool {
    true
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
pub struct Rule {
    #[serde(default)]
    pub apps: Vec<String>,
    #[serde(default)]
    pub domains: Vec<String>,
    #[serde(default)]
    pub ips: Vec<String>,
    #[serde(default)]
    pub ports: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub protocol: Option<Protocol>,
    #[serde(default = "yes")]
    pub include_children: bool,
}

impl Default for Rule {
    fn default() -> Self {
        Rule {
            apps: vec![],
            domains: vec![],
            ips: vec![],
            ports: vec![],
            protocol: None,
            include_children: true,
        }
    }
}

impl Rule {
    /// A rule with no conditions matches nothing.
    pub fn is_empty(&self) -> bool {
        self.apps.is_empty()
            && self.domains.is_empty()
            && self.ips.is_empty()
            && self.ports.is_empty()
            && self.protocol.is_none()
    }

    /// Non-empty, and every entry parses with its matcher.
    pub fn check(&self) -> Result<(), ConfigError> {
        let bad = |e: MatchError| ConfigError::Invalid(e.to_string());
        if self.is_empty() {
            return Err(ConfigError::Invalid("rule has no conditions".into()));
        }
        for a in &self.apps {
            AppMatcher::parse(a).map_err(bad)?;
        }
        for d in &self.domains {
            DomainPattern::parse(d).map_err(bad)?;
        }
        for i in &self.ips {
            IpMatcher::parse(i).map_err(bad)?;
        }
        for p in &self.ports {
            PortRange::parse(p).map_err(bad)?;
        }
        Ok(())
    }
}

/// Lowercase ASCII alphanumerics; other runs become a single `-`.
pub fn slug(name: &str) -> String {
    let mut out = String::new();
    for c in name.chars() {
        if c.is_ascii_alphanumeric() {
            out.push(c.to_ascii_lowercase());
        } else if !out.ends_with('-') {
            out.push('-');
        }
    }
    let out = out.trim_matches('-');
    if out.is_empty() { "group" } else { out }.to_string()
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
pub struct Group {
    pub id: GroupId,
    pub name: String,
    #[serde(default = "yes")]
    pub enabled: bool,
    pub action: Action,
    #[serde(default)]
    pub rules: Vec<Rule>,
    #[serde(default)]
    pub catch_all: bool,
}

fn default_resolver() -> String {
    "1.1.1.1:53".into()
}

/// DNS routing settings: DNS is routed by the queried name; names that
/// resolve through the proxy go to `proxy_resolver` over the proxy.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
pub struct DnsSettings {
    #[serde(default = "default_resolver")]
    pub proxy_resolver: String,
    /// Block DoH (known hosts on TCP 443) and DoT/DoQ (port 853) for proxied flows.
    #[serde(default = "yes")]
    pub block_doh: bool,
    /// Names always resolved directly (rule-domain syntax: `example.com`,
    /// `*.example.com`, `keyword:x`), e.g. the VPN server the proxy
    /// client connects to when it is not detected automatically.
    #[serde(default)]
    pub direct_names: Vec<String>,
}

impl Default for DnsSettings {
    fn default() -> Self {
        DnsSettings {
            proxy_resolver: default_resolver(),
            block_doh: true,
            direct_names: Vec::new(),
        }
    }
}

fn default_peek() -> u64 {
    300
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
pub struct Settings {
    #[serde(default)]
    pub start_with_windows: bool,
    #[serde(default)]
    pub close_to_tray: bool,
    #[serde(default)]
    pub tray_traffic_icon: bool,
    #[serde(default = "default_peek")]
    pub peek_timeout_ms: u64,
    /// Whether routing was running when the service last stopped (restored on start).
    #[serde(default = "yes")]
    pub last_running: bool,
    #[serde(default)]
    pub dns: DnsSettings,
    /// Proxy IPv6 traffic of proxied apps. Off: their IPv6 is blocked (not
    /// proxied, never direct), so apps fall back to IPv4 (for a proxy whose
    /// server has no IPv6).
    #[serde(default = "yes")]
    pub proxy_ipv6: bool,
    /// Count proxied traffic per group, app and proxy (the Data usage page). Off by default.
    #[serde(default)]
    pub data_usage: bool,
    /// Persist fail-closed protection when routing is absent.
    #[serde(default)]
    pub kill_switch: bool,
    #[serde(default = "yes")]
    pub kill_switch_allow_lan: bool,
    /// Absolute executable paths exempted from kill-switch blocking.
    #[serde(default)]
    pub kill_switch_apps: Vec<String>,
}

impl Default for Settings {
    fn default() -> Self {
        Settings {
            start_with_windows: false,
            close_to_tray: false,
            tray_traffic_icon: false,
            peek_timeout_ms: 300,
            last_running: true,
            dns: DnsSettings::default(),
            proxy_ipv6: true,
            data_usage: false,
            kill_switch: false,
            kill_switch_allow_lan: true,
            kill_switch_apps: Vec::new(),
        }
    }
}

/// Bumped when the seed gains something existing configs should get too
/// (see [`Config::migrate`]). 1: `geoip:ir` in "Iranian sites".
/// 2: `geosite:ir` in "Iranian sites", `geosite:steam` in "Steam", the
/// "Shared names (not Iranian)" group. 3: clearer default group names
/// ([`RENAMES`]).
pub const SEED_VERSION: u32 = 3;

/// Default group names replaced in seed 3: (id, old name, new name). Only a
/// name the user never changed is replaced.
pub const RENAMES: [(&str, &str, &str); 2] = [
    (
        "not-iranian",
        "Shared names (not Iranian)",
        "Iran list exceptions",
    ),
    ("everything-else", "Everything else", "All other traffic"),
];

/// Roots anyone can register under; `geosite:ir` lists them, but they are
/// not Iranian, so the seed proxies them ahead of "Iranian sites".
const NOT_IRANIAN: [&str; 4] = ["*.co.com", "*.pe.hu", "*.info.com", "*.f.com"];

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
pub struct Config {
    /// Seed additions already applied to this config.
    #[serde(default)]
    pub seed_version: u32,
    #[serde(default)]
    pub proxies: Vec<ProxyProfile>,
    #[serde(default)]
    pub groups: Vec<Group>,
    #[serde(default)]
    pub app_rules: Vec<AppRule>,
    #[serde(default)]
    pub always_direct: Vec<String>,
    pub default_proxy: ProfileId,
    #[serde(default)]
    pub settings: Settings,
}

impl Config {
    pub fn seed() -> Config {
        let group = |id: &str,
                     name: &str,
                     enabled: bool,
                     action: Action,
                     rules: Vec<Rule>,
                     catch_all: bool| Group {
            id: id.into(),
            name: name.into(),
            enabled,
            action,
            rules,
            catch_all,
        };
        Config {
            seed_version: SEED_VERSION,
            app_rules: Vec::new(),
            proxies: vec![ProxyProfile {
                id: "v2ray".into(),
                name: "V2Ray".into(),
                kind: ProxyKind::Socks5,
                host: "127.0.0.1".into(),
                port: 10808,
                username: None,
                password: None,
                password_enc: None,
                has_password: false,
                password_unreadable: false,
                clear_password: false,
            }],
            groups: vec![
                group(
                    "not-iranian",
                    "Iran list exceptions",
                    true,
                    Action::Proxy("v2ray".into()),
                    vec![Rule {
                        domains: NOT_IRANIAN.iter().map(|d| d.to_string()).collect(),
                        ..Rule::default()
                    }],
                    false,
                ),
                group(
                    "iranian-sites",
                    "Iranian sites",
                    true,
                    Action::Direct,
                    vec![
                        Rule {
                            domains: vec!["*.ir".into(), "geosite:ir".into()],
                            ..Rule::default()
                        },
                        Rule {
                            ips: vec!["geoip:ir".into()],
                            ..Rule::default()
                        },
                    ],
                    false,
                ),
                group(
                    "steam",
                    "Steam",
                    false,
                    Action::Direct,
                    vec![
                        Rule {
                            apps: vec!["steam.exe".into()],
                            include_children: true,
                            ..Rule::default()
                        },
                        Rule {
                            domains: vec!["geosite:steam".into()],
                            ..Rule::default()
                        },
                    ],
                    false,
                ),
                group("games", "Games", true, Action::Direct, vec![], false),
                group(
                    "everything-else",
                    "All other traffic",
                    true,
                    Action::Proxy("v2ray".into()),
                    vec![],
                    true,
                ),
            ],
            always_direct: [
                "v2ray.exe",
                "xray.exe",
                "sing-box.exe",
                "v2rayN.exe",
                "nekoray.exe",
                "hiddify.exe",
                "clash*.exe",
            ]
            .iter()
            .map(|s| s.to_string())
            .collect(),
            default_proxy: "v2ray".into(),
            settings: Settings::default(),
        }
    }

    /// Non-secret persistence only. Plaintext secrets require an explicit codec.
    pub fn load(path: &Path) -> Result<Config, ConfigError> {
        let config = Self::load_with(path, &NoSecretCodec)?;
        if config.needs_secret_migration() {
            return Err(ConfigError::Codec);
        }
        Ok(config)
    }

    /// Loads protected secrets; unreadable blobs are retained, never discarded.
    /// The caller must immediately save when `needs_secret_migration()` is true.
    pub fn load_with(path: &Path, codec: &dyn SecretCodec) -> Result<Config, ConfigError> {
        match std::fs::read_to_string(path) {
            Ok(s) => {
                let (mut c, migrated) = Config::parse_migrated(&s)?;
                c.open_secrets(codec);
                if migrated {
                    c.save_with(path, codec)?;
                }
                Ok(c)
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                let c = Config::seed();
                c.save_with(path, codec)?;
                Ok(c)
            }
            Err(e) => Err(e.into()),
        }
    }

    pub fn needs_secret_migration(&self) -> bool {
        self.proxies
            .iter()
            .any(|p| p.password.is_some() && p.password_enc.is_none())
    }

    /// Opens imported or persisted blobs without failing the whole configuration.
    /// Callers can warn using only the names of proxies marked unreadable.
    pub fn open_secrets(&mut self, codec: &dyn SecretCodec) {
        for p in &mut self.proxies {
            p.password_unreadable = false;
            if p.password.is_some() {
                // A supplied plaintext backup takes precedence over a stale blob
                // and must be marked for resealing by the migration caller.
                p.password_enc = None;
            } else if let Some(sealed) = &p.password_enc {
                match codec.open(sealed) {
                    Ok(plain) => p.password = Some(plain),
                    Err(_) => p.password_unreadable = true,
                }
            }
            p.has_password = p.password.is_some() || p.password_enc.is_some();
            p.clear_password = false;
        }
    }

    /// IPC snapshots and password-free exports must remove both secret forms.
    pub fn redacted(&self) -> Self {
        let mut c = self.clone();
        for p in &mut c.proxies {
            p.has_password = p.has_password || p.password.is_some() || p.password_enc.is_some();
            p.password = None;
            p.password_enc = None;
            p.clear_password = false;
        }
        c
    }

    /// Parses TOML text, migrates it and validates it. Used by `load` and by
    /// config import, so both accept exactly the same files.
    pub fn parse(s: &str) -> Result<Config, ConfigError> {
        Config::parse_migrated(s).map(|(c, _)| c)
    }

    /// Explicit backup serialization, not a persistence API. Call `redacted`
    /// first unless the user explicitly requested passwords in their backup.
    pub fn to_string(&self) -> Result<String, ConfigError> {
        let value = self.serializable_value()?;
        Ok(toml::to_string_pretty(&value)?)
    }

    /// Runtime-only IPC fields are never part of a backup or disk document.
    fn serializable_value(&self) -> Result<toml::Value, ConfigError> {
        let mut value = toml::Value::try_from(self)?;
        if let Some(proxies) = value.get_mut("proxies").and_then(toml::Value::as_array_mut) {
            for proxy in proxies {
                if let Some(table) = proxy.as_table_mut() {
                    table.remove("has_password");
                    table.remove("password_unreadable");
                    table.remove("clear_password");
                }
            }
        }
        Ok(value)
    }

    /// Parse and validate without writing, reporting whether seed migration changed it.
    /// Service startup uses this to make persistence retries best effort.
    pub fn parse_migrated(s: &str) -> Result<(Config, bool), ConfigError> {
        let mut c: Config = toml::from_str(s)?;
        // Migrate first: it drops entries older versions accepted
        // and validation now rejects.
        let migrated = c.migrate();
        c.validate()?;
        Ok((c, migrated))
    }

    /// Applies seed additions newer than `seed_version`. Returns whether
    /// anything changed. Groups the user deleted or renamed are left alone.
    pub fn migrate(&mut self) -> bool {
        if self.seed_version >= SEED_VERSION {
            return false;
        }
        if self.seed_version < 1 {
            if let Some(g) = self.groups.iter_mut().find(|g| g.id == "iranian-sites") {
                let has = g.rules.iter().any(|r| {
                    r.ips
                        .iter()
                        .any(|i| i.trim().eq_ignore_ascii_case("geoip:ir"))
                });
                if !has {
                    g.rules.push(Rule {
                        ips: vec!["geoip:ir".into()],
                        ..Rule::default()
                    });
                }
            }
        }
        if self.seed_version < 2 {
            self.settings
                .dns
                .direct_names
                .retain(|n| !matches!(DomainPattern::parse(n), Ok(DomainPattern::Geo { .. })));
            if !self.groups.iter().any(|g| g.id == "not-iranian") {
                if let Some(at) = self.groups.iter().position(|g| g.id == "iranian-sites") {
                    self.groups.insert(
                        at,
                        Group {
                            id: "not-iranian".into(),
                            name: "Iran list exceptions".into(),
                            enabled: true,
                            action: Action::Proxy(self.default_proxy.clone()),
                            rules: vec![Rule {
                                domains: NOT_IRANIAN.iter().map(|d| d.to_string()).collect(),
                                ..Rule::default()
                            }],
                            catch_all: false,
                        },
                    );
                }
            }
            let has = |g: &Group, code: &str| {
                g.rules.iter().any(|r| {
                    r.domains
                        .iter()
                        .any(|d| d.trim().eq_ignore_ascii_case(code))
                })
            };
            if let Some(g) = self.groups.iter_mut().find(|g| g.id == "iranian-sites") {
                if !has(g, "geosite:ir") {
                    let holder = g.rules.iter_mut().find(|r| {
                        r.domains
                            .iter()
                            .any(|d| d.trim().eq_ignore_ascii_case("*.ir"))
                    });
                    match holder {
                        Some(r) => r.domains.push("geosite:ir".into()),
                        None => g.rules.push(Rule {
                            domains: vec!["geosite:ir".into()],
                            ..Rule::default()
                        }),
                    }
                }
            }
            if let Some(g) = self.groups.iter_mut().find(|g| g.id == "steam") {
                if !has(g, "geosite:steam") {
                    g.rules.push(Rule {
                        domains: vec!["geosite:steam".into()],
                        ..Rule::default()
                    });
                }
            }
        }
        if self.seed_version < 3 {
            for (id, old, new) in RENAMES {
                if let Some(g) = self.groups.iter_mut().find(|g| g.id == id && g.name == old) {
                    g.name = new.into();
                }
            }
        }
        self.seed_version = SEED_VERSION;
        true
    }

    /// Non-secret persistence only: never silently writes plaintext credentials.
    pub fn save(&self, path: &Path) -> Result<(), ConfigError> {
        self.save_with(path, &NoSecretCodec)
    }

    /// Seal before touching disk, then atomically replace the destination.
    pub fn save_with(&self, path: &Path, codec: &dyn SecretCodec) -> Result<(), ConfigError> {
        let mut disk = self.clone();
        for p in &mut disk.proxies {
            if let Some(plain) = p.password.take() {
                p.password_enc = Some(codec.seal(&plain).map_err(|_| ConfigError::Codec)?);
            }
            if let Some(sealed) = &p.password_enc {
                if !codec.validate_sealed(sealed) {
                    return Err(ConfigError::Invalid(
                        "invalid protected secret format".into(),
                    ));
                }
            }
        }
        let text = disk.to_string()?;
        if let Some(dir) = path.parent() {
            std::fs::create_dir_all(dir)?;
        }
        let mut tmp = path.as_os_str().to_owned();
        tmp.push(".tmp");
        let tmp = std::path::PathBuf::from(tmp);
        std::fs::write(&tmp, text)?;
        if let Err(e) = std::fs::rename(&tmp, path) {
            let _ = std::fs::remove_file(&tmp);
            return Err(e.into());
        }
        Ok(())
    }

    pub fn validate(&self) -> Result<(), ConfigError> {
        let bad = |m: String| Err(ConfigError::Invalid(m));
        let mut pids = HashSet::new();
        for p in &self.proxies {
            if !pids.insert(p.id.as_str()) {
                return bad(format!("duplicate proxy id '{}'", p.id));
            }
        }
        if !pids.contains(self.default_proxy.as_str()) {
            return bad(format!(
                "default_proxy '{}' is not a known proxy",
                self.default_proxy
            ));
        }
        // Deleted proxy references remain editable and compile to Block.
        // Validate disabled patterns too, so enabling one cannot reveal bad input.
        for rule in &self.app_rules {
            AppMatcher::parse(&rule.app).map_err(|e| ConfigError::Invalid(e.to_string()))?;
        }
        let mut gids = HashSet::new();
        for (i, g) in self.groups.iter().enumerate() {
            if !gids.insert(g.id.as_str()) {
                return bad(format!("duplicate group id '{}'", g.id));
            }
            if let Action::Proxy(id) = &g.action {
                if !pids.contains(id.as_str()) {
                    return bad(format!("group '{}' uses unknown proxy '{}'", g.id, id));
                }
            }
            if g.catch_all && i + 1 != self.groups.len() {
                return bad(format!("catch-all group '{}' must be last", g.id));
            }
        }
        // Check even while disabled, without probing the filesystem: saved
        // exceptions must be safe to enable later and may not be installed yet.
        for app in &self.settings.kill_switch_apps {
            let path = Path::new(app);
            if app.contains('\0')
                || !path.is_absolute()
                || !app.to_ascii_lowercase().ends_with(".exe")
            {
                return bad(format!(
                    "kill-switch app '{app}' must be an absolute executable (.exe) path without NUL"
                ));
            }
        }
        let dns = &self.settings.dns;
        if dns.proxy_resolver.parse::<std::net::SocketAddr>().is_err() {
            return bad(format!(
                "DNS proxy resolver '{}' is not an address:port",
                dns.proxy_resolver
            ));
        }
        if let Some(n) = dns
            .direct_names
            .iter()
            .find(|n| !matches!(DomainPattern::parse(n), Ok(p) if !matches!(p, DomainPattern::Geo { .. })))
        {
            let hint = if matches!(DomainPattern::parse(n), Ok(DomainPattern::Geo { .. })) {
                " (geosite: lists are not supported here)"
            } else {
                ""
            };
            return bad(format!("DNS direct name '{n}' is not a valid domain{hint}"));
        }
        // Ruling R18: an enabled catch-all must always exist, so unmatched
        // traffic is never silently routed some other way.
        match self.groups.last() {
            Some(g) if g.catch_all && g.enabled => Ok(()),
            Some(g) if g.catch_all => bad(format!("catch-all group '{}' must be enabled", g.id)),
            _ => bad("a catch-all group (last) is required".into()),
        }
    }

    /// Apply `f` to a clone, validate, and commit only on success (rollback by construction).
    fn mutate(
        &mut self,
        f: impl FnOnce(&mut Config) -> Result<(), ConfigError>,
    ) -> Result<(), ConfigError> {
        let mut next = self.clone();
        f(&mut next)?;
        next.validate()?;
        *self = next;
        Ok(())
    }

    fn group_mut<'a>(&'a mut self, id: &str) -> Result<&'a mut Group, ConfigError> {
        self.groups
            .iter_mut()
            .find(|g| g.id == id)
            .ok_or_else(|| ConfigError::Invalid(format!("unknown group '{id}'")))
    }

    pub fn set_data_usage(&mut self, on: bool) -> Result<(), ConfigError> {
        self.mutate(|c| {
            c.settings.data_usage = on;
            Ok(())
        })
    }

    pub fn set_dns(&mut self, d: DnsSettings) -> Result<(), ConfigError> {
        // Checked by `validate` (resolver address, direct name patterns).
        self.mutate(|c| {
            c.settings.dns = d;
            Ok(())
        })
    }

    pub fn set_group_action(&mut self, id: &str, a: Action) -> Result<(), ConfigError> {
        self.mutate(|c| {
            c.group_mut(id)?.action = a;
            Ok(())
        })
    }

    /// Enables or disables a group. The catch-all cannot be disabled (Ruling R18).
    pub fn set_group_enabled(&mut self, id: &str, on: bool) -> Result<(), ConfigError> {
        self.mutate(|c| {
            let g = c.group_mut(id)?;
            if g.catch_all && !on {
                return Err(ConfigError::Invalid(format!(
                    "the catch-all group '{id}' cannot be disabled"
                )));
            }
            g.enabled = on;
            Ok(())
        })
    }

    /// Missing password means keep; an explicit clear removes both secret forms.
    pub fn upsert_proxy(&mut self, mut p: ProxyProfile) -> Result<(), ConfigError> {
        self.mutate(|c| {
            let existing = c.proxies.iter_mut().find(|x| x.id == p.id);
            if p.clear_password {
                p.password = None;
                p.password_enc = None;
                p.password_unreadable = false;
            } else if p.password.is_some() {
                p.password_enc = None;
                p.password_unreadable = false;
            } else if let Some(slot) = existing.as_deref() {
                p.password = slot.password.clone();
                p.password_enc = slot.password_enc.clone();
                p.password_unreadable = slot.password_unreadable;
            }
            p.has_password = p.password.is_some() || p.password_enc.is_some();
            p.clear_password = false;
            match existing {
                Some(slot) => *slot = p,
                None => c.proxies.push(p),
            }
            Ok(())
        })
    }

    /// New enabled, empty group just before the catch-all. Returns its id.
    pub fn add_group(&mut self, name: &str, action: Action) -> Result<GroupId, ConfigError> {
        let name = name.trim();
        if name.is_empty() {
            return Err(ConfigError::Invalid("group name is empty".into()));
        }
        let base = slug(name);
        let mut id = base.clone();
        let mut n = 2;
        while self.groups.iter().any(|g| g.id == id) {
            id = format!("{base}-{n}");
            n += 1;
        }
        let group = Group {
            id: id.clone(),
            name: name.into(),
            enabled: true,
            action,
            rules: vec![],
            catch_all: false,
        };
        self.mutate(|c| {
            let at = c.groups.len().saturating_sub(1);
            c.groups.insert(at, group);
            Ok(())
        })?;
        Ok(id)
    }

    pub fn rename_group(&mut self, id: &str, name: &str) -> Result<(), ConfigError> {
        let name = name.trim();
        if name.is_empty() {
            return Err(ConfigError::Invalid("group name is empty".into()));
        }
        self.mutate(|c| {
            c.group_mut(id)?.name = name.into();
            Ok(())
        })
    }

    pub fn delete_group(&mut self, id: &str) -> Result<(), ConfigError> {
        self.mutate(|c| {
            if c.group_mut(id)?.catch_all {
                return Err(ConfigError::Invalid(format!(
                    "the catch-all group '{id}' cannot be deleted"
                )));
            }
            c.groups.retain(|g| g.id != id);
            Ok(())
        })
    }

    /// Moves a group so it ends up at index `to`; nothing may land at or after the catch-all.
    pub fn move_group(&mut self, id: &str, to: usize) -> Result<(), ConfigError> {
        self.mutate(|c| {
            let from = c
                .groups
                .iter()
                .position(|g| g.id == id)
                .ok_or_else(|| ConfigError::Invalid(format!("unknown group '{id}'")))?;
            if c.groups[from].catch_all {
                return Err(ConfigError::Invalid(
                    "the catch-all group cannot be moved".into(),
                ));
            }
            if to >= c.groups.len().saturating_sub(1) {
                return Err(ConfigError::Invalid(format!(
                    "cannot move group to index {to}"
                )));
            }
            let g = c.groups.remove(from);
            c.groups.insert(to, g);
            Ok(())
        })
    }

    /// Replaces a group's rules (action and enabled state are untouched).
    pub fn set_group_rules(&mut self, id: &str, rules: Vec<Rule>) -> Result<(), ConfigError> {
        rules.iter().try_for_each(Rule::check)?;
        self.mutate(|c| {
            c.group_mut(id)?.rules = rules;
            Ok(())
        })
    }

    /// Appends a rule; `Ok(false)` if an equal rule already exists.
    pub fn add_rule(&mut self, id: &str, rule: Rule) -> Result<bool, ConfigError> {
        rule.check()?;
        let mut added = false;
        self.mutate(|c| {
            let g = c.group_mut(id)?;
            if g.catch_all {
                return Err(ConfigError::Invalid(format!(
                    "the catch-all group '{id}' takes no rules"
                )));
            }
            if !g.rules.contains(&rule) {
                g.rules.push(rule);
                added = true;
            }
            Ok(())
        })?;
        Ok(added)
    }

    /// Delete a proxy; fails if unknown or still referenced (validation catches references).
    pub fn delete_proxy(&mut self, id: &str) -> Result<(), ConfigError> {
        self.mutate(|c| {
            let n = c.proxies.len();
            c.proxies.retain(|p| p.id != id);
            if c.proxies.len() == n {
                return Err(ConfigError::Invalid(format!("unknown proxy '{id}'")));
            }
            Ok(())
        })
    }
}
