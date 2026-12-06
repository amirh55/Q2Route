//! The engine: owns the config, wires WinDivert capture, classification, NAT
//! and the relay together, and answers IPC requests ([`Control`]).
//!
//! Start: load config, compile rules, snapshot processes (polled every 1 s),
//! compute the always-Direct proxy listeners/endpoints (every 5 s), open the
//! Socket and Network layers, flush DNS, run the relay. Stop: cancel the
//! relay (closes proxied connections), close the handles (all traffic
//! direct), flush DNS.

use std::collections::{HashMap, HashSet};
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::time::Duration;

use arc_swap::ArcSwap;
use dashmap::DashSet;
use q2route_core::config::{Config, ConfigError, ProfileId, SecretCodec};
use q2route_core::domain_map::DomainMap;
use q2route_core::ipc::{Event, ProcEntry, Request, Response, StateSnapshot};
use q2route_core::process_tree::ProcessTree;
use q2route_core::proxy::test_proxy;
use tokio::sync::broadcast;
use tokio::task::JoinHandle;
use tokio_util::sync::CancellationToken;

use crate::conns::ConnLog;
use crate::dns_proxy::{DnsProxy, DnsProxyConfig};
use crate::geo::GeoCache;
use crate::ipc_server::{BoxFuture, Control};
use crate::kill_switch::{BlockSpec, FakeWfp, NativeWfp, Permit, Wfp};
use crate::packet_loop::{
    dns_sniff_loop, network_loop, socket_loop, NatLookup, NetworkSink, RunState, Shared,
    DNS_SNIFF_FILTER, NETWORK_FILTER, NETWORK_THREADS, SOCKET_FILTER,
};
use crate::proxy_servers::{self, ServerCache};
use crate::relay::{bind_relay, run_relay, RelayCtx, RELAY_IDLE_TIMEOUT};
use crate::stats::Stats;
use crate::udp_relay::UdpRelay;
use crate::usage::Usage;
use crate::winapi;
use crate::windivert::{Handle, Layer, FLAG_RECV_ONLY, FLAG_SNIFF};

pub type Error = Box<dyn std::error::Error + Send + Sync>;
pub type Result<T> = std::result::Result<T, Error>;

const PROCESS_POLL: Duration = Duration::from_secs(1);
const EXCLUSION_POLL: Duration = Duration::from_secs(5);
const SWEEP_EVERY: Duration = Duration::from_secs(5);
const SNAPSHOT_EVERY: Duration = Duration::from_millis(250);
const USAGE_SAVE_EVERY: Duration = Duration::from_secs(60);
/// Time for the relay's FIN/RST to reach apps before the handles close.
const STOP_DRAIN: Duration = Duration::from_millis(200);

pub struct Engine {
    inner: Arc<Inner>,
}

struct Inner {
    config_path: PathBuf,
    codec: Arc<dyn SecretCodec + Send + Sync>,
    wfp: Arc<dyn Wfp>,
    blocks_installed: AtomicBool,
    permit: Mutex<PermitState>,
    fake_routing: bool,
    geo: GeoCache,
    shared: Arc<Shared>,
    running: AtomicBool,
    run: tokio::sync::Mutex<Option<Running>>,
    /// The current run (its flow decisions are re-checked on rule changes).
    current: Mutex<Option<Arc<RunState>>>,
    /// Serialises config mutations (read-modify-save-swap).
    cfg_lock: tokio::sync::Mutex<()>,
    proxy_up: Mutex<HashMap<ProfileId, bool>>,
    background: AtomicBool,
    domain_test_running: AtomicBool,
}

struct Running {
    state: Arc<RunState>,
    cancel: CancellationToken,
    sock: Arc<Handle>,
    net: Arc<Handle>,
    threads: Vec<std::thread::JoinHandle<()>>,
    relay: JoinHandle<std::io::Result<()>>,
    udp: Arc<UdpRelay>,
    dns: Arc<DnsProxy>,
    /// Sniff-only DNS answer handle.
    sniff: Arc<Handle>,
}

#[derive(Default)]
struct PermitState {
    guard: Option<Box<dyn Permit>>,
    terminated: bool,
}

impl PermitState {
    fn take(&mut self) {
        self.guard.take();
    }
    fn is_none(&self) -> bool {
        self.guard.is_none()
    }
}

struct RoutingExit(std::sync::Weak<Inner>);

impl Drop for RoutingExit {
    fn drop(&mut self) {
        if let Some(inner) = self.0.upgrade() {
            let mut permit = mutex(&inner.permit);
            permit.take();
            permit.terminated = true;
            inner.running.store(false, Ordering::SeqCst);
        }
    }
}

impl Drop for Inner {
    fn drop(&mut self) {
        mutex(&self.permit).take();
        if let Some(r) = self.run.get_mut().take() {
            r.cancel.cancel();
            r.sniff.shutdown();
            r.net.shutdown();
            r.sock.shutdown();
            r.relay.abort();
        }
    }
}

impl Engine {
    /// Loads (or seeds) the config at `config_path` and compiles it. Nothing
    /// is captured until [`Engine::start`].
    pub fn new(config_path: PathBuf) -> Result<Engine> {
        Self::with_wfp(config_path, Arc::new(FakeWfp::default()))
    }

    /// Native WFP is selected only by the actual service entry point.
    pub fn new_native(config_path: PathBuf) -> Result<Engine> {
        Self::construct(
            config_path,
            &winapi::list_processes(),
            Arc::new(NativeWfp),
            false,
            Arc::new(crate::secret::DpapiCodec),
        )
    }

    /// Safe injected constructor: routing is simulated and no capture opens.
    pub fn with_wfp(config_path: PathBuf, wfp: Arc<dyn Wfp>) -> Result<Engine> {
        Self::with_wfp_and_codec(config_path, wfp, Arc::new(crate::secret::DpapiCodec))
    }

    /// Safe control-plane constructor with an explicitly supplied secret codec.
    pub fn with_codec(
        config_path: PathBuf,
        codec: Arc<dyn SecretCodec + Send + Sync>,
    ) -> Result<Engine> {
        Self::with_wfp_and_codec(config_path, Arc::new(FakeWfp::default()), codec)
    }

    /// Uses simulated routing and never opens native capture or WFP.
    pub fn with_wfp_and_codec(
        config_path: PathBuf,
        wfp: Arc<dyn Wfp>,
        codec: Arc<dyn SecretCodec + Send + Sync>,
    ) -> Result<Engine> {
        Self::construct(config_path, &[], wfp, true, codec)
    }

    #[cfg(test)]
    fn with_processes(
        config_path: PathBuf,
        procs: &[q2route_core::process_tree::ProcInfo],
    ) -> Result<Engine> {
        Self::construct(
            config_path,
            procs,
            Arc::new(FakeWfp::default()),
            true,
            Arc::new(app_rule_tests::FakeCodec),
        )
    }

    fn construct(
        config_path: PathBuf,
        procs: &[q2route_core::process_tree::ProcInfo],
        wfp: Arc<dyn Wfp>,
        fake_routing: bool,
        codec: Arc<dyn SecretCodec + Send + Sync>,
    ) -> Result<Engine> {
        let cfg = load_protected(&config_path, codec.as_ref())?;
        let installed = cfg.settings.kill_switch;
        if installed {
            if let Err(error) = wfp.install_blocks(&BlockSpec::from_settings(&cfg.settings)) {
                // Persistent blocks may already exist. Keep IPC and the dynamic
                // routing permit available so the user can recover or disable.
                tracing::error!(%error, "Kill-switch startup installation failed; keeping recovery available");
            }
        }
        let dir = config_path.parent().map(PathBuf::from).unwrap_or_default();
        let data_usage = cfg.settings.data_usage;
        let geo = GeoCache::new(dir.clone());
        geo.reload(procs);
        let rules = geo.compile(&cfg)?;
        let (events, _) = broadcast::channel(64);
        let relay = Arc::new(RelayCtx {
            rules_changed: tokio::sync::watch::channel(()).0,
            rules: ArcSwap::from_pointee(rules),
            cfg: ArcSwap::from_pointee(cfg),
            tree: Arc::new(RwLock::new(ProcessTree::default())),
            excluded: ArcSwap::from_pointee(HashSet::new()),
            stats: Arc::new(Stats::default()),
            usage: Arc::new(Usage::new(dir.join("usage.json"), data_usage)),
            conns: Arc::new(ConnLog::default()),
            own_ports: Arc::new(DashSet::new()),
            events,
            idle_timeout: RELAY_IDLE_TIMEOUT,
            proxy_down: DashSet::new(),
            domains: Arc::new(DomainMap::new()),
            proxy_servers: ArcSwap::from_pointee(Vec::new()),
            direct_dial_override: None,
        });
        let shared = Arc::new(Shared {
            relay,
            proxy_endpoints: ArcSwap::from_pointee(HashSet::new()),
            own_pid: std::process::id(),
            server_cache: Arc::new(Mutex::new(ServerCache::default())),
        });
        Ok(Engine {
            inner: Arc::new(Inner {
                config_path,
                codec,
                wfp,
                blocks_installed: AtomicBool::new(installed),
                permit: Mutex::new(PermitState::default()),
                fake_routing,
                geo,
                shared,
                running: AtomicBool::new(false),
                run: tokio::sync::Mutex::new(None),
                current: Mutex::new(None),
                cfg_lock: tokio::sync::Mutex::new(()),
                proxy_up: Mutex::new(HashMap::new()),
                background: AtomicBool::new(false),
                domain_test_running: AtomicBool::new(false),
            }),
        })
    }

    /// `settings.last_running`: whether to start routing on service boot.
    pub fn last_running(&self) -> bool {
        self.inner.shared.relay.cfg.load().settings.last_running
    }

    pub fn is_running(&self) -> bool {
        self.inner.running.load(Ordering::SeqCst)
    }

    /// Starts routing (no-op if already running) and persists
    /// `last_running = true`. Must be called inside a multi-thread runtime.
    pub async fn start(&self) -> Result<()> {
        self.inner.ensure_background();
        self.inner.start().await?;
        self.inner.persist_last_running(true).await
    }

    /// Stops routing (all traffic direct) and persists `last_running = false`.
    pub async fn stop(&self) -> Result<()> {
        self.inner.stop().await?;
        self.inner.persist_last_running(false).await
    }

    /// Stops routing without touching `last_running` (service shutdown), so
    /// the next boot restores the current state.
    pub async fn shutdown(&self) -> Result<()> {
        self.inner.stop().await
    }

    /// The data usage store (counters, report, save).
    pub fn usage(&self) -> Arc<Usage> {
        self.inner.shared.relay.usage.clone()
    }

    pub fn snapshot(&self) -> StateSnapshot {
        self.inner.snapshot()
    }
}

/// All service reads use the codec, including old backups. Once the primary
/// loads, migration and cleanup must not prevent IPC recovery from starting.
fn load_protected(path: &std::path::Path, codec: &dyn SecretCodec) -> Result<Config> {
    let (cfg, migrated) = load_for_migration(path, codec, true)?;
    warn_unreadable(&cfg);
    let mut backup = path.as_os_str().to_os_string();
    backup.push(".bak");
    let backup = PathBuf::from(backup);
    // save_with appends .tmp to each destination. Clean crash leftovers before
    // retrying migration, including when that migration will fail again.
    for destination in [path, backup.as_path()] {
        let mut temp = destination.as_os_str().to_os_string();
        temp.push(".tmp");
        if let Err(error) = std::fs::remove_file(PathBuf::from(temp)) {
            if error.kind() != std::io::ErrorKind::NotFound {
                tracing::warn!("Config temp cleanup failed; will retry next startup");
            }
        }
    }
    if (migrated || cfg.needs_secret_migration()) && cfg.save_with(path, codec).is_err() {
        tracing::warn!("Config primary migration failed; keeping loaded config and retrying later");
    }
    match backup.try_exists() {
        Ok(true) => match load_for_migration(&backup, codec, false) {
            Ok((old, migrated)) => {
                warn_unreadable(&old);
                if (migrated || old.needs_secret_migration())
                    && old.save_with(&backup, codec).is_err()
                {
                    tracing::warn!("Config backup migration failed; retaining backup for retry");
                }
            }
            Err(ConfigError::Parse(_) | ConfigError::Invalid(_)) => {
                // Only genuinely malformed backups are disposable. Codec and
                // I/O failures may be transient and must preserve the backup.
                if std::fs::remove_file(&backup).is_err() {
                    tracing::warn!("Config backup removal failed; retaining backup for retry");
                }
            }
            Err(_) => {
                tracing::warn!("Config backup load failed; retaining backup for retry");
            }
        },
        Ok(false) => {}
        Err(_) => {
            tracing::warn!("Config backup existence check failed; will retry next startup");
        }
    }
    Ok(cfg)
}

/// Read existing files without Config::load_with's automatic seed-migration
/// write: persistence failures after parsing are handled by load_protected.
fn load_for_migration(
    path: &std::path::Path,
    codec: &dyn SecretCodec,
    seed_missing: bool,
) -> std::result::Result<(Config, bool), ConfigError> {
    match std::fs::read_to_string(path) {
        Ok(text) => {
            let (mut cfg, migrated) = Config::parse_migrated(&text)?;
            cfg.open_secrets(codec);
            Ok((cfg, migrated))
        }
        Err(error) if seed_missing && error.kind() == std::io::ErrorKind::NotFound => {
            Config::load_with(path, codec).map(|cfg| (cfg, false))
        }
        Err(error) => Err(error.into()),
    }
}

fn warn_unreadable(cfg: &Config) {
    for proxy in &cfg.proxies {
        if proxy.password_unreadable {
            tracing::warn!(proxy = %proxy.name, "Proxy password cannot be read");
        }
    }
}

fn merge_secret(proxy: &mut q2route_core::config::ProxyProfile, current: &Config) {
    if proxy.clear_password {
        proxy.password = None;
        proxy.password_enc = None;
        proxy.password_unreadable = false;
    } else if proxy.password.is_some() {
        proxy.password_enc = None;
        proxy.password_unreadable = false;
    } else if proxy.password_enc.is_none() {
        if let Some(old) = current.proxies.iter().find(|old| old.id == proxy.id) {
            proxy.password = old.password.clone();
            proxy.password_enc = old.password_enc.clone();
            proxy.password_unreadable = old.password_unreadable;
        }
    }
    proxy.has_password = proxy.password.is_some() || proxy.password_enc.is_some();
    proxy.clear_password = false;
}

fn mutex<T>(m: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|e| e.into_inner())
}

impl Inner {
    fn relay(&self) -> &Arc<RelayCtx> {
        &self.shared.relay
    }

    async fn start(self: &Arc<Self>) -> Result<()> {
        let mut run = self.run.lock().await;
        if self.running.load(Ordering::SeqCst) {
            return Ok(());
        }
        if run.is_some() {
            drop(run);
            self.stop_routing().await?;
            run = self.run.lock().await;
        }
        let _g = self.cfg_lock.lock().await;
        let path = self.config_path.clone();
        let codec = self.codec.clone();
        let cfg =
            tokio::task::spawn_blocking(move || load_protected(&path, codec.as_ref())).await??;
        let old = self.relay().cfg.load_full();
        let rules = self.geo.compile(&cfg)?;
        if let Err(e) = self.apply_blocks(&cfg) {
            self.restore_blocks(&old, &e)?;
            return Err(e);
        }
        mutex(&self.permit).terminated = false;
        if self.fake_routing {
            if let Err(e) = self.publish_routing() {
                self.restore_blocks(&old, &e)?;
                return Err(e);
            }
            self.relay().rules.store(Arc::new(rules));
            self.relay().cfg.store(Arc::new(cfg));
            return Ok(());
        }
        // Pick up a geoip.dat that v2rayN updated since the last start.
        let procs = tokio::task::spawn_blocking(winapi::list_processes).await?;
        self.geo.reload(&procs);
        let rules = self.geo.compile(&cfg)?;
        self.relay().rules.store(Arc::new(rules));
        self.relay().usage.set_enabled(cfg.settings.data_usage);
        self.relay().cfg.store(Arc::new(cfg));
        drop(_g);

        refresh_processes(self.relay()).await;
        refresh_exclusions(&self.shared).await;

        let listeners = bind_relay(Ipv4Addr::UNSPECIFIED, Ipv6Addr::UNSPECIFIED)?;
        let relay_port = listeners.port();
        let relay_v6 = listeners.v6.is_some();
        if relay_v6 {
            tracing::info!("relay listening on {relay_port} (IPv4+IPv6)");
        } else {
            tracing::info!("relay listening on {relay_port} (IPv4)");
            tracing::warn!("relay cannot listen on IPv6: proxied IPv6 TCP is blocked for this run");
        }
        let state = Arc::new(RunState::new(relay_port, relay_v6));

        // Socket layer first so the flow tables fill before packets are held;
        // the DNS answer sniffer after the Network layer.
        let (sock, net, sniff) = tokio::task::spawn_blocking(|| -> std::io::Result<_> {
            let sock = Handle::open(SOCKET_FILTER, Layer::Socket, 0, FLAG_SNIFF | FLAG_RECV_ONLY)?;
            let net = Handle::open(NETWORK_FILTER, Layer::Network, 0, 0)?;
            let sniff = Handle::open(
                DNS_SNIFF_FILTER,
                Layer::Network,
                0,
                FLAG_SNIFF | FLAG_RECV_ONLY,
            )?;
            Ok((Arc::new(sock), Arc::new(net), Arc::new(sniff)))
        })
        .await??;

        let cancel = CancellationToken::new();
        let sink = Arc::new(NetworkSink(net.clone()));
        let udp = UdpRelay::new(self.relay().clone(), sink.clone(), cancel.clone());
        let dns = DnsProxy::new(
            self.relay().clone(),
            sink,
            cancel.clone(),
            DnsProxyConfig::default(),
        );
        let mut threads = Vec::new();
        let spawn = |name: String, f: Box<dyn FnOnce() + Send>| {
            std::thread::Builder::new().name(name).spawn(f)
        };
        let (h, s, conns, u) = (
            sock.clone(),
            state.clone(),
            self.relay().conns.clone(),
            udp.clone(),
        );
        let mut spawned = spawn(
            "q2r-socket".into(),
            Box::new(move || socket_loop(h, s, conns, u)),
        )
        .map(|t| threads.push(t));
        for i in 0..NETWORK_THREADS {
            let (h, sh, s, u, d) = (
                net.clone(),
                self.shared.clone(),
                state.clone(),
                udp.clone(),
                dns.clone(),
            );
            spawned = spawned.and_then(|()| {
                spawn(
                    format!("q2r-net-{i}"),
                    Box::new(move || network_loop(h, sh, s, u, d)),
                )
                .map(|t| threads.push(t))
            });
        }
        let (h, m, s) = (sniff.clone(), self.relay().domains.clone(), state.clone());
        spawned = spawned.and_then(|()| {
            spawn(
                "q2r-dns-sniff".into(),
                Box::new(move || dns_sniff_loop(h, m, s)),
            )
            .map(|t| threads.push(t))
        });
        if let Err(e) = spawned {
            // Unwind: the threads already running exit once the handles shut down.
            state.stopping.store(true, Ordering::SeqCst);
            cancel.cancel();
            udp.wait().await;
            dns.wait().await;
            sniff.shutdown();
            net.shutdown();
            sock.shutdown();
            return Err(e.into());
        }

        let _ = tokio::task::spawn_blocking(winapi::flush_dns_cache).await;

        let relay_future = run_relay(
            listeners.into_vec(),
            Arc::new(NatLookup(state.nat.clone())),
            self.relay().clone(),
            cancel.clone(),
        );
        let exit = RoutingExit(Arc::downgrade(self));
        let relay = tokio::spawn(async move {
            let _exit = exit;
            relay_future.await
        });
        spawn_periodic(self.shared.clone(), state.clone(), cancel.clone());

        *mutex(&self.current) = Some(state.clone());
        *run = Some(Running {
            state,
            cancel,
            sock,
            net,
            threads,
            relay,
            udp,
            dns,
            sniff,
        });
        if let Err(e) = self.publish_routing() {
            drop(run);
            self.stop_routing().await?;
            return Err(e);
        }
        tracing::info!("routing started (relay port {relay_port})");
        Ok(())
    }

    /// Stops routing, then saves the data usage (also when already stopped).
    async fn stop(&self) -> Result<()> {
        let r = self.stop_routing().await;
        self.save_usage().await;
        r
    }

    async fn save_usage(&self) {
        let usage = self.relay().usage.clone();
        match tokio::task::spawn_blocking(move || usage.save_if_dirty()).await {
            Ok(Ok(())) => {}
            Ok(Err(e)) => tracing::warn!("cannot save data usage: {e}"),
            Err(e) => tracing::warn!("data usage save task failed: {e}"),
        }
    }

    async fn stop_routing(&self) -> Result<()> {
        let mut run = self.run.lock().await;
        // Revoke the bypass before any capture handle can close.
        mutex(&self.permit).take();
        self.running.store(false, Ordering::SeqCst);
        let Some(r) = run.take() else { return Ok(()) };
        // 1. Close every proxied connection (the relay's FIN/RST is still
        //    restored to the apps while capture is up) and every UDP
        //    session and DNS association (control connections closed).
        r.cancel.cancel();
        match r.relay.await {
            Ok(Err(e)) => tracing::warn!("relay ended with error: {e}"),
            Err(e) => tracing::warn!("relay task failed: {e}"),
            Ok(Ok(())) => {}
        }
        r.udp.wait().await;
        r.dns.wait().await;
        tokio::time::sleep(STOP_DRAIN).await;
        // 2. Close capture: from here on everything is direct.
        r.state.stopping.store(true, Ordering::SeqCst);
        r.sniff.shutdown();
        r.net.shutdown();
        r.sock.shutdown();
        let threads = r.threads;
        let joined = tokio::task::spawn_blocking(move || {
            for t in threads {
                let _ = t.join();
            }
        });
        let _ = joined.await;
        drop((r.sniff, r.net, r.sock));
        *mutex(&self.current) = None;
        let _ = tokio::task::spawn_blocking(winapi::flush_dns_cache).await;
        self.running.store(false, Ordering::SeqCst);
        tracing::info!("routing stopped: all traffic direct");
        Ok(())
    }

    async fn persist_last_running(&self, on: bool) -> Result<()> {
        if self.relay().cfg.load().settings.last_running == on {
            return Ok(());
        }
        self.mutate(|c| {
            c.settings.last_running = on;
            Ok(())
        })
        .await
    }

    /// Applies `f` to a copy of the config, compiles and saves it, then swaps
    /// it in. Any failure leaves the running config untouched.
    async fn mutate(
        &self,
        f: impl FnOnce(&mut Config) -> std::result::Result<(), ConfigError>,
    ) -> Result<()> {
        let _run = self.run.lock().await;
        let _g = self.cfg_lock.lock().await;
        let old = self.relay().cfg.load_full();
        let mut next = Config::clone(&old);
        f(&mut next)?;
        if next.settings.kill_switch && !old.settings.kill_switch && !self.fake_routing {
            let procs = tokio::task::spawn_blocking(winapi::list_processes).await?;
            for proc in procs {
                if !proc.exe.is_absolute() {
                    continue;
                }
                let name = proc
                    .exe
                    .file_name()
                    .unwrap_or_default()
                    .to_string_lossy()
                    .to_ascii_lowercase();
                if !matches!(
                    name.as_str(),
                    "v2rayn.exe" | "xray.exe" | "v2ray.exe" | "sing-box.exe"
                ) {
                    continue;
                }
                let path = proc.exe.to_string_lossy().into_owned();
                if !next
                    .settings
                    .kill_switch_apps
                    .iter()
                    .any(|p| p.eq_ignore_ascii_case(&path))
                {
                    next.settings.kill_switch_apps.push(path);
                }
            }
        }
        next.validate()?;
        let rules = self.geo.compile(&next)?;
        let changed = old.settings.kill_switch != next.settings.kill_switch
            || old.settings.kill_switch_allow_lan != next.settings.kill_switch_allow_lan
            || old.settings.kill_switch_apps != next.settings.kill_switch_apps;
        if changed {
            if let Err(e) = self.apply_blocks(&next) {
                self.restore_blocks(&old, &e)?;
                return Err(e);
            }
        }
        let path = self.config_path.clone();
        let codec = self.codec.clone();
        let saved = tokio::task::spawn_blocking(move || {
            next.save_with(&path, codec.as_ref()).map(|()| next)
        })
        .await;
        let next = match saved {
            Ok(Ok(next)) => next,
            error => {
                if changed {
                    self.restore_blocks(&old, &"saving the configuration failed")?;
                }
                return match error {
                    Ok(Err(e)) => Err(e.into()),
                    Err(e) => Err(e.into()),
                    _ => unreachable!(),
                };
            }
        };
        self.relay().rules.store(Arc::new(rules));
        self.relay().cfg.store(Arc::new(next));
        if let Some(s) = mutex(&self.current).as_ref() {
            s.cache.on_rules_changed();
        }
        self.relay().rules_changed.send_replace(());
        Ok(())
    }

    fn publish_routing(&self) -> Result<()> {
        let mut slot = mutex(&self.permit);
        if slot.terminated {
            return Err("relay ended during startup".into());
        }
        if self.blocks_installed.load(Ordering::SeqCst) && slot.is_none() {
            slot.guard = Some(self.wfp.open_permit()?);
        }
        self.running.store(true, Ordering::SeqCst);
        Ok(())
    }

    fn apply_blocks(&self, next: &Config) -> Result<()> {
        if next.settings.kill_switch {
            self.wfp
                .install_blocks(&BlockSpec::from_settings(&next.settings))?;
            self.blocks_installed.store(true, Ordering::SeqCst);
            let mut slot = mutex(&self.permit);
            if !slot.terminated && self.running.load(Ordering::SeqCst) && slot.is_none() {
                slot.guard = Some(self.wfp.open_permit()?);
            }
        } else {
            mutex(&self.permit).take();
            self.wfp.remove_all()?;
            self.blocks_installed.store(false, Ordering::SeqCst);
        }
        Ok(())
    }

    /// Rolls back to `old` after `cause`; a failed rollback reports both.
    fn restore_blocks(&self, old: &Config, cause: &dyn std::fmt::Display) -> Result<()> {
        self.apply_blocks(old)
            .map_err(|e| format!("{cause}; kill-switch rollback also failed: {e}").into())
    }

    /// Config change requests: mutate, then refresh the proxy exclusions.
    async fn apply(
        &self,
        f: impl FnOnce(&mut Config) -> std::result::Result<(), ConfigError>,
    ) -> Response {
        let proxies = self.relay().cfg.load().proxies.clone();
        match self.mutate(f).await {
            Ok(()) => {
                if !self.fake_routing && self.relay().cfg.load().proxies != proxies {
                    refresh_exclusions(&self.shared).await;
                }
                Response::Ok
            }
            Err(e) => Response::Error(e.to_string()),
        }
    }

    /// Copies newer geo files from running proxy programs (what Start does),
    /// and recompiles the live rules when routing is running.
    async fn update_geo(&self) -> Response {
        let procs = if self.fake_routing {
            Vec::new()
        } else {
            match tokio::task::spawn_blocking(winapi::list_processes).await {
                Ok(p) => p,
                Err(e) => return Response::Error(e.to_string()),
            }
        };
        let _g = self.cfg_lock.lock().await;
        let updated = self.geo.reload(&procs);
        if self.running.load(Ordering::SeqCst) {
            let cfg = self.relay().cfg.load_full();
            match self.geo.compile(&cfg) {
                Ok(rules) => {
                    self.relay().rules.store(Arc::new(rules));
                    if let Some(s) = mutex(&self.current).as_ref() {
                        s.cache.on_rules_changed();
                    }
                }
                Err(e) => return Response::Error(e.to_string()),
            }
        }
        let mut st = self.geo.status();
        st.updated = updated;
        Response::Geo(st)
    }

    /// Replaces the config with `new`. Validated first; the current file is
    /// kept as `config.toml.bak`; proxies without a password keep the current
    /// one of the same id.
    async fn import_config(&self, new: Config) -> Response {
        let mut new = new;
        if new
            .proxies
            .iter()
            .filter_map(|p| p.password_enc.as_deref())
            .any(|sealed| !self.codec.validate_sealed(sealed))
        {
            return Response::Error("invalid protected secret format".into());
        }
        new.migrate();
        let clear: Vec<_> = new.proxies.iter().map(|p| p.clear_password).collect();
        new.open_secrets(self.codec.as_ref());
        for (proxy, clear) in new.proxies.iter_mut().zip(clear) {
            proxy.clear_password = clear;
        }
        warn_unreadable(&new);
        if let Err(e) = new.validate() {
            return Response::Error(e.to_string());
        }
        let path = self.config_path.clone();
        let codec = self.codec.clone();
        let current = self.relay().cfg.load_full();
        let bak = tokio::task::spawn_blocking(move || {
            let mut bak = path.into_os_string();
            bak.push(".bak");
            current.save_with(std::path::Path::new(&bak), codec.as_ref())
        })
        .await;
        match bak {
            Ok(Ok(())) => {}
            Ok(Err(e)) => return Response::Error(format!("cannot back up the config: {e}")),
            Err(e) => return Response::Error(e.to_string()),
        }
        self.apply(|c| {
            for p in &mut new.proxies {
                merge_secret(p, c);
            }
            *c = new;
            Ok(())
        })
        .await
    }

    fn snapshot(&self) -> StateSnapshot {
        let (groups, total_up_bps, total_down_bps) = self.relay().stats.snapshot();
        StateSnapshot {
            kill_switch_active: self.blocks_installed.load(Ordering::SeqCst)
                && !self.running.load(Ordering::SeqCst),
            kill_switch_skipped_apps: self.wfp.skipped_apps(),
            running: self.running.load(Ordering::SeqCst),
            config: self.relay().cfg.load().redacted(),
            groups,
            proxy_up: mutex(&self.proxy_up).clone(),
            total_up_bps,
            total_down_bps,
            proxy_servers: Vec::clone(&self.relay().proxy_servers.load()),
        }
    }

    async fn handle(self: &Arc<Inner>, r: Request) -> Response {
        self.ensure_background();
        let result = |r: Result<()>| match r {
            Ok(()) => Response::Ok,
            Err(e) => Response::Error(e.to_string()),
        };
        match r {
            Request::SetKillSwitch {
                enabled,
                allow_lan,
                apps,
            } => {
                self.apply(|c| {
                    c.settings.kill_switch = enabled;
                    c.settings.kill_switch_allow_lan = allow_lan;
                    c.settings.kill_switch_apps = apps;
                    Ok(())
                })
                .await
            }
            Request::SetAppRules(rules) => {
                self.apply(|c| {
                    c.app_rules = rules;
                    Ok(())
                })
                .await
            }
            Request::GetState => Response::State(self.snapshot()),
            Request::Start => {
                let r = match self.start().await {
                    Ok(()) => self.persist_last_running(true).await,
                    Err(e) => Err(e),
                };
                result(r)
            }
            Request::Stop => {
                let r = match self.stop().await {
                    Ok(()) => self.persist_last_running(false).await,
                    Err(e) => Err(e),
                };
                result(r)
            }
            Request::SetGroupAction { group_id, action } => {
                self.apply(|c| c.set_group_action(&group_id, action)).await
            }
            Request::SetGroupEnabled { group_id, enabled } => {
                self.apply(|c| c.set_group_enabled(&group_id, enabled))
                    .await
            }
            Request::AddGroup { name, action } => {
                self.apply(|c| c.add_group(&name, action).map(|_| ())).await
            }
            Request::RenameGroup { group_id, name } => {
                self.apply(|c| c.rename_group(&group_id, &name)).await
            }
            Request::DeleteGroup { group_id } => self.apply(|c| c.delete_group(&group_id)).await,
            Request::MoveGroup { group_id, to } => {
                self.apply(|c| c.move_group(&group_id, to)).await
            }
            Request::SetGroupRules { group_id, rules } => {
                self.apply(|c| c.set_group_rules(&group_id, rules)).await
            }
            // Adding a rule that already exists is not an error.
            Request::AddRule { group_id, rule } => {
                self.apply(|c| c.add_rule(&group_id, rule).map(|_| ()))
                    .await
            }
            Request::GetConnections => Response::Connections(self.relay().conns.list()),
            Request::ListProcesses => Response::Processes(
                tokio::task::spawn_blocking(process_entries)
                    .await
                    .unwrap_or_default(),
            ),
            Request::UpsertProxy(mut p) => {
                if p.password_enc.is_some() {
                    return Response::Error(
                        "UpsertProxy does not accept protected passwords".into(),
                    );
                }
                // Runtime status belongs to the service, never to IPC callers.
                // upsert_proxy restores existing trusted secret state by id.
                p.has_password = false;
                p.password_unreadable = false;
                self.apply(|c| c.upsert_proxy(p)).await
            }
            Request::DeleteProxy { id } => self.apply(|c| c.delete_proxy(&id)).await,
            Request::TestProxy { id } => {
                let profile = self
                    .relay()
                    .cfg
                    .load()
                    .proxies
                    .iter()
                    .find(|p| p.id == id)
                    .cloned();
                let Some(p) = profile else {
                    return Response::Error(format!("unknown proxy '{id}'"));
                };
                let res = test_proxy(&p).await;
                let ev = if res.tcp_ok {
                    Event::ProxyUp { id: id.clone() }
                } else {
                    Event::ProxyDown { id: id.clone() }
                };
                // Keep the relay's view in step, so the relay's next success
                // after a failed test clears the banner (ProxyUp).
                if res.tcp_ok {
                    self.relay().proxy_down.remove(&id);
                } else {
                    self.relay().proxy_down.insert(id.clone());
                }
                mutex(&self.proxy_up).insert(id, res.tcp_ok);
                let _ = self.relay().events.send(ev);
                Response::ProxyTest(res)
            }
            Request::SetDns(d) => {
                let r = self.apply(|c| c.set_dns(d)).await;
                if matches!(r, Response::Ok) {
                    // Cached answers came from the old resolver setup.
                    let _ = tokio::task::spawn_blocking(winapi::flush_dns_cache).await;
                }
                r
            }
            Request::FlushDns => {
                let _ = tokio::task::spawn_blocking(winapi::flush_dns_cache).await;
                Response::Ok
            }
            Request::SetProxyIpv6 { enabled } => {
                self.apply(|c| {
                    c.settings.proxy_ipv6 = enabled;
                    Ok(())
                })
                .await
            }
            Request::GetGeoStatus => Response::Geo(self.geo.status()),
            Request::UpdateGeo => self.update_geo().await,
            Request::ImportConfig(cfg) => self.import_config(cfg).await,
            Request::ExportConfig { include_passwords } => {
                let mut cfg = if include_passwords {
                    Config::clone(&self.relay().cfg.load())
                } else {
                    self.relay().cfg.load().redacted()
                };
                let unreadable_passwords = if include_passwords {
                    cfg.proxies.iter().filter(|p| p.password_unreadable).count()
                } else {
                    0
                };
                for p in &mut cfg.proxies {
                    p.password_enc = None;
                }
                match cfg.to_string() {
                    Ok(text) if unreadable_passwords > 0 => Response::ConfigExport {
                        text,
                        unreadable_passwords,
                    },
                    Ok(text) => Response::ConfigText(text),
                    Err(e) => Response::Error(e.to_string()),
                }
            }
            Request::GetLog { after } => Response::Log(crate::log_ring::global().since(after)),
            Request::GetUsage => Response::Usage(self.relay().usage.report()),
            Request::SetDataUsage { enabled } => {
                let r = self.apply(|c| c.set_data_usage(enabled)).await;
                if matches!(r, Response::Ok) {
                    self.relay().usage.set_enabled(enabled);
                    if !enabled {
                        self.save_usage().await;
                    }
                }
                r
            }
            Request::ResetUsage => {
                let usage = self.relay().usage.clone();
                match tokio::task::spawn_blocking(move || usage.reset()).await {
                    Ok(Ok(())) => Response::Ok,
                    Ok(Err(e)) => Response::Error(format!("cannot delete the usage file: {e}")),
                    Err(e) => Response::Error(e.to_string()),
                }
            }
            // The pipe server answers Subscribe itself (via `subscribe`).
            Request::Subscribe => Response::Ok,
            Request::TestDomain { target, app } => {
                if self.domain_test_running.swap(true, Ordering::SeqCst) {
                    return Response::Error("another domain test is already running".into());
                }
                struct Reset<'a>(&'a AtomicBool);
                impl Drop for Reset<'_> {
                    fn drop(&mut self) {
                        self.0.store(false, Ordering::SeqCst);
                    }
                }
                let _guard = Reset(&self.domain_test_running);
                let cfg = self.relay().cfg.load_full();
                let rs = self.relay().rules.load_full();
                let auto = self.relay().proxy_servers.load_full();
                match crate::domain_test::run_domain_test_with_deadline(
                    &cfg,
                    &rs,
                    &auto,
                    &target,
                    app.as_deref(),
                    &crate::domain_test::RealResolver,
                    &crate::domain_test::RealConnector,
                    crate::domain_test::DOMAIN_TEST_TIMEOUT,
                    crate::domain_test::DOMAIN_TEST_DEADLINE,
                )
                .await
                {
                    Ok(res) => Response::DomainTest(res),
                    Err(e) => Response::Error(e),
                }
            }
        }
    }

    /// Starts the engine-lifetime tasks once: 4 Hz snapshots to subscribers
    /// and proxy up/down tracking from relay events.
    fn ensure_background(self: &Arc<Inner>) {
        if self.background.swap(true, Ordering::SeqCst) {
            return;
        }
        let me = Arc::downgrade(self);
        let mut rx = self.relay().events.subscribe();
        let watcher = me.clone();
        tokio::spawn(async move {
            loop {
                let ev = match rx.recv().await {
                    Ok(ev) => ev,
                    Err(broadcast::error::RecvError::Lagged(_)) => continue,
                    Err(broadcast::error::RecvError::Closed) => return,
                };
                let Some(inner) = watcher.upgrade() else {
                    return;
                };
                match ev {
                    Event::ProxyDown { id } => {
                        mutex(&inner.proxy_up).insert(id, false);
                    }
                    Event::ProxyUp { id } => {
                        let was = mutex(&inner.proxy_up).insert(id, true);
                        // Lookups failed while the proxy was down are cached
                        // as failures: flush on the way back up.
                        if was != Some(true) {
                            tokio::task::spawn_blocking(winapi::flush_dns_cache);
                        }
                    }
                    Event::Snapshot(_) => {}
                }
            }
        });
        // Data usage: save every 60 s while something changed.
        let saver = me.clone();
        tokio::spawn(async move {
            let mut tick = tokio::time::interval(USAGE_SAVE_EVERY);
            tick.tick().await;
            loop {
                tick.tick().await;
                let Some(inner) = saver.upgrade() else { return };
                inner.save_usage().await;
            }
        });
        tokio::spawn(async move {
            let mut tick = tokio::time::interval(SNAPSHOT_EVERY);
            loop {
                tick.tick().await;
                let Some(inner) = me.upgrade() else { return };
                let tx = &inner.relay().events;
                // The proxy watcher is always subscribed; only snapshot for UIs.
                if tx.receiver_count() > 1 {
                    let _ = tx.send(Event::Snapshot(Box::new(inner.snapshot())));
                }
            }
        });
    }
}

impl Control for Engine {
    fn handle(&self, r: Request) -> BoxFuture<'_, Response> {
        Box::pin(self.inner.handle(r))
    }

    fn subscribe(&self) -> broadcast::Receiver<Event> {
        self.inner.ensure_background();
        self.inner.relay().events.subscribe()
    }
}

/// Replaces the process tree with a fresh snapshot.
/// Running processes with a known absolute exe path, by name, one per path.
fn process_entries() -> Vec<ProcEntry> {
    let mut seen = HashSet::new();
    let mut out: Vec<ProcEntry> = winapi::list_processes()
        .into_iter()
        .filter(|p| p.exe.is_absolute())
        .filter_map(|p| {
            let name = p.exe.file_name()?.to_string_lossy().into_owned();
            let path = p.exe.to_string_lossy().into_owned();
            seen.insert(path.to_lowercase()).then_some(ProcEntry {
                pid: p.pid,
                name,
                path,
            })
        })
        .collect();
    out.sort_by_cached_key(|e| e.name.to_lowercase());
    out
}

async fn refresh_processes(relay: &RelayCtx) {
    let Ok(procs) = tokio::task::spawn_blocking(winapi::list_processes).await else {
        return;
    };
    let mut tree = ProcessTree::default();
    for p in procs {
        tree.insert(p);
    }
    *relay.tree.write().unwrap_or_else(|e| e.into_inner()) = tree;
}

/// Resolves every proxy's `host:port` (always Direct) and finds the pid
/// listening on it (excluded: always Direct), plus the service itself.
/// Then refreshes the proxy server names from those listeners' configs
/// ([`crate::proxy_servers`]; files are re-read only when changed; the last
/// list is kept while no config is found).
async fn refresh_exclusions(shared: &Shared) {
    let proxies: Vec<(String, u16)> = shared
        .relay
        .cfg
        .load()
        .proxies
        .iter()
        .map(|p| (p.host.clone(), p.port))
        .collect();
    let mut endpoints = HashSet::new();
    for (host, port) in proxies {
        match tokio::net::lookup_host((host.as_str(), port)).await {
            Ok(addrs) => endpoints.extend(addrs),
            Err(e) => tracing::debug!("cannot resolve proxy {host}:{port}: {e}"),
        }
    }
    let eps: Vec<SocketAddr> = endpoints.iter().copied().collect();
    let own = shared.own_pid;
    let excluded = tokio::task::spawn_blocking(move || {
        let mut set: HashSet<u32> = eps
            .iter()
            .filter_map(|a| winapi::listener_pid(a.port(), a.ip()))
            .collect();
        set.insert(own);
        set
    })
    .await
    .unwrap_or_else(|_| HashSet::from([own]));
    let exes: Vec<PathBuf> = {
        let tree = shared.relay.tree.read().unwrap_or_else(|e| e.into_inner());
        excluded
            .iter()
            .filter(|&&pid| pid != own)
            .filter_map(|&pid| tree.get(pid).map(|p| p.exe.clone()))
            .collect()
    };
    shared.relay.excluded.store(Arc::new(excluded));
    shared.proxy_endpoints.store(Arc::new(endpoints));
    let cache = shared.server_cache.clone();
    let servers = tokio::task::spawn_blocking(move || {
        mutex(&cache).refresh(&proxy_servers::find_configs(&exes))
    })
    .await;
    // `None`: no proxy client config right now (e.g. it is restarting):
    // keep the last list, so its servers still resolve directly.
    if let Ok(Some(servers)) = servers {
        if *shared.relay.proxy_servers.load_full() != servers {
            let names = if servers.is_empty() {
                "none".to_string()
            } else {
                servers.join(", ")
            };
            tracing::info!("proxy servers resolved directly: {names}");
            shared.relay.proxy_servers.store(Arc::new(servers));
            // A lookup of a new server name made before it was detected
            // went through the (not yet connected) proxy and may have been
            // cached as a failure: start over.
            let _ = tokio::task::spawn_blocking(winapi::flush_dns_cache).await;
        }
    }
}

/// Per-run upkeep: process tree (1 s), exclusions (5 s), NAT and flow-cache
/// sweeps (5 s). All end when `cancel` fires.
fn spawn_periodic(shared: Arc<Shared>, state: Arc<RunState>, cancel: CancellationToken) {
    let (sh, c) = (shared.clone(), cancel.clone());
    tokio::spawn(async move {
        let mut tick = tokio::time::interval(PROCESS_POLL);
        loop {
            tokio::select! {
                _ = c.cancelled() => return,
                _ = tick.tick() => refresh_processes(&sh.relay).await,
            }
        }
    });
    let (sh, c) = (shared, cancel.clone());
    tokio::spawn(async move {
        let mut tick = tokio::time::interval(EXCLUSION_POLL);
        loop {
            tokio::select! {
                _ = c.cancelled() => return,
                _ = tick.tick() => refresh_exclusions(&sh).await,
            }
        }
    });
    tokio::spawn(async move {
        let mut tick = tokio::time::interval(SWEEP_EVERY);
        loop {
            tokio::select! {
                _ = cancel.cancelled() => return,
                _ = tick.tick() => {
                    let now = std::time::Instant::now();
                    state.nat.sweep(now);
                    state.cache.sweep(now);
                }
            }
        }
    });
}

#[cfg(test)]
mod app_rule_tests {
    use super::*;
    pub(super) struct FakeCodec;
    impl SecretCodec for FakeCodec {
        fn seal(&self, plain: &str) -> std::result::Result<String, String> {
            Ok(format!("fake:{}", plain.chars().rev().collect::<String>()))
        }
        fn open(&self, sealed: &str) -> std::result::Result<String, String> {
            sealed
                .strip_prefix("fake:")
                .map(|s| s.chars().rev().collect())
                .ok_or_else(|| "unreadable fake blob".into())
        }
    }
    fn with_wfp(path: PathBuf, wfp: Arc<dyn Wfp>) -> Result<Engine> {
        Engine::with_wfp_and_codec(path, wfp, Arc::new(FakeCodec))
    }
    use q2route_core::config::{Action, AppRule, Protocol};
    use q2route_core::decide::{decide, Decision, FlowInfo, Route};
    use q2route_core::process_tree::ProcInfo;

    #[tokio::test]
    async fn terminated_relay_cannot_publish_startup_permit() {
        let dir = tempfile::tempdir().unwrap();
        let fake = Arc::new(FakeWfp::default());
        let engine = with_wfp(dir.path().join("config.toml"), fake.clone()).unwrap();
        engine
            .handle(Request::SetKillSwitch {
                enabled: true,
                allow_lan: true,
                apps: vec![],
            })
            .await;
        drop(RoutingExit(Arc::downgrade(&engine.inner)));
        assert!(engine.inner.publish_routing().is_err());
        assert_eq!(fake.active_permits(), 0);
        assert!(!engine.is_running());
    }

    #[test]
    fn relay_exit_revokes_new_permit_while_save_is_pending() {
        let runtime = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .max_blocking_threads(1)
            .enable_all()
            .build()
            .unwrap();
        runtime.block_on(async {
            let dir = tempfile::tempdir().unwrap();
            let fake = Arc::new(FakeWfp::default());
            let engine = Arc::new(with_wfp(dir.path().join("config.toml"), fake.clone()).unwrap());
            engine.start().await.unwrap();
            let (release, held) = std::sync::mpsc::channel();
            let (ready, wait) = tokio::sync::oneshot::channel();
            let blocker = tokio::task::spawn_blocking(move || {
                ready.send(()).unwrap();
                held.recv().unwrap();
            });
            wait.await.unwrap();
            let cloned = engine.clone();
            let mutation = tokio::spawn(async move {
                cloned
                    .handle(Request::SetKillSwitch {
                        enabled: true,
                        allow_lan: true,
                        apps: vec![],
                    })
                    .await
            });
            tokio::time::timeout(Duration::from_secs(2), async {
                while fake.active_permits() == 0 {
                    tokio::task::yield_now().await;
                }
            })
            .await
            .unwrap();
            assert!(!mutation.is_finished());
            drop(RoutingExit(Arc::downgrade(&engine.inner)));
            let remaining = fake.active_permits();
            release.send(()).unwrap();
            blocker.await.unwrap();
            assert_eq!(mutation.await.unwrap(), Response::Ok);
            assert_eq!(
                remaining, 0,
                "pending save cannot hide a live bypass from supervision"
            );
            assert_eq!(fake.active_permits(), 0);
        });
    }

    #[tokio::test]
    async fn start_reconciles_changed_disk_kill_switch_policy() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("config.toml");
        let fake = Arc::new(FakeWfp::default());
        let engine = with_wfp(path.clone(), fake.clone()).unwrap();
        let mut cfg = Config::load(&path).unwrap();
        cfg.settings.kill_switch = true;
        cfg.save(&path).unwrap();
        engine.start().await.unwrap();
        assert!(fake.installed().is_some());
        assert_eq!(fake.active_permits(), 1);
        engine.stop().await.unwrap();
        cfg = Config::load(&path).unwrap();
        cfg.settings.kill_switch = false;
        cfg.save(&path).unwrap();
        engine.start().await.unwrap();
        assert!(fake.installed().is_none());
        assert_eq!(fake.active_permits(), 0);
    }

    #[tokio::test]
    async fn routing_exit_revokes_guard_and_reports_persistent_blocks() {
        let dir = tempfile::tempdir().unwrap();
        let fake = Arc::new(FakeWfp::default());
        let engine = with_wfp(dir.path().join("config.toml"), fake.clone()).unwrap();
        assert_eq!(
            engine
                .handle(Request::SetKillSwitch {
                    enabled: true,
                    allow_lan: true,
                    apps: vec![],
                })
                .await,
            Response::Ok
        );
        engine.start().await.unwrap();
        assert_eq!(fake.active_permits(), 1);
        // The exact guard used by relay completion, panic and task cancellation.
        drop(RoutingExit(Arc::downgrade(&engine.inner)));
        assert_eq!(fake.active_permits(), 0);
        assert!(!engine.is_running());
        assert!(engine.snapshot().kill_switch_active);
    }

    #[tokio::test]
    async fn app_rules_replace_persist_compile_and_rollback_without_capture() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("config.toml");
        let engine = Engine::with_processes(path.clone(), &[]).unwrap();
        // Avoid starting even background snapshot tasks; no live process/config reads.
        engine.inner.background.store(true, Ordering::SeqCst);
        let state = Arc::new(RunState::new(0, false));
        *mutex(&engine.inner.current) = Some(state.clone());
        engine.inner.relay().tree.write().unwrap().insert(ProcInfo {
            pid: 71,
            parent: 0,
            start_time: 1,
            exe: r"C:\Apps\target.exe".into(),
        });
        let route = || {
            let relay = engine.inner.relay();
            decide(
                &relay.rules.load(),
                &relay.tree.read().unwrap(),
                &HashSet::new(),
                &FlowInfo {
                    proto: Protocol::Tcp,
                    pid: 71,
                    dst: "203.0.113.1:443".parse().unwrap(),
                    domain: Some(""),
                },
            )
        };
        let rules = vec![AppRule {
            app: "target.exe".into(),
            action: Action::Block,
            enabled: true,
        }];
        let generation = state.cache.generation();
        assert_eq!(
            engine.handle(Request::SetAppRules(rules.clone())).await,
            Response::Ok
        );
        assert_eq!(Config::load(&path).unwrap().app_rules, rules);
        assert_eq!(engine.snapshot().config.app_rules, rules);
        assert!(state.cache.generation() > generation);
        assert!(matches!(route(), Decision::Final(Route::Block, _)));
        let before = std::fs::read(&path).unwrap();
        let generation = state.cache.generation();
        let changes = engine.inner.relay().rules_changed.subscribe();
        let invalid = vec![AppRule {
            app: String::new(),
            action: Action::Direct,
            enabled: true,
        }];
        assert!(matches!(
            engine.handle(Request::SetAppRules(invalid)).await,
            Response::Error(_)
        ));
        assert_eq!(std::fs::read(&path).unwrap(), before);
        assert_eq!(engine.snapshot().config.app_rules, rules);
        assert_eq!(state.cache.generation(), generation);
        assert!(!changes.has_changed().unwrap());
        assert!(matches!(route(), Decision::Final(Route::Block, _)));
        // Force persistence failure using only this test's temporary path.
        std::fs::remove_file(&path).unwrap();
        std::fs::create_dir(&path).unwrap();
        assert!(matches!(
            engine.handle(Request::SetAppRules(vec![])).await,
            Response::Error(_)
        ));
        assert_eq!(engine.snapshot().config.app_rules, rules);
        assert_eq!(state.cache.generation(), generation);
        assert!(!changes.has_changed().unwrap());
        assert!(matches!(route(), Decision::Final(Route::Block, _)));
        std::fs::remove_dir(&path).unwrap();
        assert_eq!(
            engine.handle(Request::SetAppRules(vec![])).await,
            Response::Ok
        );
        assert!(engine.snapshot().config.app_rules.is_empty());
        assert!(Config::load(&path).unwrap().app_rules.is_empty());
        assert_eq!(
            engine
                .handle(Request::SetAppRules(vec![AppRule {
                    app: "target.exe".into(),
                    action: Action::Proxy("deleted".into()),
                    enabled: true,
                }]))
                .await,
            Response::Ok
        );
        assert!(matches!(route(), Decision::Final(Route::Block, _)));
        assert!(!engine.is_running());
    }
}
