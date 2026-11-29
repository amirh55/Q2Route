//! "Test a domain" backend: decides the route with the real engine, resolves
//! through the decided route (never leaking Proxy-decided names to the local
//! resolver), and times a TCP/SOCKS5 connect.

use std::collections::HashSet;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::PathBuf;
use std::time::{Duration, Instant};

use q2route_core::config::{Config, Protocol, ProxyProfile};
use q2route_core::decide::{
    decide, decide_dns_for_process, Decision, FlowInfo, MatchInfo, MatchReason, Route,
};
use q2route_core::domain_test::parse_target;
use q2route_core::ipc::DomainTestResult;
use q2route_core::matchers::AppMatcher;
use q2route_core::process_tree::{ProcInfo, ProcessTree};
use q2route_core::proxy::{connect_via, Target};
use q2route_core::ruleset::RuleSet;
use q2route_core::suggest::reason_text;
use tokio::net::TcpStream;

use crate::dns_proxy::{bootstrap_direct, resolve_via_proxy};
use crate::ipc_server::BoxFuture;

pub const DOMAIN_TEST_TIMEOUT: Duration = Duration::from_secs(5);
pub const DOMAIN_TEST_DEADLINE: Duration = Duration::from_secs(8);

/// Non-matching public TEST-NET-3 IP used to probe whether `decide` depends on
/// the resolved IP (e.g. GeoIP or IP/CIDR rules).
const PROBE_IP_A: IpAddr = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 1));
const PROBE_IP_B: IpAddr = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 1));

pub trait Resolver: Send + Sync {
    fn resolve_direct<'a>(
        &'a self,
        host: &'a str,
        port: u16,
        timeout: Duration,
    ) -> BoxFuture<'a, Result<Vec<IpAddr>, String>>;

    fn resolve_via_proxy<'a>(
        &'a self,
        profile: &'a ProxyProfile,
        resolver: SocketAddr,
        host: &'a str,
        timeout: Duration,
    ) -> BoxFuture<'a, Result<Vec<IpAddr>, String>>;
}

pub trait Connector: Send + Sync {
    fn connect_direct<'a>(
        &'a self,
        addrs: &'a [SocketAddr],
        timeout: Duration,
    ) -> BoxFuture<'a, Result<(), String>>;

    fn connect_proxy<'a>(
        &'a self,
        profile: &'a ProxyProfile,
        target: &'a Target,
        timeout: Duration,
    ) -> BoxFuture<'a, Result<(), String>>;
}

pub struct RealResolver;

impl Resolver for RealResolver {
    fn resolve_direct<'a>(
        &'a self,
        host: &'a str,
        port: u16,
        timeout: Duration,
    ) -> BoxFuture<'a, Result<Vec<IpAddr>, String>> {
        Box::pin(async move {
            let addrs = tokio::time::timeout(timeout, tokio::net::lookup_host((host, port)))
                .await
                .map_err(|_| "DNS resolution timed out".to_string())?
                .map_err(|e| format!("DNS resolution failed: {e}"))?;
            let mut ips = Vec::new();
            for addr in addrs {
                let ip = addr.ip();
                if !ips.contains(&ip) {
                    ips.push(ip);
                }
            }
            if ips.is_empty() {
                Err("DNS resolution returned no addresses".into())
            } else {
                Ok(ips)
            }
        })
    }

    fn resolve_via_proxy<'a>(
        &'a self,
        profile: &'a ProxyProfile,
        resolver: SocketAddr,
        host: &'a str,
        timeout: Duration,
    ) -> BoxFuture<'a, Result<Vec<IpAddr>, String>> {
        Box::pin(resolve_via_proxy(profile, resolver, host, timeout))
    }
}

pub struct RealConnector;

impl Connector for RealConnector {
    fn connect_direct<'a>(
        &'a self,
        addrs: &'a [SocketAddr],
        timeout: Duration,
    ) -> BoxFuture<'a, Result<(), String>> {
        Box::pin(async move {
            let stream = tokio::time::timeout(timeout, TcpStream::connect(addrs))
                .await
                .map_err(|_| "connection timed out".to_string())?
                .map_err(|e| format!("connect failed: {e}"))?;
            drop(stream);
            Ok(())
        })
    }

    fn connect_proxy<'a>(
        &'a self,
        profile: &'a ProxyProfile,
        target: &'a Target,
        timeout: Duration,
    ) -> BoxFuture<'a, Result<(), String>> {
        Box::pin(async move {
            let stream = connect_via(profile, target, timeout)
                .await
                .map_err(|e| e.to_string())?;
            drop(stream);
            Ok(())
        })
    }
}

fn decide_flow(
    rs: &RuleSet,
    tree: &ProcessTree,
    excluded: &HashSet<u32>,
    pid: u32,
    dst: SocketAddr,
    domain: Option<&str>,
) -> (Route, MatchInfo) {
    let mut f = FlowInfo {
        proto: Protocol::Tcp,
        pid,
        dst,
        domain,
    };
    match decide(rs, tree, excluded, &f) {
        Decision::Final(r, i) => (r, i),
        Decision::NeedDomain => {
            f.domain = Some("");
            match decide(rs, tree, excluded, &f) {
                Decision::Final(r, i) => (r, i),
                Decision::NeedDomain => (
                    Route::Block,
                    MatchInfo {
                        group_id: None,
                        reason: MatchReason::NoMatch,
                    },
                ),
            }
        }
    }
}

#[allow(clippy::too_many_arguments)]
pub async fn run_domain_test_with_deadline(
    cfg: &Config,
    rs: &RuleSet,
    auto_proxy_servers: &[String],
    target: &str,
    app: Option<&str>,
    resolver: &dyn Resolver,
    connector: &dyn Connector,
    timeout: Duration,
    deadline: Duration,
) -> Result<DomainTestResult, String> {
    match tokio::time::timeout(
        deadline,
        run_domain_test(
            cfg,
            rs,
            auto_proxy_servers,
            target,
            app,
            resolver,
            connector,
            timeout,
        ),
    )
    .await
    {
        Ok(res) => res,
        Err(_) => {
            let (host, port) =
                parse_target(target).unwrap_or_else(|_| (target.trim().to_string(), 443));
            let msg = if deadline >= Duration::from_secs(1) {
                format!("timed out after {} s", deadline.as_secs())
            } else {
                format!("timed out after {} ms", deadline.as_millis())
            };
            Ok(DomainTestResult {
                host,
                port,
                route: Route::Block,
                group_id: None,
                group_name: None,
                reason: "timed out".into(),
                app_rule: app
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(str::to_string),
                resolved: vec![],
                connect_ms: None,
                error: Some(msg),
            })
        }
    }
}

#[allow(clippy::too_many_arguments)]
pub async fn run_domain_test(
    cfg: &Config,
    rs: &RuleSet,
    auto_proxy_servers: &[String],
    target: &str,
    app: Option<&str>,
    resolver: &dyn Resolver,
    connector: &dyn Connector,
    timeout: Duration,
) -> Result<DomainTestResult, String> {
    let (host, port) = parse_target(target)?;

    let mut tree = ProcessTree::default();
    let trimmed_app = app.map(str::trim).filter(|s| !s.is_empty());
    let pid = if let Some(app_name) = trimmed_app {
        tree.insert(ProcInfo {
            pid: 1,
            parent: 0,
            exe: PathBuf::from(app_name),
            start_time: 0,
        });
        1
    } else {
        0
    };
    let excluded = HashSet::new();

    let ip_lit: Option<IpAddr> = host.parse().ok();
    let mut resolved = Vec::new();
    let mut dns_error: Option<String> = None;
    let mut bootstrap_label: Option<&'static str> = None;

    let (route, info, ip_dependent, direct_addrs) = if let Some(ip) = ip_lit {
        resolved.push(ip);
        let (r, i) = decide_flow(rs, &tree, &excluded, pid, SocketAddr::new(ip, port), None);
        let direct = if r == Route::Direct {
            vec![SocketAddr::new(ip, port)]
        } else {
            vec![]
        };
        (r, i, false, direct)
    } else {
        let dns_route = if let Some(label) = bootstrap_direct(cfg, auto_proxy_servers, &host) {
            bootstrap_label = Some(label);
            Route::Direct
        } else {
            decide_dns_for_process(rs, &tree, &excluded, pid, &host).0
        };

        match &dns_route {
            Route::Block => {}
            Route::Direct => match resolver.resolve_direct(&host, port, timeout).await {
                Ok(ips) => resolved = ips,
                Err(e) => dns_error = Some(e),
            },
            Route::Proxy(id) => {
                match (
                    cfg.proxies.iter().find(|p| &p.id == id),
                    cfg.settings.dns.proxy_resolver.parse::<SocketAddr>(),
                ) {
                    (Some(profile), Ok(res_addr)) => {
                        match resolver
                            .resolve_via_proxy(profile, res_addr, &host, timeout)
                            .await
                        {
                            Ok(ips) => resolved = ips,
                            Err(e) => dns_error = Some(e),
                        }
                    }
                    (None, _) => dns_error = Some(format!("unknown proxy '{id}'")),
                    (_, Err(_)) => {
                        dns_error = Some(format!(
                            "invalid proxy resolver '{}'",
                            cfg.settings.dns.proxy_resolver
                        ))
                    }
                }
            }
        }

        let per_ip: Vec<(IpAddr, Route, MatchInfo)> = resolved
            .iter()
            .map(|&ip| {
                let (r, i) = decide_flow(
                    rs,
                    &tree,
                    &excluded,
                    pid,
                    SocketAddr::new(ip, port),
                    Some(&host),
                );
                (ip, r, i)
            })
            .collect();

        let (r, i) = if let Some((_, first_r, first_i)) = per_ip.first() {
            (first_r.clone(), first_i.clone())
        } else {
            decide_flow(
                rs,
                &tree,
                &excluded,
                pid,
                SocketAddr::new(PROBE_IP_A, port),
                Some(&host),
            )
        };

        let ip_dependent = per_ip.iter().any(|(ip, ir, ii)| {
            let baseline_ip = if *ip == PROBE_IP_A {
                PROBE_IP_B
            } else {
                PROBE_IP_A
            };
            let (br, bi) = decide_flow(
                rs,
                &tree,
                &excluded,
                pid,
                SocketAddr::new(baseline_ip, port),
                Some(&host),
            );
            br != *ir || bi.group_id != ii.group_id || bi.reason != ii.reason
        });

        let direct_addrs: Vec<SocketAddr> = per_ip
            .iter()
            .filter(|(_, ir, _)| *ir == Route::Direct)
            .map(|(ip, _, _)| SocketAddr::new(*ip, port))
            .collect();

        (r, i, ip_dependent, direct_addrs)
    };

    let group_name = info.group_id.as_ref().and_then(|gid| {
        cfg.groups
            .iter()
            .find(|g| &g.id == gid)
            .map(|g| g.name.clone())
    });

    let app_rule = if pid != 0 && info.group_id.is_none() && info.reason == MatchReason::Own {
        let exe = tree.get(pid).map(|p| p.exe.as_path());
        cfg.app_rules
            .iter()
            .find(|r| {
                r.enabled
                    && exe.is_some_and(|e| AppMatcher::parse(&r.app).is_ok_and(|m| m.matches(e)))
            })
            .map(|r| r.app.clone())
            .or_else(|| trimmed_app.map(str::to_string))
    } else {
        None
    };

    let mut reason = reason_text(&info.reason, &tree);
    if ip_dependent {
        reason.push_str(" (matched resolved IP)");
    }
    if let Some(label) = bootstrap_label {
        reason.push_str(&format!(" (DNS resolved directly: {label})"));
    }

    let (connect_ms, error) = match &route {
        Route::Block => (None, None),
        Route::Direct => {
            if resolved.is_empty() {
                (
                    None,
                    dns_error.or_else(|| Some("DNS resolution returned no addresses".into())),
                )
            } else if direct_addrs.is_empty() {
                (
                    None,
                    Some("no resolved IP decided Direct (refusing to connect directly)".into()),
                )
            } else {
                let t0 = Instant::now();
                match connector.connect_direct(&direct_addrs, timeout).await {
                    Ok(()) => (
                        Some(t0.elapsed().as_millis().min(u32::MAX as u128) as u32),
                        None,
                    ),
                    Err(e) => (None, Some(e)),
                }
            }
        }
        Route::Proxy(id) => {
            let Some(profile) = cfg.proxies.iter().find(|p| &p.id == id) else {
                return Ok(DomainTestResult {
                    host,
                    port,
                    route: route.clone(),
                    group_id: info.group_id,
                    group_name,
                    reason,
                    app_rule,
                    resolved,
                    connect_ms: None,
                    error: Some(format!("unknown proxy '{id}'")),
                });
            };
            let target = match ip_lit {
                Some(ip) => Target::Ip(SocketAddr::new(ip, port)),
                None => Target::Domain(host.clone(), port),
            };
            let t0 = Instant::now();
            match connector.connect_proxy(profile, &target, timeout).await {
                Ok(()) => (
                    Some(t0.elapsed().as_millis().min(u32::MAX as u128) as u32),
                    None,
                ),
                Err(e) => (None, Some(e)),
            }
        }
    };

    tracing::info!(
        "domain test: host={} port={} route={:?} ms={:?}",
        host,
        port,
        route,
        connect_ms
    );

    Ok(DomainTestResult {
        host,
        port,
        route,
        group_id: info.group_id,
        group_name,
        reason,
        app_rule,
        resolved,
        connect_ms,
        error,
    })
}
