use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use q2route_core::config::{Action, AppRule, Config, Group, ProxyKind, ProxyProfile, Rule};
use q2route_core::decide::Route;
use q2route_core::dns::parse_query;
use q2route_core::proxy::{decode_udp, encode_udp, Target};
use q2route_core::ruleset::RuleSet;
use q2route_service::domain_test::{
    run_domain_test, run_domain_test_with_deadline, Connector, RealConnector, RealResolver,
    Resolver,
};
use q2route_service::ipc_server::BoxFuture;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, UdpSocket};

fn test_config() -> Config {
    let mut cfg = Config::seed();
    cfg.proxies = vec![ProxyProfile {
        id: "v2ray".into(),
        name: "v2ray".into(),
        kind: ProxyKind::Socks5,
        host: "127.0.0.1".into(),
        port: 10808,
        username: None,
        password: None,
        password_enc: None,
        has_password: false,
        password_unreadable: false,
        clear_password: false,
    }];
    cfg.groups = vec![
        Group {
            id: "direct-grp".into(),
            name: "Direct Sites".into(),
            action: Action::Direct,
            enabled: true,
            catch_all: false,
            rules: vec![Rule {
                domains: vec!["*.ir".into(), "direct.example".into()],
                ..Rule::default()
            }],
        },
        Group {
            id: "proxy-grp".into(),
            name: "Proxied Sites".into(),
            action: Action::Proxy("v2ray".into()),
            enabled: true,
            catch_all: false,
            rules: vec![Rule {
                domains: vec!["proxied.example".into()],
                ..Rule::default()
            }],
        },
        Group {
            id: "ip-direct-grp".into(),
            name: "IP Direct".into(),
            action: Action::Direct,
            enabled: true,
            catch_all: false,
            rules: vec![Rule {
                ips: vec!["198.51.100.0/24".into()],
                ..Rule::default()
            }],
        },
        Group {
            id: "block-grp".into(),
            name: "Blocked Sites".into(),
            action: Action::Block,
            enabled: true,
            catch_all: false,
            rules: vec![Rule {
                domains: vec!["blocked.example".into()],
                ..Rule::default()
            }],
        },
        Group {
            id: "everything-else".into(),
            name: "Everything else".into(),
            action: Action::Proxy("v2ray".into()),
            enabled: true,
            catch_all: true,
            rules: vec![],
        },
    ];
    cfg.app_rules = vec![AppRule {
        app: "special.exe".into(),
        action: Action::Direct,
        enabled: true,
    }];
    cfg
}

#[derive(Default)]
struct SpyNet {
    direct_resolve_calls: AtomicUsize,
    proxy_resolve_calls: AtomicUsize,
    direct_connect_calls: AtomicUsize,
    proxy_connect_calls: AtomicUsize,
    direct_addrs: Mutex<Vec<SocketAddr>>,
    proxy_targets: Mutex<Vec<Target>>,
    direct_ips: Mutex<Vec<IpAddr>>,
    proxy_ips: Mutex<Vec<IpAddr>>,
    stall_connect: bool,
    fail_direct_connect: bool,
}

impl SpyNet {
    fn with_direct_ip(ip: IpAddr) -> Self {
        Self {
            direct_ips: Mutex::new(vec![ip]),
            proxy_ips: Mutex::new(vec!["93.184.216.34".parse().unwrap()]),
            ..Default::default()
        }
    }

    fn stalling() -> Self {
        Self {
            direct_ips: Mutex::new(vec!["93.184.216.34".parse().unwrap()]),
            proxy_ips: Mutex::new(vec!["93.184.216.34".parse().unwrap()]),
            stall_connect: true,
            ..Default::default()
        }
    }
}

impl Resolver for SpyNet {
    fn resolve_direct<'a>(
        &'a self,
        _host: &'a str,
        _port: u16,
        _timeout: Duration,
    ) -> BoxFuture<'a, Result<Vec<IpAddr>, String>> {
        Box::pin(async move {
            self.direct_resolve_calls.fetch_add(1, Ordering::SeqCst);
            Ok(self.direct_ips.lock().unwrap().clone())
        })
    }

    fn resolve_via_proxy<'a>(
        &'a self,
        _profile: &'a ProxyProfile,
        _resolver: SocketAddr,
        _host: &'a str,
        _timeout: Duration,
    ) -> BoxFuture<'a, Result<Vec<IpAddr>, String>> {
        Box::pin(async move {
            self.proxy_resolve_calls.fetch_add(1, Ordering::SeqCst);
            Ok(self.proxy_ips.lock().unwrap().clone())
        })
    }
}

impl Connector for SpyNet {
    fn connect_direct<'a>(
        &'a self,
        addrs: &'a [SocketAddr],
        timeout: Duration,
    ) -> BoxFuture<'a, Result<(), String>> {
        Box::pin(async move {
            self.direct_connect_calls.fetch_add(1, Ordering::SeqCst);
            self.direct_addrs.lock().unwrap().extend_from_slice(addrs);
            if self.stall_connect {
                tokio::time::sleep(timeout + Duration::from_millis(200)).await;
                return Err("connection timed out".into());
            }
            if self.fail_direct_connect {
                return Err("connection refused".into());
            }
            Ok(())
        })
    }

    fn connect_proxy<'a>(
        &'a self,
        _profile: &'a ProxyProfile,
        target: &'a Target,
        timeout: Duration,
    ) -> BoxFuture<'a, Result<(), String>> {
        Box::pin(async move {
            self.proxy_connect_calls.fetch_add(1, Ordering::SeqCst);
            self.proxy_targets.lock().unwrap().push(target.clone());
            if self.stall_connect {
                tokio::time::sleep(timeout + Duration::from_millis(200)).await;
                return Err("proxy handshake timed out".into());
            }
            Ok(())
        })
    }
}

#[tokio::test]
async fn decision_direct_proxy_catchall_app_ip_and_nomatch() {
    let cfg = test_config();
    let rs = RuleSet::compile(&cfg).unwrap();
    let timeout = Duration::from_secs(1);

    // 1. Direct group
    let spy = SpyNet::with_direct_ip("185.1.2.3".parse().unwrap());
    let res = run_domain_test(&cfg, &rs, &[], "shop.ir", None, &spy, &spy, timeout)
        .await
        .unwrap();
    assert_eq!(res.route, Route::Direct);
    assert_eq!(res.group_id.as_deref(), Some("direct-grp"));
    assert_eq!(res.group_name.as_deref(), Some("Direct Sites"));
    assert_eq!(res.reason, "own");
    assert_eq!(spy.direct_resolve_calls.load(Ordering::SeqCst), 1);
    assert_eq!(spy.proxy_resolve_calls.load(Ordering::SeqCst), 0);

    // 2. Proxy group
    let spy = SpyNet::with_direct_ip("185.1.2.3".parse().unwrap());
    let res = run_domain_test(&cfg, &rs, &[], "proxied.example", None, &spy, &spy, timeout)
        .await
        .unwrap();
    assert_eq!(res.route, Route::Proxy("v2ray".into()));
    assert_eq!(res.group_id.as_deref(), Some("proxy-grp"));
    assert_eq!(res.reason, "own");

    // 3. Catch-all
    let spy = SpyNet::with_direct_ip("185.1.2.3".parse().unwrap());
    let res = run_domain_test(&cfg, &rs, &[], "unknown.example", None, &spy, &spy, timeout)
        .await
        .unwrap();
    assert_eq!(res.route, Route::Proxy("v2ray".into()));
    assert_eq!(res.group_id.as_deref(), Some("everything-else"));
    assert_eq!(res.reason, "catch-all");

    // 4. App rule overrides groups (even for proxied.example)
    let spy = SpyNet::with_direct_ip("185.1.2.3".parse().unwrap());
    let res = run_domain_test(
        &cfg,
        &rs,
        &[],
        "proxied.example",
        Some("special.exe"),
        &spy,
        &spy,
        timeout,
    )
    .await
    .unwrap();
    assert_eq!(res.route, Route::Direct);
    assert_eq!(res.group_id, None);
    assert_eq!(res.app_rule.as_deref(), Some("special.exe"));
    assert_eq!(res.reason, "own");

    // 5. IP-dependent match (e.g. GeoIP / IP rule uses resolved IP)
    let spy = SpyNet::default();
    *spy.proxy_ips.lock().unwrap() = vec!["198.51.100.42".parse().unwrap()];
    let res = run_domain_test(&cfg, &rs, &[], "cdn.example", None, &spy, &spy, timeout)
        .await
        .unwrap();
    assert_eq!(res.route, Route::Direct);
    assert_eq!(res.group_id.as_deref(), Some("ip-direct-grp"));
    assert!(
        res.reason.contains("matched resolved IP"),
        "reason was: {}",
        res.reason
    );

    // 6. No catch-all fails closed to Block
    let mut no_catch = cfg.clone();
    no_catch.groups.retain(|g| !g.catch_all);
    let rs_no_catch = RuleSet::compile(&no_catch).unwrap();
    let spy = SpyNet::default();
    let res = run_domain_test(
        &no_catch,
        &rs_no_catch,
        &[],
        "unknown.example",
        None,
        &spy,
        &spy,
        timeout,
    )
    .await
    .unwrap();
    assert_eq!(res.route, Route::Block);
    assert_eq!(res.group_id, None);
    assert_eq!(res.reason, "no match");
    assert_eq!(spy.direct_resolve_calls.load(Ordering::SeqCst), 0);
    assert_eq!(spy.direct_connect_calls.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn leak_test_proxy_domain_never_touches_direct_dns_or_connect() {
    let cfg = test_config();
    let rs = RuleSet::compile(&cfg).unwrap();

    // Domain-rule Proxy group (`proxy-grp`)
    let spy = SpyNet::with_direct_ip("1.2.3.4".parse().unwrap());
    let res = run_domain_test(
        &cfg,
        &rs,
        &[],
        "https://Proxied.Example/path",
        None,
        &spy,
        &spy,
        Duration::from_secs(1),
    )
    .await
    .unwrap();
    assert_eq!(res.route, Route::Proxy("v2ray".into()));
    assert_eq!(res.group_id.as_deref(), Some("proxy-grp"));
    assert_eq!(spy.direct_resolve_calls.load(Ordering::SeqCst), 0);
    assert_eq!(spy.direct_connect_calls.load(Ordering::SeqCst), 0);
    assert_eq!(spy.proxy_resolve_calls.load(Ordering::SeqCst), 1);
    assert_eq!(spy.proxy_connect_calls.load(Ordering::SeqCst), 1);
    assert_eq!(
        *spy.proxy_targets.lock().unwrap(),
        vec![Target::Domain("proxied.example".into(), 443)]
    );

    // Catch-all Proxy group (`everything-else`)
    let spy_ca = SpyNet::with_direct_ip("1.2.3.4".parse().unwrap());
    let res_ca = run_domain_test(
        &cfg,
        &rs,
        &[],
        "https://Sub.Proxied.Example/path",
        None,
        &spy_ca,
        &spy_ca,
        Duration::from_secs(1),
    )
    .await
    .unwrap();
    assert_eq!(res_ca.route, Route::Proxy("v2ray".into()));
    assert_eq!(res_ca.group_id.as_deref(), Some("everything-else"));
    assert_eq!(spy_ca.direct_resolve_calls.load(Ordering::SeqCst), 0);
    assert_eq!(spy_ca.direct_connect_calls.load(Ordering::SeqCst), 0);
    assert_eq!(spy_ca.proxy_resolve_calls.load(Ordering::SeqCst), 1);
    assert_eq!(spy_ca.proxy_connect_calls.load(Ordering::SeqCst), 1);
    assert_eq!(
        *spy_ca.proxy_targets.lock().unwrap(),
        vec![Target::Domain("sub.proxied.example".into(), 443)]
    );
}

#[tokio::test]
async fn block_route_makes_no_network_calls() {
    let cfg = test_config();
    let rs = RuleSet::compile(&cfg).unwrap();
    let spy = SpyNet::default();

    let res = run_domain_test(
        &cfg,
        &rs,
        &[],
        "blocked.example",
        None,
        &spy,
        &spy,
        Duration::from_secs(1),
    )
    .await
    .unwrap();

    assert_eq!(res.route, Route::Block);
    assert_eq!(res.connect_ms, None);
    assert_eq!(res.error, None);
    assert_eq!(spy.direct_resolve_calls.load(Ordering::SeqCst), 0);
    assert_eq!(spy.proxy_resolve_calls.load(Ordering::SeqCst), 0);
    assert_eq!(spy.direct_connect_calls.load(Ordering::SeqCst), 0);
    assert_eq!(spy.proxy_connect_calls.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn connect_timeout_reports_error_quickly() {
    let cfg = test_config();
    let spy = SpyNet::stalling();

    let silent = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let silent_port = silent.local_addr().unwrap().port();
    let mut cfg_silent = cfg.clone();
    cfg_silent.proxies[0].port = silent_port;
    let rs_silent = RuleSet::compile(&cfg_silent).unwrap();

    let res = run_domain_test(
        &cfg_silent,
        &rs_silent,
        &[],
        "proxied.example",
        None,
        &spy,
        &RealConnector,
        Duration::from_millis(50),
    )
    .await
    .unwrap();
    assert!(res.connect_ms.is_none());
    assert!(
        res.error
            .as_deref()
            .is_some_and(|e| e.contains("timed out")),
        "expected timeout error, got {:?}",
        res.error
    );
}

#[tokio::test]
async fn direct_connect_filters_out_proxied_resolved_ips() {
    let cfg = test_config();
    let rs = RuleSet::compile(&cfg).unwrap();
    let direct_ip: IpAddr = "198.51.100.42".parse().unwrap();
    let proxied_ip: IpAddr = "93.184.216.34".parse().unwrap();

    let mut spy = SpyNet::default();
    *spy.proxy_ips.lock().unwrap() = vec![direct_ip, proxied_ip];
    spy.fail_direct_connect = true;

    let res = run_domain_test(
        &cfg,
        &rs,
        &[],
        "dual.example",
        None,
        &spy,
        &spy,
        Duration::from_secs(1),
    )
    .await
    .unwrap();

    assert_eq!(res.route, Route::Direct);
    assert_eq!(res.resolved, vec![direct_ip, proxied_ip]);
    assert_eq!(res.error.as_deref(), Some("connection refused"));
    assert_eq!(
        *spy.direct_addrs.lock().unwrap(),
        vec![SocketAddr::new(direct_ip, 443)],
        "connect_direct must never receive proxied IP"
    );
}

#[tokio::test]
async fn overall_deadline_returns_domain_test_error() {
    let cfg = test_config();
    let rs = RuleSet::compile(&cfg).unwrap();
    let spy = SpyNet::stalling();

    let res = run_domain_test_with_deadline(
        &cfg,
        &rs,
        &[],
        "direct.example",
        None,
        &spy,
        &spy,
        Duration::from_secs(5),
        Duration::from_millis(40),
    )
    .await
    .unwrap();

    assert!(res.connect_ms.is_none());
    assert!(
        res.error
            .as_deref()
            .is_some_and(|e| e.contains("timed out after")),
        "expected overall deadline error, got {:?}",
        res.error
    );
}

#[tokio::test]
async fn bootstrap_direct_is_noted_in_reason() {
    let cfg = test_config();
    let rs = RuleSet::compile(&cfg).unwrap();
    let spy = SpyNet::with_direct_ip("203.0.113.5".parse().unwrap());

    let res = run_domain_test(
        &cfg,
        &rs,
        &["vpn.example.com".into()],
        "vpn.example.com",
        None,
        &spy,
        &spy,
        Duration::from_secs(1),
    )
    .await
    .unwrap();

    assert!(
        res.reason.contains("DNS resolved directly: proxy server"),
        "expected bootstrap note in reason, got {:?}",
        res.reason
    );
    assert_eq!(spy.direct_resolve_calls.load(Ordering::SeqCst), 1);
    assert_eq!(spy.proxy_resolve_calls.load(Ordering::SeqCst), 0);
}

fn dns_a_reply(q: &[u8], ip: Ipv4Addr) -> Vec<u8> {
    let mut r = q.to_vec();
    r[2] = 0x81;
    r[3] = 0x80;
    r[6] = 0;
    r[7] = 1; // ANCOUNT = 1
              // Pointer to question name at offset 12 (0xc00c), TYPE=A, CLASS=IN, TTL=60, RDLEN=4, IP
    r.extend_from_slice(&[0xc0, 0x0c, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4]);
    r.extend_from_slice(&ip.octets());
    r
}

#[tokio::test]
async fn end_to_end_loopback_socks5_domain_test() {
    let tcp_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let proxy_port = tcp_listener.local_addr().unwrap().port();
    let udp_sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let udp_port = udp_sock.local_addr().unwrap().port();

    let seen_connect = Arc::new(Mutex::new(Vec::<(String, u16)>::new()));
    let seen_connect_srv = seen_connect.clone();

    let udp_task = tokio::spawn(async move {
        let mut buf = [0u8; 2048];
        let (n, peer) = udp_sock.recv_from(&mut buf).await.unwrap();
        let (_dst, query) = decode_udp(&buf[..n]).unwrap();
        let parsed = parse_query(query).unwrap();
        assert_eq!(parsed.name, "proxied.example");
        let reply = dns_a_reply(query, Ipv4Addr::new(93, 184, 216, 34));
        udp_sock
            .send_to(&encode_udp("1.1.1.1:53".parse().unwrap(), &reply), peer)
            .await
            .unwrap();
    });

    let tcp_task = tokio::spawn(async move {
        // Handle 2 connections: 1) UDP ASSOCIATE, 2) CONNECT
        for _ in 0..2 {
            let (mut s, _) = tcp_listener.accept().await.unwrap();
            let mut greet = [0u8; 3];
            s.read_exact(&mut greet).await.unwrap();
            s.write_all(&[5, 0]).await.unwrap();
            let mut hdr = [0u8; 4];
            s.read_exact(&mut hdr).await.unwrap();
            match hdr[1] {
                3 => {
                    // UDP ASSOCIATE
                    let mut rest = [0u8; 6];
                    s.read_exact(&mut rest).await.unwrap();
                    let p = udp_port.to_be_bytes();
                    s.write_all(&[5, 0, 0, 1, 127, 0, 0, 1, p[0], p[1]])
                        .await
                        .unwrap();
                    // Keep control connection alive briefly while UDP runs.
                    let _ = tokio::time::sleep(Duration::from_millis(100)).await;
                }
                1 => {
                    // CONNECT
                    assert_eq!(hdr[3], 3, "SOCKS5 CONNECT must use ATYP=domain");
                    let mut len = [0u8; 1];
                    s.read_exact(&mut len).await.unwrap();
                    let mut host = vec![0u8; len[0] as usize];
                    s.read_exact(&mut host).await.unwrap();
                    let mut port_b = [0u8; 2];
                    s.read_exact(&mut port_b).await.unwrap();
                    seen_connect_srv
                        .lock()
                        .unwrap()
                        .push((String::from_utf8(host).unwrap(), u16::from_be_bytes(port_b)));
                    s.write_all(&[5, 0, 0, 1, 127, 0, 0, 1, 0, 0])
                        .await
                        .unwrap();
                }
                cmd => panic!("unexpected SOCKS5 cmd {cmd}"),
            }
        }
    });

    let mut cfg = test_config();
    cfg.proxies[0].port = proxy_port;
    cfg.settings.dns.proxy_resolver = "1.1.1.1:53".into();
    let rs = RuleSet::compile(&cfg).unwrap();

    let res = run_domain_test(
        &cfg,
        &rs,
        &[],
        "proxied.example",
        None,
        &RealResolver,
        &RealConnector,
        Duration::from_secs(2),
    )
    .await
    .unwrap();

    assert_eq!(res.route, Route::Proxy("v2ray".into()));
    assert_eq!(
        res.resolved,
        vec![IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34))]
    );
    assert!(res.connect_ms.is_some());
    assert_eq!(res.error, None);
    assert_eq!(
        *seen_connect.lock().unwrap(),
        vec![("proxied.example".to_string(), 443)]
    );

    udp_task.await.unwrap();
    tcp_task.await.unwrap();
}
