//! Engine control-plane tests that need no admin rights: config mutations
//! through `Control::handle` (routing is never started here).

use std::path::PathBuf;

use q2route_core::config::{Action, Config};
use q2route_core::ipc::{Request, Response};
use q2route_service::engine::Engine;
use q2route_service::ipc_server::Control;

#[test]
fn snapshot_reports_backend_skipped_allowed_apps() {
    use q2route_service::kill_switch::{BlockSpec, FakeWfp, Permit, Wfp};
    use std::sync::Arc;
    struct Skipped(FakeWfp);
    impl Wfp for Skipped {
        fn install_blocks(&self, spec: &BlockSpec) -> q2route_service::engine::Result<()> {
            self.0.install_blocks(spec)
        }
        fn remove_all(&self) -> q2route_service::engine::Result<()> {
            self.0.remove_all()
        }
        fn open_permit(&self) -> q2route_service::engine::Result<Box<dyn Permit>> {
            self.0.open_permit()
        }
        fn skipped_apps(&self) -> Vec<String> {
            vec![r"C:\Missing\proxy.exe".into()]
        }
    }
    let dir = tempfile::tempdir().unwrap();
    let engine = Engine::with_wfp(
        dir.path().join("config.toml"),
        Arc::new(Skipped(FakeWfp::default())),
    )
    .unwrap();
    assert_eq!(
        engine.snapshot().kill_switch_skipped_apps,
        vec![r"C:\Missing\proxy.exe"]
    );
}

#[tokio::test]
async fn startup_install_failure_does_not_prevent_service() {
    use q2route_service::kill_switch::FakeWfp;
    use std::sync::Arc;

    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("config.toml");
    let mut cfg = Config::seed();
    cfg.settings.kill_switch = true;
    cfg.save(&path).unwrap();
    let fake = Arc::new(FakeWfp::default());
    fake.fail_next("startup replacement denied; existing blocks may remain");
    let engine = Engine::with_wfp(path.clone(), fake.clone())
        .expect("IPC recovery must remain available after startup installation fails");
    assert!(engine.snapshot().kill_switch_active);
    assert_eq!(engine.handle(Request::Start).await, Response::Ok);
    assert_eq!(fake.active_permits(), 1);
    assert!(!engine.snapshot().kill_switch_active);
    assert_eq!(engine.handle(Request::Stop).await, Response::Ok);
    assert!(engine.snapshot().kill_switch_active);
    assert_eq!(
        engine
            .handle(Request::SetKillSwitch {
                enabled: false,
                allow_lan: true,
                apps: vec![],
            })
            .await,
        Response::Ok
    );
    assert!(!engine.snapshot().kill_switch_active);
    assert!(!Config::load(&path).unwrap().settings.kill_switch);
    assert_eq!(fake.active_permits(), 0);
}

#[tokio::test]
async fn kill_switch_ipc_persists_and_reports_installed_blocks() {
    let path = temp_config("kill-switch");
    let engine = Engine::new(path.clone()).unwrap();
    assert!(!engine.snapshot().kill_switch_active);
    let request = || Request::SetKillSwitch {
        enabled: true,
        allow_lan: true,
        apps: vec![r"C:\Apps\proxy.exe".into()],
    };
    assert_eq!(engine.handle(request()).await, Response::Ok);
    assert_eq!(engine.handle(request()).await, Response::Ok);
    assert!(engine.snapshot().kill_switch_active);
    assert!(Config::load(&path).unwrap().settings.kill_switch);
    assert_eq!(engine.handle(Request::Start).await, Response::Ok);
    assert!(!engine.snapshot().kill_switch_active);
    assert_eq!(engine.handle(Request::Stop).await, Response::Ok);
    assert!(engine.snapshot().kill_switch_active);
    assert_eq!(
        engine
            .handle(Request::SetKillSwitch {
                enabled: false,
                allow_lan: true,
                apps: vec![],
            })
            .await,
        Response::Ok
    );
    assert!(!engine.snapshot().kill_switch_active);
}

#[tokio::test]
async fn kill_switch_failures_and_guard_lifetime_are_safe() {
    use q2route_service::kill_switch::FakeWfp;
    use std::sync::Arc;
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("config.toml");
    let fake = Arc::new(FakeWfp::default());
    let engine = Engine::with_wfp(path.clone(), fake.clone()).unwrap();
    let set = |enabled| Request::SetKillSwitch {
        enabled,
        allow_lan: false,
        apps: vec![],
    };
    fake.fail_next("install denied");
    assert!(matches!(engine.handle(set(true)).await, Response::Error(_)));
    assert!(!engine.snapshot().config.settings.kill_switch);
    assert!(!engine.snapshot().kill_switch_active);
    assert_eq!(engine.handle(set(true)).await, Response::Ok);
    fake.fail_next("permit denied");
    assert!(matches!(
        engine.handle(Request::Start).await,
        Response::Error(_)
    ));
    assert!(!engine.is_running());
    assert!(engine.snapshot().kill_switch_active);
    assert_eq!(fake.active_permits(), 0);
    for _ in 0..2 {
        assert_eq!(engine.handle(Request::Start).await, Response::Ok);
        assert_eq!(engine.handle(Request::Start).await, Response::Ok);
        assert_eq!(fake.active_permits(), 1);
        assert_eq!(engine.handle(Request::Stop).await, Response::Ok);
        assert_eq!(fake.active_permits(), 0);
    }
    fake.fail_next("remove denied");
    assert!(matches!(
        engine.handle(set(false)).await,
        Response::Error(_)
    ));
    assert!(engine.snapshot().kill_switch_active);
    assert!(Config::load(&path).unwrap().settings.kill_switch);
    // Failed persistence must roll native state back as well as memory.
    std::fs::remove_file(&path).unwrap();
    std::fs::create_dir(&path).unwrap();
    assert!(matches!(
        engine.handle(set(false)).await,
        Response::Error(_)
    ));
    assert!(engine.snapshot().config.settings.kill_switch);
    assert!(fake.installed().is_some());
    std::fs::remove_dir(&path).unwrap();
    assert_eq!(engine.handle(Request::Start).await, Response::Ok);
    drop(engine);
    assert_eq!(fake.active_permits(), 0);
    // Persistent blocks survive engine loss and are installed on startup.
    let mut cfg = Config::seed();
    cfg.settings.kill_switch = true;
    cfg.save(&path).unwrap();
    let restarted = Engine::with_wfp(path, fake.clone()).unwrap();
    assert!(restarted.snapshot().kill_switch_active);
}

#[tokio::test]
async fn policy_mutations_revoke_references_and_restore_running_permits() {
    use q2route_service::kill_switch::{BlockSpec, FakeWfp, Permit, Wfp};
    use std::sync::Arc;
    struct Strict(FakeWfp);
    impl Wfp for Strict {
        fn install_blocks(&self, spec: &BlockSpec) -> q2route_service::engine::Result<()> {
            self.0.install_blocks(spec)
        }
        fn remove_all(&self) -> q2route_service::engine::Result<()> {
            if self.0.active_permits() != 0 {
                return Err("objects in use".into());
            }
            self.0.remove_all()
        }
        fn open_permit(&self) -> q2route_service::engine::Result<Box<dyn Permit>> {
            if self.0.active_permits() != 0 {
                return Err("dynamic GUID already exists".into());
            }
            self.0.open_permit()
        }
    }
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("config.toml");
    let backend = Arc::new(Strict(FakeWfp::default()));
    let engine = Engine::with_wfp(path.clone(), backend.clone()).unwrap();
    let set = |enabled, allow_lan| Request::SetKillSwitch {
        enabled,
        allow_lan,
        apps: vec![],
    };
    assert_eq!(engine.handle(set(true, true)).await, Response::Ok);
    engine.start().await.unwrap();
    assert_eq!(backend.0.active_permits(), 1);
    assert_eq!(engine.handle(set(true, false)).await, Response::Ok);
    assert_eq!(backend.0.active_permits(), 1);
    backend.0.fail_next("replace denied");
    assert!(matches!(
        engine.handle(set(true, true)).await,
        Response::Error(_)
    ));
    assert_eq!(backend.0.active_permits(), 1);
    assert!(!engine.snapshot().config.settings.kill_switch_allow_lan);
    backend.0.fail_next("remove denied");
    assert!(matches!(
        engine.handle(set(false, false)).await,
        Response::Error(_)
    ));
    assert_eq!(backend.0.active_permits(), 1);
    std::fs::remove_file(&path).unwrap();
    std::fs::create_dir(&path).unwrap();
    assert!(matches!(
        engine.handle(set(false, false)).await,
        Response::Error(_)
    ));
    assert_eq!(backend.0.active_permits(), 1);
    assert!(backend.0.installed().is_some());
    std::fs::remove_dir(&path).unwrap();
    assert_eq!(engine.handle(set(false, false)).await, Response::Ok);
    assert_eq!(backend.0.active_permits(), 0);
    assert!(engine.is_running());
}

fn temp_config(test: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("q2route-engine-{}-{test}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    dir.join("config.toml")
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn set_app_rules_replaces_live_snapshot_and_persists() {
    use q2route_core::config::AppRule;
    let path = temp_config("app-rules-ipc");
    let engine = Engine::new(path.clone()).unwrap();
    let rules = vec![AppRule {
        app: r"C:\Apps\sample.exe".into(),
        action: Action::Block,
        enabled: true,
    }];
    assert_eq!(
        engine.handle(Request::SetAppRules(rules.clone())).await,
        Response::Ok
    );
    assert_eq!(engine.snapshot().config.app_rules, rules);
    assert_eq!(Config::load(&path).unwrap().app_rules, rules);
    assert!(
        !engine.is_running(),
        "capture must never start in this test"
    );
    let before = std::fs::read_to_string(&path).unwrap();
    let invalid = vec![AppRule {
        app: String::new(),
        ..rules[0].clone()
    }];
    assert!(matches!(
        engine.handle(Request::SetAppRules(invalid)).await,
        Response::Error(_)
    ));
    assert_eq!(engine.snapshot().config.app_rules, rules);
    assert_eq!(std::fs::read_to_string(&path).unwrap(), before);
    assert_eq!(
        engine.handle(Request::SetAppRules(vec![])).await,
        Response::Ok
    );
    assert!(engine.snapshot().config.app_rules.is_empty());
    assert!(Config::load(&path).unwrap().app_rules.is_empty());
    std::fs::remove_dir_all(path.parent().unwrap()).unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn mutations_persist_and_failures_change_nothing() {
    let path = temp_config("mutate");
    let engine = Engine::new(path.clone()).unwrap();
    assert!(path.exists(), "seed config saved");
    assert!(engine.last_running());

    let r = engine
        .handle(Request::SetGroupEnabled {
            group_id: "steam".into(),
            enabled: true,
        })
        .await;
    assert_eq!(r, Response::Ok);
    let saved = Config::load(&path).unwrap();
    assert!(
        saved
            .groups
            .iter()
            .find(|g| g.id == "steam")
            .unwrap()
            .enabled
    );

    // Unknown proxy: rejected, neither memory nor disk changes.
    let before = std::fs::read_to_string(&path).unwrap();
    let r = engine
        .handle(Request::SetGroupAction {
            group_id: "games".into(),
            action: Action::Proxy("nope".into()),
        })
        .await;
    assert!(matches!(r, Response::Error(_)), "{r:?}");
    let r = engine
        .handle(Request::DeleteProxy { id: "v2ray".into() })
        .await;
    assert!(
        matches!(r, Response::Error(_)),
        "referenced proxy cannot be deleted: {r:?}"
    );
    assert_eq!(std::fs::read_to_string(&path).unwrap(), before);
    match engine.handle(Request::GetState).await {
        Response::State(s) => {
            assert!(!s.running);
            assert_eq!(s.config, Config::load(&path).unwrap());
        }
        other => panic!("unexpected {other:?}"),
    }

    // A fresh engine (service restart) sees the toggle.
    let again = Engine::new(path.clone()).unwrap();
    assert!(
        again
            .snapshot()
            .config
            .groups
            .iter()
            .find(|g| g.id == "steam")
            .unwrap()
            .enabled
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn stop_when_stopped_persists_last_running() {
    let path = temp_config("stop");
    let engine = Engine::new(path.clone()).unwrap();
    assert_eq!(engine.handle(Request::Stop).await, Response::Ok);
    assert!(!Config::load(&path).unwrap().settings.last_running);
    assert!(!Engine::new(path).unwrap().last_running());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn test_unknown_proxy_is_an_error() {
    let engine = Engine::new(temp_config("test-proxy")).unwrap();
    let r = engine
        .handle(Request::TestProxy {
            id: "missing".into(),
        })
        .await;
    assert!(matches!(r, Response::Error(_)), "{r:?}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn set_proxy_ipv6_persists() {
    let path = temp_config("proxy-ipv6");
    let engine = Engine::new(path.clone()).unwrap();
    assert!(engine.snapshot().config.settings.proxy_ipv6, "default on");
    let r = engine
        .handle(Request::SetProxyIpv6 { enabled: false })
        .await;
    assert_eq!(r, Response::Ok);
    assert!(!Config::load(&path).unwrap().settings.proxy_ipv6);
    assert!(!engine.snapshot().config.settings.proxy_ipv6);
    let r = engine.handle(Request::SetProxyIpv6 { enabled: true }).await;
    assert_eq!(r, Response::Ok);
    assert!(Config::load(&path).unwrap().settings.proxy_ipv6);
}

fn key(group: &str) -> q2route_service::usage::UsageKey {
    q2route_service::usage::UsageKey {
        group: group.into(),
        app: "app.exe".into(),
        proxy: "v2ray".into(),
    }
}

async fn usage_report(engine: &Engine) -> q2route_core::ipc::UsageReport {
    match engine.handle(Request::GetUsage).await {
        Response::Usage(r) => r,
        other => panic!("unexpected {other:?}"),
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn usage_ipc_get_set_reset() {
    let path = temp_config("usage-ipc");
    let usage_path = path.with_file_name("usage.json");
    let engine = Engine::new(path.clone()).unwrap();
    let r = usage_report(&engine).await;
    assert!(!r.enabled && r.session.is_empty() && r.days.is_empty());
    // Off: nothing counted, nothing written.
    engine.usage().add(&key("g"), 5, 5);
    assert!(usage_report(&engine).await.session.is_empty());
    assert!(!usage_path.exists());

    let r = engine.handle(Request::SetDataUsage { enabled: true }).await;
    assert_eq!(r, Response::Ok);
    assert!(Config::load(&path).unwrap().settings.data_usage);
    engine.usage().add(&key("g"), 5, 7);
    let r = usage_report(&engine).await;
    assert!(r.enabled);
    assert_eq!((r.session[0].up, r.session[0].down), (5, 7));
    assert_eq!(r.days.len(), 1);

    engine.usage().save_if_dirty().unwrap();
    assert!(usage_path.exists());
    assert_eq!(engine.handle(Request::ResetUsage).await, Response::Ok);
    let r = usage_report(&engine).await;
    assert!(r.enabled && r.session.is_empty() && r.days.is_empty());
    assert!(!usage_path.exists());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn toggle_keeps_history() {
    let path = temp_config("usage-toggle");
    let usage_path = path.with_file_name("usage.json");
    let engine = Engine::new(path.clone()).unwrap();
    engine.handle(Request::SetDataUsage { enabled: true }).await;
    engine.usage().add(&key("g"), 10, 20);
    // Turning it off saves, keeps the history and the session, and stops counting.
    engine
        .handle(Request::SetDataUsage { enabled: false })
        .await;
    assert!(usage_path.exists(), "saved when turned off");
    engine.usage().add(&key("g"), 1000, 1000);
    let r = usage_report(&engine).await;
    assert!(!r.enabled);
    assert_eq!((r.session[0].up, r.session[0].down), (10, 20));
    assert_eq!((r.days[0].1[0].up, r.days[0].1[0].down), (10, 20));
    // Back on: continues from the same totals.
    engine.handle(Request::SetDataUsage { enabled: true }).await;
    engine.usage().add(&key("g"), 1, 2);
    let r = usage_report(&engine).await;
    assert_eq!((r.session[0].up, r.session[0].down), (11, 22));
    // A restart loads the history (session starts empty), even while off.
    engine
        .handle(Request::SetDataUsage { enabled: false })
        .await;
    let again = Engine::new(path).unwrap();
    let r = usage_report(&again).await;
    assert!(!r.enabled && r.session.is_empty());
    assert_eq!((r.days[0].1[0].up, r.days[0].1[0].down), (11, 22));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn get_log_answers() {
    let path = temp_config("get-log");
    let engine = Engine::new(path).unwrap();
    match engine.handle(Request::GetLog { after: u64::MAX }).await {
        Response::Log(v) => assert!(v.is_empty()),
        other => panic!("unexpected {other:?}"),
    }
}

fn dir_of(p: &std::path::Path) -> PathBuf {
    p.parent().unwrap().to_path_buf()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn import_replaces_config_and_keeps_backup() {
    let path = temp_config("import");
    let engine = Engine::new(path.clone()).unwrap();
    let old_text = std::fs::read_to_string(&path).unwrap();
    let mut new = Config::seed();
    new.groups
        .iter_mut()
        .find(|g| g.id == "steam")
        .unwrap()
        .enabled = true;
    new.settings.peek_timeout_ms = 777;
    assert_eq!(
        engine.handle(Request::ImportConfig(new.clone())).await,
        Response::Ok
    );
    assert_eq!(Config::load(&path).unwrap(), new);
    assert_eq!(engine.snapshot().config, new);
    let bak = dir_of(&path).join("config.toml.bak");
    assert_eq!(std::fs::read_to_string(bak).unwrap(), old_text);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn import_keeps_password_when_missing() {
    let path = temp_config("import-pw");
    let engine = Engine::new(path.clone()).unwrap();
    let mut cur = engine.snapshot().config;
    cur.proxies[0].password = Some("secret".into());
    assert_eq!(
        engine.handle(Request::ImportConfig(cur.clone())).await,
        Response::Ok
    );

    let mut imported = cur.clone();
    imported.proxies[0].password = None;
    imported.proxies[0].host = "10.0.0.9".into();
    assert_eq!(
        engine.handle(Request::ImportConfig(imported)).await,
        Response::Ok
    );
    let got = Config::load(&path).unwrap();
    assert_eq!(got.proxies[0].host, "10.0.0.9");
    assert_eq!(got.proxies[0].password.as_deref(), Some("secret"));

    // A new id has nothing to inherit; an explicit password wins.
    let mut imported = got.clone();
    imported.proxies[0].password = Some("other".into());
    assert_eq!(
        engine.handle(Request::ImportConfig(imported)).await,
        Response::Ok
    );
    assert_eq!(
        Config::load(&path).unwrap().proxies[0].password.as_deref(),
        Some("other")
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn import_invalid_changes_nothing() {
    let path = temp_config("import-bad");
    let engine = Engine::new(path.clone()).unwrap();
    let before = std::fs::read_to_string(&path).unwrap();
    let mut bad = Config::seed();
    bad.default_proxy = "nope".into();
    let r = engine.handle(Request::ImportConfig(bad)).await;
    assert!(matches!(r, Response::Error(_)), "{r:?}");
    assert_eq!(std::fs::read_to_string(&path).unwrap(), before);
    assert!(!dir_of(&path).join("config.toml.bak").exists());
    assert_eq!(engine.snapshot().config, Config::load(&path).unwrap());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn update_geo_when_stopped_does_not_start() {
    let path = temp_config("geo");
    let engine = Engine::new(path.clone()).unwrap();
    std::fs::write(dir_of(&path).join("geosite.dat"), b"xx").unwrap();
    match engine.handle(Request::GetGeoStatus).await {
        Response::Geo(g) => {
            // A proxy program running on this machine may have supplied geoip.
            assert!(g.geosite.is_some());
        }
        other => panic!("unexpected {other:?}"),
    }
    match engine.handle(Request::UpdateGeo).await {
        Response::Geo(g) => assert!(g.geosite.is_some()),
        other => panic!("unexpected {other:?}"),
    }
    assert!(!engine.is_running());
}
