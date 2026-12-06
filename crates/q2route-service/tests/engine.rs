//! Engine control-plane tests that need no admin rights: config mutations
//! through `Control::handle` (routing is never started here).

use std::path::PathBuf;

use q2route_core::config::{Action, Config, SecretCodec};
use q2route_core::ipc::{Request, Response};
use q2route_service::engine::Engine;
use q2route_service::ipc_server::Control;
use std::sync::Arc;

#[tokio::test]
async fn export_reports_unreadable_passwords_from_exported_config() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("config.toml");
    let mut cfg = Config::seed();
    cfg.proxies[0].password_enc = Some("fake:unreadable".into());
    cfg.save_with(&path, &FakeCodec).unwrap();
    let engine = test_engine(path).unwrap();
    let response = engine
        .handle(Request::ExportConfig {
            include_passwords: true,
        })
        .await;
    let Response::ConfigExport {
        text,
        unreadable_passwords,
    } = response
    else {
        panic!("expected export omission metadata");
    };
    assert_eq!(unreadable_passwords, 1);
    assert!(!text.contains("fake:unreadable"));
    assert!(Config::parse(&text).unwrap().proxies[0].password.is_none());
}

struct FakeCodec;
impl q2route_core::config::SecretCodec for FakeCodec {
    fn seal(&self, plain: &str) -> Result<String, String> {
        Ok(format!("fake:{}", plain.chars().rev().collect::<String>()))
    }
    fn open(&self, sealed: &str) -> Result<String, String> {
        if sealed == "fake:unreadable" {
            return Err("unavailable test key".into());
        }
        sealed
            .strip_prefix("fake:")
            .map(|s| s.chars().rev().collect())
            .ok_or_else(|| "unreadable test blob".into())
    }
    fn validate_sealed(&self, sealed: &str) -> bool {
        sealed.starts_with("fake:")
    }
}

fn test_engine(path: PathBuf) -> q2route_service::engine::Result<Engine> {
    Engine::with_codec(path, Arc::new(FakeCodec))
}

fn with_wfp(
    path: PathBuf,
    wfp: Arc<dyn q2route_service::kill_switch::Wfp>,
) -> q2route_service::engine::Result<Engine> {
    Engine::with_wfp_and_codec(path, wfp, Arc::new(FakeCodec))
}

fn stored(path: &std::path::Path) -> Config {
    Config::load_with(path, &FakeCodec).unwrap()
}

#[tokio::test]
async fn secret_snapshot_upsert_and_explicit_export() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("config.toml");
    let engine = test_engine(path.clone()).unwrap();
    let mut proxy = engine.snapshot().config.proxies[0].clone();
    proxy.password = Some("hunter2-m19-fake".into());
    assert_eq!(
        engine.handle(Request::UpsertProxy(proxy)).await,
        Response::Ok
    );
    let disk = std::fs::read_to_string(&path).unwrap();
    assert!(!disk.contains("hunter2-m19-fake"));
    assert!(disk.contains("password_enc"));
    let snapshot = engine.snapshot();
    let wire = serde_json::to_string(&snapshot).unwrap();
    assert!(!wire.contains("hunter2-m19-fake"));
    assert!(!wire.contains("fake:ekaf-91m-2retnuh"));
    assert!(snapshot.config.proxies[0].has_password);
    assert!(snapshot.config.proxies[0].password_enc.is_none());
    let mut edited = snapshot.config.proxies[0].clone();
    edited.name = "Edited fake proxy".into();
    assert_eq!(
        engine.handle(Request::UpsertProxy(edited.clone())).await,
        Response::Ok
    );
    assert_eq!(
        stored(&path).proxies[0].password.as_deref(),
        Some("hunter2-m19-fake")
    );
    for include_passwords in [false, true] {
        let Response::ConfigText(text) = engine
            .handle(Request::ExportConfig { include_passwords })
            .await
        else {
            panic!("expected exported config text");
        };
        assert_eq!(text.contains("hunter2-m19-fake"), include_passwords);
        assert!(!text.contains("password_enc"));
        if !include_passwords {
            assert!(!text.contains("password ="));
        }
    }
    edited.clear_password = true;
    assert_eq!(
        engine.handle(Request::UpsertProxy(edited)).await,
        Response::Ok
    );
    assert!(stored(&path).proxies[0].password.is_none());
    assert!(!engine.snapshot().config.proxies[0].has_password);
    let mut replacement = engine.snapshot().config.proxies[0].clone();
    replacement.password = Some("hunter2-replacement-fake".into());
    assert_eq!(
        engine.handle(Request::UpsertProxy(replacement)).await,
        Response::Ok
    );
    assert_eq!(
        stored(&path).proxies[0].password.as_deref(),
        Some("hunter2-replacement-fake")
    );
}

#[tokio::test]
async fn upsert_rejects_client_ciphertext_without_changing_disk_or_snapshot() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("config.toml");
    let engine = test_engine(path.clone()).unwrap();
    let before = engine.snapshot().config;
    let disk = std::fs::read(&path).unwrap();
    for existing in [true, false] {
        for clear in [true, false] {
            let mut proxy = before.proxies[0].clone();
            if !existing {
                proxy.id = "client-injected".into();
            }
            proxy.password_enc = Some(FakeCodec.seal("client-secret").unwrap());
            proxy.clear_password = clear;
            assert!(matches!(
                engine.handle(Request::UpsertProxy(proxy)).await,
                Response::Error(_)
            ));
            assert_eq!(engine.snapshot().config, before);
            assert_eq!(std::fs::read(&path).unwrap(), disk);
        }
    }
}

#[tokio::test]
async fn new_proxy_runtime_flags_are_derived_not_client_supplied() {
    let dir = tempfile::tempdir().unwrap();
    let engine = test_engine(dir.path().join("config.toml")).unwrap();
    let mut proxy = engine.snapshot().config.proxies[0].clone();
    proxy.id = "new-proxy".into();
    proxy.has_password = true;
    proxy.password_unreadable = true;
    assert_eq!(
        engine.handle(Request::UpsertProxy(proxy)).await,
        Response::Ok
    );
    let snapshot = engine.snapshot();
    let proxy = snapshot
        .config
        .proxies
        .iter()
        .find(|p| p.id == "new-proxy")
        .unwrap();
    assert!(!proxy.has_password);
    assert!(!proxy.password_unreadable);
}

#[derive(Clone, Default)]
struct StartupLogs(Arc<std::sync::Mutex<Vec<u8>>>);

impl std::io::Write for StartupLogs {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(bytes);
        Ok(bytes.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

impl StartupLogs {
    fn subscribe(&self) -> tracing::subscriber::DefaultGuard {
        let writer = self.clone();
        tracing::subscriber::set_default(
            tracing_subscriber::fmt()
                .without_time()
                .with_ansi(false)
                .with_max_level(tracing::Level::WARN)
                .with_writer(move || writer.clone())
                .finish(),
        )
    }

    fn assert_warning(&self, operation: &str, secrets: &[&str]) {
        let logs = String::from_utf8(self.0.lock().unwrap().clone()).unwrap();
        assert!(logs.contains("WARN"), "missing WARN: {logs}");
        assert!(logs.contains(operation), "missing operation: {logs}");
        for secret in secrets {
            assert!(!logs.contains(secret), "warning must not disclose secrets");
        }
    }
}

struct FailingSealCodec;
impl SecretCodec for FailingSealCodec {
    fn seal(&self, _: &str) -> Result<String, String> {
        Err("transient seal failure with fake-sensitive-detail".into())
    }
    fn open(&self, sealed: &str) -> Result<String, String> {
        FakeCodec.open(sealed)
    }
    fn validate_sealed(&self, sealed: &str) -> bool {
        FakeCodec.validate_sealed(sealed)
    }
}

#[test]
fn startup_primary_migration_failure_keeps_loaded_config_and_warns() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("config.toml");
    let mut cfg = Config::seed();
    cfg.proxies[0].password = Some("primary-migration-fake-secret".into());
    let plain = cfg.to_string().unwrap();
    std::fs::write(&path, &plain).unwrap();
    let logs = StartupLogs::default();
    let _subscriber = logs.subscribe();
    let engine = Engine::with_codec(path.clone(), Arc::new(FailingSealCodec))
        .expect("a loaded primary must survive migration failure");
    assert!(engine.snapshot().config.proxies[0].has_password);
    assert_eq!(std::fs::read_to_string(&path).unwrap(), plain);
    logs.assert_warning(
        "primary migration",
        &["primary-migration-fake-secret", "fake-sensitive-detail"],
    );
    drop(engine);
    test_engine(path.clone()).expect("next startup retries migration");
    assert!(!std::fs::read_to_string(path)
        .unwrap()
        .contains("primary-migration-fake-secret"));
}

#[test]
fn startup_old_seed_migration_save_failure_keeps_loaded_config_and_warns() {
    use std::os::windows::fs::OpenOptionsExt;
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("config.toml");
    let mut cfg = Config::seed();
    cfg.seed_version = 0;
    let plain = cfg.to_string().unwrap();
    std::fs::write(&path, &plain).unwrap();
    let locked = std::fs::OpenOptions::new()
        .read(true)
        .share_mode(1)
        .open(&path)
        .unwrap();
    let logs = StartupLogs::default();
    let _subscriber = logs.subscribe();
    let engine = test_engine(path.clone()).expect("old seed save failure must not block startup");
    assert_eq!(
        engine.snapshot().config.seed_version,
        Config::seed().seed_version
    );
    assert_eq!(std::fs::read_to_string(&path).unwrap(), plain);
    logs.assert_warning("primary migration", &[]);
    drop(locked);
    test_engine(path.clone()).expect("next startup retries seed migration");
    assert_eq!(stored(&path).seed_version, Config::seed().seed_version);
}

#[test]
fn startup_transient_backup_sealing_failure_preserves_backup_and_warns() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("config.toml");
    let backup = dir.path().join("config.toml.bak");
    let mut cfg = Config::seed();
    cfg.save_with(&path, &FakeCodec).unwrap();
    cfg.proxies[0].password = Some("backup-migration-fake-secret".into());
    let plain = cfg.to_string().unwrap();
    std::fs::write(&backup, &plain).unwrap();
    let logs = StartupLogs::default();
    let _subscriber = logs.subscribe();
    let engine = Engine::with_codec(path.clone(), Arc::new(FailingSealCodec))
        .expect("backup seal failure must not block startup");
    assert!(!engine.snapshot().config.proxies[0].has_password);
    assert_eq!(std::fs::read_to_string(&backup).unwrap(), plain);
    logs.assert_warning(
        "backup migration",
        &["backup-migration-fake-secret", "fake-sensitive-detail"],
    );
    drop(engine);
    test_engine(path).expect("next startup retries backup migration");
    assert!(!std::fs::read_to_string(backup)
        .unwrap()
        .contains("backup-migration-fake-secret"));
}

#[test]
fn startup_backup_read_failure_preserves_backup_and_warns() {
    use std::os::windows::fs::OpenOptionsExt;
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("config.toml");
    let backup = dir.path().join("config.toml.bak");
    Config::seed().save_with(&path, &FakeCodec).unwrap();
    let plain = "password = 'unreadable-backup-fake-secret'\ninvalid = [";
    std::fs::write(&backup, plain).unwrap();
    let locked = std::fs::OpenOptions::new()
        .read(true)
        .share_mode(0)
        .open(&backup)
        .unwrap();
    let logs = StartupLogs::default();
    let _subscriber = logs.subscribe();
    test_engine(path).expect("backup I/O failure must not block startup");
    assert!(backup.exists());
    logs.assert_warning("backup load", &["unreadable-backup-fake-secret"]);
    drop(locked);
    assert_eq!(std::fs::read_to_string(backup).unwrap(), plain);
}

#[test]
fn startup_removes_leftover_save_temps_without_changing_configs() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("config.toml");
    let backup = dir.path().join("config.toml.bak");
    Config::seed().save_with(&path, &FakeCodec).unwrap();
    std::fs::copy(&path, &backup).unwrap();
    let primary_before = std::fs::read(&path).unwrap();
    let backup_before = std::fs::read(&backup).unwrap();
    let temps = [
        dir.path().join("config.toml.tmp"),
        dir.path().join("config.toml.bak.tmp"),
    ];
    for temp in &temps {
        std::fs::write(temp, "password = 'leftover-fake-secret'").unwrap();
    }
    test_engine(path.clone()).unwrap();
    for temp in &temps {
        assert!(!temp.exists(), "leftover plaintext temp must be removed");
    }
    assert_eq!(std::fs::read(path).unwrap(), primary_before);
    assert_eq!(std::fs::read(backup).unwrap(), backup_before);
}

#[test]
fn startup_temp_removal_failure_warns_and_continues() {
    use std::os::windows::fs::OpenOptionsExt;
    for suffix in ["config.toml.tmp", "config.toml.bak.tmp"] {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("config.toml");
        Config::seed().save_with(&path, &FakeCodec).unwrap();
        let temp = dir.path().join(suffix);
        std::fs::write(&temp, "password = 'locked-temp-fake-secret'").unwrap();
        let locked = std::fs::OpenOptions::new()
            .read(true)
            .share_mode(1)
            .open(&temp)
            .unwrap();
        let logs = StartupLogs::default();
        let _subscriber = logs.subscribe();
        test_engine(path.clone()).expect("temp cleanup failure must not block startup");
        assert!(temp.exists());
        logs.assert_warning("temp cleanup", &["locked-temp-fake-secret"]);
        drop(locked);
        test_engine(path).expect("next startup retries temp cleanup");
        assert!(!temp.exists());
    }
}

#[test]
fn startup_discards_invalid_legacy_backup_and_keeps_primary() {
    for malformed in [true, false] {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("config.toml");
        let backup = dir.path().join("config.toml.bak");
        let mut cfg = Config::seed();
        cfg.save_with(&path, &FakeCodec).unwrap();
        cfg.proxies[0].password = Some("legacy-backup-plaintext".into());
        let mut text = cfg.to_string().unwrap();
        if malformed {
            text.push_str("\ninvalid = [\n");
        } else {
            cfg.proxies.push(cfg.proxies[0].clone());
            text = cfg.to_string().unwrap();
        }
        std::fs::write(&backup, text).unwrap();
        let primary = std::fs::read(&path).unwrap();
        let engine = test_engine(path.clone()).expect("invalid backup must not block startup");
        assert!(!engine.snapshot().config.proxies[0].has_password);
        assert_eq!(std::fs::read(&path).unwrap(), primary);
        assert!(!backup.exists(), "invalid backup must not retain plaintext");
    }
}

#[test]
fn startup_surfaces_backup_removal_failure() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("config.toml");
    Config::seed().save_with(&path, &FakeCodec).unwrap();
    let backup = dir.path().join("config.toml.bak");
    std::fs::write(&backup, "password = \"legacy-plaintext\"\ninvalid = [").unwrap();
    // Deny delete sharing while allowing the service to read the malformed
    // backup, so the error is specifically removal failure, not read failure.
    use std::os::windows::fs::OpenOptionsExt;
    let _locked = std::fs::OpenOptions::new()
        .read(true)
        .share_mode(1) // FILE_SHARE_READ, deliberately no FILE_SHARE_DELETE.
        .open(&backup)
        .unwrap();
    let logs = StartupLogs::default();
    let _subscriber = logs.subscribe();
    let engine = test_engine(path).expect("backup removal failure must not block startup");
    assert!(!engine.snapshot().config.proxies[0].has_password);
    assert!(backup.exists());
    logs.assert_warning("backup removal", &["legacy-plaintext"]);
}

#[tokio::test]
async fn invalid_encrypted_import_is_not_persisted() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("config.toml");
    let engine = test_engine(path.clone()).unwrap();
    let before = engine.snapshot().config;
    let disk = std::fs::read(&path).unwrap();
    for invalid in [
        "arbitrary plaintext",
        "dpapi:unreadable-fake",
        "dpapi:Zg==",
        "",
    ] {
        let mut imported = before.clone();
        imported.proxies[0].password_enc = Some(invalid.into());
        assert!(matches!(
            engine.handle(Request::ImportConfig(imported)).await,
            Response::Error(_)
        ));
        assert_eq!(engine.snapshot().config, before);
        assert_eq!(std::fs::read(&path).unwrap(), disk);
        assert!(!dir.path().join("config.toml.bak").exists());
    }
}

#[test]
fn startup_migrates_plaintext_and_existing_backup() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("config.toml");
    let backup = dir.path().join("config.toml.bak");
    let mut cfg = Config::seed();
    cfg.proxies[0].password = Some("hunter2-migration-fake".into());
    let plain = cfg.to_string().unwrap();
    std::fs::write(&path, &plain).unwrap();
    std::fs::write(&backup, &plain).unwrap();
    let engine = test_engine(path.clone()).unwrap();
    assert!(engine.snapshot().config.proxies[0].has_password);
    for file in [&path, &backup] {
        let text = std::fs::read_to_string(file).unwrap();
        assert!(!text.contains("hunter2-migration-fake"));
        assert!(!text.contains("password ="));
        assert!(text.contains("password_enc"));
        assert_eq!(
            stored(file).proxies[0].password.as_deref(),
            Some("hunter2-migration-fake")
        );
    }
}

#[tokio::test]
async fn imported_unreadable_blob_is_not_replaced_by_old_password() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("config.toml");
    let engine = test_engine(path.clone()).unwrap();
    let mut cfg = Config::seed();
    cfg.proxies[0].password = Some("hunter2-old-fake".into());
    assert_eq!(
        engine.handle(Request::ImportConfig(cfg.clone())).await,
        Response::Ok
    );
    cfg.proxies[0].password = None;
    cfg.proxies[0].password_enc = Some("fake:unreadable".into());
    assert_eq!(
        engine.handle(Request::ImportConfig(cfg)).await,
        Response::Ok
    );
    let loaded = stored(&path);
    assert!(loaded.proxies[0].password.is_none());
    assert!(loaded.proxies[0].password_unreadable);
    assert_eq!(
        loaded.proxies[0].password_enc.as_deref(),
        Some("fake:unreadable")
    );
    let mut edit = engine.snapshot().config.proxies[0].clone();
    edit.name = "Unreadable fake proxy".into();
    assert_eq!(
        engine.handle(Request::UpsertProxy(edit)).await,
        Response::Ok
    );
    assert_eq!(
        stored(&path).proxies[0].password_enc.as_deref(),
        Some("fake:unreadable")
    );
    let backup = dir.path().join("config.toml.bak");
    let backup_text = std::fs::read_to_string(&backup).unwrap();
    assert!(!backup_text.contains("hunter2-old-fake"));
    assert!(!backup_text.contains("password ="));
    assert_eq!(
        stored(&backup).proxies[0].password.as_deref(),
        Some("hunter2-old-fake")
    );
    let mut imported = engine.snapshot().config;
    imported.proxies[0].clear_password = true;
    assert_eq!(
        engine.handle(Request::ImportConfig(imported)).await,
        Response::Ok
    );
    let loaded = stored(&path);
    assert!(loaded.proxies[0].password_enc.is_none());
    assert!(!loaded.proxies[0].has_password);
}

#[tokio::test]
async fn imported_readable_blob_is_opened_and_reload_migrates_plaintext() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("config.toml");
    let engine = test_engine(path.clone()).unwrap();
    let mut imported = Config::seed();
    imported.proxies[0].password_enc = Some(FakeCodec.seal("hunter2-import-fake").unwrap());
    assert_eq!(
        engine.handle(Request::ImportConfig(imported)).await,
        Response::Ok
    );
    let Response::ConfigText(text) = engine
        .handle(Request::ExportConfig {
            include_passwords: true,
        })
        .await
    else {
        panic!("expected explicit plaintext backup");
    };
    assert!(text.contains("hunter2-import-fake"));
    let mut plain = Config::seed();
    plain.proxies[0].password = Some("hunter2-reload-fake".into());
    std::fs::write(&path, plain.to_string().unwrap()).unwrap();
    assert_eq!(engine.handle(Request::Start).await, Response::Ok);
    let disk = std::fs::read_to_string(&path).unwrap();
    assert!(!disk.contains("hunter2-reload-fake"));
    assert!(disk.contains("password_enc"));
    assert_eq!(
        stored(&path).proxies[0].password.as_deref(),
        Some("hunter2-reload-fake")
    );
    assert_eq!(engine.handle(Request::Stop).await, Response::Ok);
}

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
    let engine = with_wfp(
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
    let engine = with_wfp(path.clone(), fake.clone())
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
    assert!(!stored(&path).settings.kill_switch);
    assert_eq!(fake.active_permits(), 0);
}

#[tokio::test]
async fn kill_switch_ipc_persists_and_reports_installed_blocks() {
    let path = temp_config("kill-switch");
    let engine = test_engine(path.clone()).unwrap();
    assert!(!engine.snapshot().kill_switch_active);
    let request = || Request::SetKillSwitch {
        enabled: true,
        allow_lan: true,
        apps: vec![r"C:\Apps\proxy.exe".into()],
    };
    assert_eq!(engine.handle(request()).await, Response::Ok);
    assert_eq!(engine.handle(request()).await, Response::Ok);
    assert!(engine.snapshot().kill_switch_active);
    assert!(stored(&path).settings.kill_switch);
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
    let engine = with_wfp(path.clone(), fake.clone()).unwrap();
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
    assert!(stored(&path).settings.kill_switch);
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
    let restarted = with_wfp(path, fake.clone()).unwrap();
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
    let engine = with_wfp(path.clone(), backend.clone()).unwrap();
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
    let engine = test_engine(path.clone()).unwrap();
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
    assert_eq!(stored(&path).app_rules, rules);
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
    assert!(stored(&path).app_rules.is_empty());
    std::fs::remove_dir_all(path.parent().unwrap()).unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn mutations_persist_and_failures_change_nothing() {
    let path = temp_config("mutate");
    let engine = test_engine(path.clone()).unwrap();
    assert!(path.exists(), "seed config saved");
    assert!(engine.last_running());

    let r = engine
        .handle(Request::SetGroupEnabled {
            group_id: "steam".into(),
            enabled: true,
        })
        .await;
    assert_eq!(r, Response::Ok);
    let saved = stored(&path);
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
            assert_eq!(s.config, stored(&path));
        }
        other => panic!("unexpected {other:?}"),
    }

    // A fresh engine (service restart) sees the toggle.
    let again = test_engine(path.clone()).unwrap();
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
    let engine = test_engine(path.clone()).unwrap();
    assert_eq!(engine.handle(Request::Stop).await, Response::Ok);
    assert!(!stored(&path).settings.last_running);
    assert!(!test_engine(path).unwrap().last_running());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn test_unknown_proxy_is_an_error() {
    let engine = test_engine(temp_config("test-proxy")).unwrap();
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
    let engine = test_engine(path.clone()).unwrap();
    assert!(engine.snapshot().config.settings.proxy_ipv6, "default on");
    let r = engine
        .handle(Request::SetProxyIpv6 { enabled: false })
        .await;
    assert_eq!(r, Response::Ok);
    assert!(!stored(&path).settings.proxy_ipv6);
    assert!(!engine.snapshot().config.settings.proxy_ipv6);
    let r = engine.handle(Request::SetProxyIpv6 { enabled: true }).await;
    assert_eq!(r, Response::Ok);
    assert!(stored(&path).settings.proxy_ipv6);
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
    let engine = test_engine(path.clone()).unwrap();
    let r = usage_report(&engine).await;
    assert!(!r.enabled && r.session.is_empty() && r.days.is_empty());
    // Off: nothing counted, nothing written.
    engine.usage().add(&key("g"), 5, 5);
    assert!(usage_report(&engine).await.session.is_empty());
    assert!(!usage_path.exists());

    let r = engine.handle(Request::SetDataUsage { enabled: true }).await;
    assert_eq!(r, Response::Ok);
    assert!(stored(&path).settings.data_usage);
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
    let engine = test_engine(path.clone()).unwrap();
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
    let again = test_engine(path).unwrap();
    let r = usage_report(&again).await;
    assert!(!r.enabled && r.session.is_empty());
    assert_eq!((r.days[0].1[0].up, r.days[0].1[0].down), (11, 22));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn get_log_answers() {
    let path = temp_config("get-log");
    let engine = test_engine(path).unwrap();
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
    let engine = test_engine(path.clone()).unwrap();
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
    assert_eq!(stored(&path), new);
    assert_eq!(engine.snapshot().config, new);
    let bak = dir_of(&path).join("config.toml.bak");
    assert_eq!(std::fs::read_to_string(bak).unwrap(), old_text);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn import_keeps_password_when_missing() {
    let path = temp_config("import-pw");
    let engine = test_engine(path.clone()).unwrap();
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
    let got = stored(&path);
    assert_eq!(got.proxies[0].host, "10.0.0.9");
    assert_eq!(got.proxies[0].password.as_deref(), Some("secret"));

    // A new id has nothing to inherit; an explicit password wins.
    let mut imported = got.clone();
    imported.proxies[0].password = Some("other".into());
    assert_eq!(
        engine.handle(Request::ImportConfig(imported)).await,
        Response::Ok
    );
    assert_eq!(stored(&path).proxies[0].password.as_deref(), Some("other"));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn import_invalid_changes_nothing() {
    let path = temp_config("import-bad");
    let engine = test_engine(path.clone()).unwrap();
    let before = std::fs::read_to_string(&path).unwrap();
    let mut bad = Config::seed();
    bad.default_proxy = "nope".into();
    let r = engine.handle(Request::ImportConfig(bad)).await;
    assert!(matches!(r, Response::Error(_)), "{r:?}");
    assert_eq!(std::fs::read_to_string(&path).unwrap(), before);
    assert!(!dir_of(&path).join("config.toml.bak").exists());
    assert_eq!(engine.snapshot().config, stored(&path));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn update_geo_when_stopped_does_not_start() {
    let path = temp_config("geo");
    let engine = test_engine(path.clone()).unwrap();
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
