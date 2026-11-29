use q2route_core::config::{Config, SecretCodec};
use q2route_core::ipc::StateSnapshot;
use std::collections::HashMap;

struct Refuse;
impl SecretCodec for Refuse {
    fn seal(&self, _: &str) -> Result<String, String> {
        Err("hunter2 codec diagnostic".into())
    }
    fn open(&self, _: &str) -> Result<String, String> {
        Err("hunter2 codec diagnostic".into())
    }
}

#[test]
fn parse_error_display_never_includes_secret_source_or_values() {
    for text in [
        "password = \"hunter2\" unexpected",
        "version = \"hunter2\"",
        "[hunter2\n",
    ] {
        let error = Config::parse(text).unwrap_err();
        let display = error.to_string();
        assert!(display.contains("parse error"));
        assert!(
            !display.contains("hunter2"),
            "parse diagnostic leaked a secret"
        );
        assert!(!display.contains(text), "parse diagnostic echoed its input");
    }
}

#[test]
fn invalid_opaque_secret_does_not_touch_destination_or_create_directories() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("test.toml");
    let mut config = Config::seed();
    config.save(&path).unwrap();
    let before = std::fs::read(&path).unwrap();
    for blob in ["hunter2", "dpapi:hunter2", "", "fake:hunter2"] {
        config.proxies[0].password_enc = Some(blob.into());
        let error = config.save_with(&path, &Refuse).unwrap_err();
        assert!(!error.to_string().contains("hunter2"));
        assert_eq!(std::fs::read(&path).unwrap(), before);
        assert!(!path.with_extension("toml.tmp").exists());
        let nested = dir.path().join("not-created/test.toml");
        assert!(config.save_with(&nested, &Refuse).is_err());
        assert!(!nested.parent().unwrap().exists());
        assert!(config.save(&path).is_err());
    }
}

#[test]
fn explicit_backup_text_retains_plaintext_and_redacted_backup_has_no_secrets() {
    let mut config = Config::seed();
    config.proxies[0].password = Some("hunter2".into());
    let text = config.to_string().unwrap();
    assert_eq!(
        Config::parse(&text).unwrap().proxies[0].password.as_deref(),
        Some("hunter2")
    );
    let text = config.redacted().to_string().unwrap();
    assert!(!text.contains("hunter2"));
    assert!(!text.contains("password_enc"));
}

#[test]
fn sealing_failure_does_not_touch_destination_or_leak_codec_error() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("test.toml");
    let mut config = Config::seed();
    config.save(&path).unwrap();
    let before = std::fs::read(&path).unwrap();
    config.proxies[0].password = Some("hunter2".into());
    let error = config.save_with(&path, &Refuse).unwrap_err();
    assert!(!error.to_string().contains("hunter2"));
    assert_eq!(std::fs::read(&path).unwrap(), before);
    assert!(!path.with_extension("toml.tmp").exists());
}

#[test]
fn plaintext_wins_over_stale_blob_and_requires_migration() {
    struct Pass;
    impl SecretCodec for Pass {
        fn seal(&self, _: &str) -> Result<String, String> {
            Ok("fake:test".into())
        }
        fn open(&self, _: &str) -> Result<String, String> {
            panic!("plaintext takes precedence")
        }
    }
    let mut config = Config::seed();
    config.proxies[0].password = Some("hunter2".into());
    config.proxies[0].password_enc = Some("dpapi:stale-test-blob".into());
    config.open_secrets(&Pass);
    assert!(config.needs_secret_migration());
    assert!(config.proxies[0].password_enc.is_none());
    assert_eq!(config.proxies[0].password.as_deref(), Some("hunter2"));
}

#[test]
fn unreadable_upsert_keep_and_clear_are_lossless() {
    let mut config = Config::seed();
    config.proxies[0].password_enc = Some("dpapi:foreign-test-blob".into());
    config.open_secrets(&Refuse);
    let mut update = config.redacted().proxies.remove(0);
    config.upsert_proxy(update.clone()).unwrap();
    assert!(config.proxies[0].password_unreadable);
    assert_eq!(
        config.proxies[0].password_enc.as_deref(),
        Some("dpapi:foreign-test-blob")
    );
    update.clear_password = true;
    config.upsert_proxy(update).unwrap();
    assert!(!config.proxies[0].password_unreadable);
    assert!(config.proxies[0].password_enc.is_none());
}

#[test]
fn redacted_snapshot_serializes_status_without_either_secret() {
    let mut config = Config::seed();
    config.proxies[0].password = Some("hunter2".into());
    config.proxies[0].password_enc = Some("dpapi:fake-test-blob".into());
    let snapshot = StateSnapshot {
        running: false,
        kill_switch_active: false,
        kill_switch_skipped_apps: vec![],
        config: config.redacted(),
        groups: HashMap::new(),
        proxy_up: HashMap::new(),
        total_up_bps: 0,
        total_down_bps: 0,
        proxy_servers: vec![],
    };
    let text = serde_json::to_string(&snapshot).unwrap();
    assert!(!text.contains("hunter2"));
    assert!(!text.contains("dpapi:fake-test-blob"));
    let decoded: StateSnapshot = serde_json::from_str(&text).unwrap();
    assert!(decoded.config.proxies[0].has_password);
}
