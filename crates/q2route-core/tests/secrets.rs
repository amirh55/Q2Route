use q2route_core::config::{Config, SecretCodec};
use q2route_core::ipc::{Request, Response};

struct Fake;
impl SecretCodec for Fake {
    fn seal(&self, plain: &str) -> Result<String, String> {
        Ok(format!("fake:{}", plain.chars().rev().collect::<String>()))
    }
    fn validate_sealed(&self, sealed: &str) -> bool {
        sealed.starts_with("fake:")
    }
    fn open(&self, sealed: &str) -> Result<String, String> {
        if sealed == "fake:foreign-test-blob" {
            return Err("foreign key".into());
        }
        sealed
            .strip_prefix("fake:")
            .map(|s| s.chars().rev().collect())
            .ok_or("unreadable".into())
    }
}

#[test]
fn sealed_storage_roundtrips_without_plaintext_or_runtime_flags() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("test.toml");
    let mut config = Config::seed();
    config.proxies[0].password = Some("hunter2".into());
    config.proxies[0].clear_password = true;
    config.save_with(&path, &Fake).unwrap();
    let text = std::fs::read_to_string(&path).unwrap();
    assert!(!text.contains("hunter2"));
    assert!(!text.contains("password ="));
    assert!(text.contains("password_enc = \"fake:2retnuh\""));
    for field in ["has_password", "password_unreadable", "clear_password"] {
        assert!(!text.contains(field));
    }
    let loaded = Config::load_with(&path, &Fake).unwrap();
    assert_eq!(loaded.proxies[0].password.as_deref(), Some("hunter2"));
    assert!(loaded.proxies[0].has_password);
    assert!(!loaded.needs_secret_migration());
}

#[test]
fn legacy_plaintext_requires_migration_and_plain_storage_fails_closed() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("test.toml");
    let mut config = Config::seed();
    config.proxies[0].password = Some("hunter2".into());
    std::fs::write(&path, toml::to_string(&config).unwrap()).unwrap();
    assert!(config.save(&path).is_err());
    assert!(Config::load(&path).is_err());
    let loaded = Config::load_with(&path, &Fake).unwrap();
    assert!(loaded.needs_secret_migration());
    assert_eq!(loaded.proxies[0].password.as_deref(), Some("hunter2"));
    loaded.save_with(&path, &Fake).unwrap();
    assert!(!Config::load_with(&path, &Fake)
        .unwrap()
        .needs_secret_migration());
}

#[test]
fn unreadable_import_blob_survives_save_and_can_be_replaced() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("test.toml");
    let mut config = Config::seed();
    config.proxies[0].password_enc = Some("fake:foreign-test-blob".into());
    let mut imported = Config::parse(&toml::to_string(&config).unwrap()).unwrap();
    imported.open_secrets(&Fake);
    assert!(imported.proxies[0].password.is_none());
    assert!(imported.proxies[0].password_unreadable);
    assert!(imported.proxies[0].has_password);
    imported.save_with(&path, &Fake).unwrap();
    let loaded = Config::load_with(&path, &Fake).unwrap();
    assert_eq!(
        loaded.proxies[0].password_enc,
        config.proxies[0].password_enc
    );
    assert!(loaded.proxies[0].password_unreadable);
    imported.proxies[0].password = Some("hunter2".into());
    imported.save_with(&path, &Fake).unwrap();
    assert_eq!(
        Config::load_with(&path, &Fake).unwrap().proxies[0]
            .password
            .as_deref(),
        Some("hunter2")
    );
}

#[test]
fn redaction_removes_both_secret_representations_but_keeps_status() {
    let mut config = Config::seed();
    config.proxies[0].password = Some("hunter2".into());
    config.proxies[0].password_enc = Some("fake:2retnuh".into());
    let redacted = config.redacted();
    let text = serde_json::to_string(&redacted).unwrap();
    assert!(!text.contains("hunter2"));
    assert!(!text.contains("fake:2retnuh"));
    assert!(redacted.proxies[0].has_password);
    assert!(redacted.proxies[0].password.is_none());
    assert!(redacted.proxies[0].password_enc.is_none());
    assert_eq!(config.proxies[0].password.as_deref(), Some("hunter2"));
}

#[test]
fn old_upsert_message_defaults_new_fields_and_export_messages_roundtrip() {
    let request: Request = serde_json::from_str(r#"{"UpsertProxy":{"id":"test","name":"Test","kind":"socks5","host":"127.0.0.1","port":1080}}"#).unwrap();
    let Request::UpsertProxy(profile) = request else {
        panic!("wrong request")
    };
    assert!(!profile.clear_password);
    assert!(!profile.has_password);
    assert!(!profile.password_unreadable);
    assert!(profile.password_enc.is_none());
    for include_passwords in [false, true] {
        let request = Request::ExportConfig { include_passwords };
        assert_eq!(
            serde_json::from_str::<Request>(&serde_json::to_string(&request).unwrap()).unwrap(),
            request
        );
    }
    let response = Response::ConfigText("test backup".into());
    assert_eq!(
        serde_json::from_str::<Response>(&serde_json::to_string(&response).unwrap()).unwrap(),
        response
    );
}

#[test]
fn upsert_none_keeps_secret_and_explicit_clear_removes_both_forms() {
    let mut config = Config::seed();
    config.proxies[0].password = Some("hunter2".into());
    config.proxies[0].password_enc = Some("fake:2retnuh".into());
    let mut update = config.redacted().proxies.remove(0);
    update.name = "Renamed".into();
    config.upsert_proxy(update.clone()).unwrap();
    assert_eq!(config.proxies[0].password.as_deref(), Some("hunter2"));
    assert_eq!(
        config.proxies[0].password_enc.as_deref(),
        Some("fake:2retnuh")
    );
    update.clear_password = true;
    config.upsert_proxy(update).unwrap();
    assert!(config.proxies[0].password.is_none());
    assert!(config.proxies[0].password_enc.is_none());
    assert!(!config.proxies[0].has_password);
    assert!(!config.proxies[0].clear_password);
}
