use q2route_core::config::{Config, SecretCodec};
use std::cell::Cell;

struct CountingCodec(Cell<usize>);
impl SecretCodec for CountingCodec {
    fn seal(&self, _: &str) -> Result<String, String> {
        self.0.set(self.0.get() + 1);
        Err("fake confidential codec detail".into())
    }
    fn open(&self, _: &str) -> Result<String, String> {
        Err("unavailable".into())
    }
}

#[test]
fn plaintext_load_does_not_preseal() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("config.toml");
    let mut c = Config::seed();
    c.proxies[0].password = Some("fake-retry-password".into());
    std::fs::write(&path, c.to_string().unwrap()).unwrap();
    let codec = CountingCodec(Cell::new(0));
    let loaded = Config::load_with(&path, &codec).unwrap();
    assert!(loaded.needs_secret_migration());
    assert_eq!(codec.0.get(), 0);
}

#[test]
fn seal_failure_is_not_invalid_config_and_is_sanitized() {
    let dir = tempfile::tempdir().unwrap();
    let mut c = Config::seed();
    c.proxies[0].password = Some("fake-retry-password".into());
    let error = c
        .save_with(
            &dir.path().join("config.toml"),
            &CountingCodec(Cell::new(0)),
        )
        .unwrap_err();
    assert!(!matches!(
        error,
        q2route_core::config::ConfigError::Invalid(_)
    ));
    assert_eq!(error.to_string(), "secret codec error");
}
