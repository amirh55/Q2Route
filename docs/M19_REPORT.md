# M19 — DPAPI proxy credentials

## Delivery and verification

Worktree D:/Q2Route-m19, branch m19, based on main f5c8ce8 (0.7.0). No merge/rebase/push.

Fresh parent verification after security fixes:
- cargo fmt --all --check: passed after formatting the reflected-status regression test.
- cargo clippy --workspace --all-targets --offline -- -D warnings: exit 0, Finished dev profile in 29.98s.
- cargo test --workspace --offline: exit 0, 651 passed / 0 failed / 3 ignored (not executed), aggregated programmatically from every suite result. Last q2route_ui doc-test result: ok, 0 passed / 0 failed.
- Log: Hermes scratch m19-final-tests.log (not committed).

## Commits

fe25df0 UI empty password editor, keep/clear and service-requested export.
b7e3128 injected core codecs, protected storage and IPC types.
26f37ad failure isolation and stale-blob migration tests.
7471a60 engine persistence/IPC wiring.
5888c34 backup serializer and manual P1–P6 smoke plan.
4f37809 user-scoped DPAPI codec.
280d81e omit runtime metadata from backup text.
879bdc1 suppress arbitrary reflected HTTP peer diagnostic text (no connection behavior change).
5814ffd sanitize TOML diagnostics and validate protected envelopes.
5bb0c76 reject untrusted upsert envelopes, derive runtime flags, discard invalid backups.
Final report/formatting commit follows these; use git log for its SHA.

## Where protection happens

- core src/config.rs:419 load_with opens credentials; :455 open_secrets derives unreadable state; :602 save_with seals before any filesystem mutation and validates encrypted envelopes; it writes a temporary file then renames atomically. Plain save routes through a rejecting codec, so plaintext credentials cannot accidentally be persisted through that API. parse/to_string are explicit import/export APIs, not production persistence.
- service src/secret.rs:16 seal calls CryptProtectData (:22); :43 open calls the protected helper using CryptUnprotectData (:151). Current-user scope, no LOCAL_MACHINE, CRYPTPROTECT_UI_FORBIDDEN, entropy Q2Route proxy password v1; RAII LocalFree at :138. Strict canonical base64 and bounded structural DPAPI parsing at validate_sealed :36 allow genuine unreadable blobs to survive without trusting arbitrary plaintext.
- service src/engine.rs:295 load_protected migrates before publishing config; native engine selects DpapiCodec. Primary load/reload and every apply use codec-based load/save. Existing config.toml.bak is migrated, or deleted if malformed/validation-invalid; deletion failures are surfaced. Import (:753) validates/open blobs and creates a sealed backup of trusted current state. Source search found this as the service configuration backup writer; no other config backup suffix is written.
- snapshot (:797) redacts both password and password_enc. Upsert (:886) rejects client encrypted fields and derives flags; None keeps existing secrets, explicit clear removes both forms. Export (:950) is the sole explicit plaintext-return path; without passwords neither secret field is exported. Unreadable blob warnings name only the proxy.

## Security review fixes

Independent source review found TOML source excerpts leaking fake passwords in errors, unvalidated encrypted fields, client-controlled new-proxy status, malformed backup preventing startup, and reflected HTTP proxy diagnostic leakage. Each was addressed with regression tests. Invalid encrypted import is rejected before modifying primary or backup. Genuine unreadable ciphertext stays intact on unrelated saves. Runtime metadata is removed from backup text; snapshots retain only has_password/unreadable flags. HTTP malformed status now uses a fixed message; proxy authentication/relay logic remains unchanged.

## Tests and limitations

Tests cover fake-codec roundtrip/migration/failure isolation, unreadable retention/replacement, snapshot JSON absence, upsert keep/clear, exports, old messages, UI helper mapping, invalid imports/upserts, backup cleanup, actual current-user DPAPI roundtrip and wrong entropy, canonical envelope validation and unavailable-key simulation. UI tests run with the full workspace.

P1–P6 in docs/SMOKE_TEST.md remain Not run. No actual SYSTEM service login test, other-PC fixture, live proxy authentication or production migration was performed. Foreign-key failure is simulated by modifying a genuine blob master-key GUID; wrong entropy uses genuine DPAPI. The at-rest SYSTEM scope depends on the production service actually running as LocalSystem as specified. No live ProgramData/AppData/config or v2rayN config was accessed, no service/app/CLI/scripts were run, no ignored tests run, no new crates added. Tests used only allowed loopback fixtures and current-user DPAPI. No routing/DNS/relay/kill-switch/WFP behavior changed.

Generated graphify-out is tooling output, not product code, and was left untracked rather than committed. All M19 source and documentation changes are committed in small commits with the requested coauthor trailer.
