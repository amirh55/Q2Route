# M17 offline preview safety proof

Entry point: `crates/q2route-ui/examples/preview.rs`, run only as
`cargo run --offline -p q2route-ui --example preview` from the repository root.
It constructs `preview::Preview`, never `app::App` or the production main.

- `Client::preview` creates in-memory channels and a mutex-protected recorder.
  It never calls `Client::connect`, the pipe session, Tokio runtime builders,
  thread spawning, service requests, sockets, or process enumeration.
- Responses are synchronous canned values; queued overrides and captured
  requests are exposed via `PreviewClient`. Writes receive an in-memory Ok and
  never alter the synthetic snapshot or the host.
- Actual page `show` functions are rendered. Connections, Log and Data usage
  have synthetic constructors and bypass their poll methods for preview clients.
- All preview UI is disabled with disabled-alpha 1.0, preventing clicks from
  invoking file dialogs, registry/autostart changes, settings saves, updates,
  leak checks or other side effects. No raw input is injected.
- Settings geo-status polling is bypassed for preview clients. Updater::new only
  creates its in-memory channel/schedule; updater.poll is never called.
- UiSettings is constructed explicitly in memory; UiSettings::load/save and
  live configuration paths are never called by the harness.
- eframe persistence is disabled. The only application file operations create
  `dist/m17-shots` and encode screenshot pixels into PNGs there.
- Captures use egui 0.37's screenshot callback, backed by the existing glow
  renderer. A std-only PNG encoder uses stored DEFLATE blocks and CRC/Adler
  checksums, without dependencies. Every capture verifies exact pixel size.
- The window is titled `Q2Route preview` and closes itself with viewport Close
  after receiving all captures. No other process/window lifecycle is touched.
- Expected outputs: 9 pages at 1200x800 per theme, plus Dashboard/Connections
  at 520x360 per theme: 22 PNG files total.
- All synthetic connection/proxy/DNS addresses use documentation 203.0.113.x.

## Final round-4 execution state

Parent ran the isolated preview successfully after integrating production navigation, embedded OFL fonts, expanded children, coherent stopped kill-switch state and Settings bottom scroll. It saved 25 PNGs: original 22 plus dark-connections-expanded.png, dark-kill-switch-active.png and dark-settings-bottom.png. Pillow independently decoded and checked all 25 dimensions. Contact-sheet review covered every page; individual special-state review caught and corrected blank/badly scrolled Settings and contradictory stopped text. Backup and Updates are now visible in the bottom capture. Final workspace verification after code commit f20b221: fmt exit 0, Clippy all-targets -D warnings exit 0, tests 600 passed / 0 failed / 3 ignored (not run). Production app/service never launched.

## Historical execution state (superseded)

The parent ran `cargo run --offline -p q2route-ui --example preview` after rebasing onto main 0.5.1. Two initial runs exposed a screenshot DPI-size mismatch. The preview-only fix uses the current egui pixels-per-point for viewport sizing before the pending zoom change takes effect; dpi_guard was not changed. The third run returned exit 0 and logged all 22 saved PNGs followed by `M17 preview complete: 22 PNGs`. Each callback checked exact dimensions (1200x800 or 520x360) before saving. No production App was launched.

A subsequent Python/Pillow command intended to independently decode/count all PNGs and make a contact sheet was not executed: its approval timed out and the terminal prohibited retrying/rephrasing. Independent read-back/count and visual review therefore remain unverified. No contact sheet is claimed.

Verification before the final preview sizing edit: fmt exit 0, workspace Clippy -D warnings exit 0, workspace tests exit 0 with 591 passed / 0 failed / 3 ignored. Final preview edit still needs formatting, final-HEAD checks and commit. Execution paused at the approval blocker; no retry attempted.
