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

## Execution state

The delegated agent could read/write files, but terminal execution returned:
`BLOCKED: no approval channel is available to ask the user — the gateway turn
that delivers approval prompts has ended, so this command did not run and no
prompt can be answered from this context. Do NOT retry or rephrase; run it from
an interactive turn instead.` No Cargo execution or screenshot capture occurred
in the delegated context. The parent interactive agent must run formatting,
compile/test verification and the example after the concurrent theme module is
registered. Do not claim PNGs exist until those files are read back and decoded.
