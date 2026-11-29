# M17 — Round-4 verified delivery

## Final status (supersedes historical notes below)

Round-4 fixes implemented and verified on m17, without merge/rebase/push in this round. Code commits: aca5ef8 (shell/dashboard/tray), 33020c3 (table/forms layout), b106c2d (widgets ordering, amber/violet traffic, scrollable Duration), f20b221 (fonts, production preview navigation, three extra states and coherent kill-switch status wording).

Fresh parent checks after f20b221:
- cargo fmt --all --check: exit 0 (no output).
- cargo clippy --workspace --all-targets --offline -- -D warnings: exit 0; Finished dev profile in 10.40s.
- cargo test --workspace --offline: exit 0; programmatically aggregated 600 passed, 0 failed, 3 ignored, all suite results ok. Last result: test result: ok. 0 passed; 0 failed; 0 ignored (q2route_ui doctests).
- cargo run --offline -p q2route-ui --example preview: exit 0; M17 preview complete: 25 PNGs.

Assets: Inter-subset.ttf 375024 bytes; JetBrainsMono.ttf 270224 bytes; Inter-OFL.txt 4377 bytes; JetBrainsMono-OFL.txt 4399 bytes. SIL OFL 1.1, embedded using include_bytes, with egui defaults retained as fallbacks. Unused full Inter and Phosphor removed. TTF payload 645248 bytes; executable embeds this data, but exact linked executable growth has NOT been measured against an identical baseline build. Icons remain deterministic vectors/painter triangles, as allowed by the updated round-4 alternative; no icon-font compliance is claimed.

Screenshots in ignored dist/m17-shots: dark/light pages 01 Dashboard, 02 Connections, 03 Groups & rules, 04 App rules, 05 Proxies, 06 DNS, 07 Data usage, 08 Log, 09 Settings at 1200x800; dark/light Dashboard and Connections at 520x360; plus dark-connections-expanded.png, dark-kill-switch-active.png, dark-settings-bottom.png at 1200x800. Pillow independently decoded 25 files and checked dimensions. Contact-sheet review covered every PNG; focused review corrected the special fixtures. Bottom Settings now visibly includes Backup, Updates and Leak check. Kill-switch fixture is stopped, and status wording now says internet blocked rather than all direct.

Round-4 evidence: amber/violet chart in dark/light-01-dashboard.png (tray RGB-distance regression tests cover 16px colors); Duration reachable by horizontal table scrolling, covered by headless regression in both modes (default screenshot stays left-aligned, so trailing Duration is not necessarily visible without scrolling). Expanded child capture dark-connections-expanded.png; actual production banner dark-kill-switch-active.png; bottom panels dark-settings-bottom.png. Narrow table intentionally horizontally scrolls and Dashboard vertically scrolls; a single still image does not show all content at once.

No service/core behavior or dpi_guard changes. No production app/service/CLI/installer/scripts, ignored tests or real user config were executed/read. Tests only use existing authorized loopback fixtures. No new crates. A user-owned M18 prompt appeared concurrently and was explicitly excluded from the M17 commit and left untouched; it may remain untracked.

## Historical blocked checkpoint (superseded)

## Current blocker

The parent attempted to download the required real Inter, JetBrains Mono and Phosphor TTF assets and their licenses into vendor/fonts using a Python urllib command. The execution approval timed out without user response. The terminal explicitly reported that the command did not run and prohibited retrying, rephrasing or reaching the same outcome via another command. No asset download is claimed. Per the user's stop-on-blocker instruction, work stopped here pending fresh user approval. The current install_fonts implementation still installs egui defaults; icons are interim rather than the required licensed font glyphs. This does not satisfy M17 acceptance.

## Implemented commits

- cbca974 — design plan.
- 26d10e1 — Settings, Data usage and Log visual styles.
- 221bdf1cf31a57b2e22bab240a515b583ffd1a95 — Connections, Groups & rules, App rules, Proxies and DNS visual styles.
- 02b61cf — application shell, Dashboard and semantic tray colors.

Other design system and isolated preview changes remain uncommitted; do not mistake the working tree for a complete milestone. No merge or push performed.

## Design

Native egui design with dark/light semantic palettes, shared surfaces/cards/buttons/messages, spacing 4/8/12/16/24/32, control radius 6 and card radius 10. Route semantics: Direct green, Proxy blue, Block red and Mixed neutral. The working tree contains theme.rs, icons.rs and widgets.rs. Font compliance, icon coverage, final contrast and full visual acceptance remain outstanding.

Dashboard adds routing status, rates/history sparklines and group cards. Connections retains grouped/flat virtualization, filters and menus with semantic badges, technical monospace text and row affordances. Settings, Log, Usage and routing forms use shared components. App shell retains Follow Windows, narrow navigation and DPI guard. These are implementation changes, not a claim of screenshot acceptance.

## Verification actually executed by parent

- cargo test --offline -p q2route-ui --lib: 101 passed, 0 failed, 0 ignored after fixing row-height token (28) and explicitly clearing headless test texture deltas.
- cargo check --offline -p q2route-ui --example preview: passed.
- Earlier same library test run: 99 passed, 2 failed; both subsequently corrected and rerun as above.
- Full final workspace fmt/clippy/test acceptance has NOT been completed.
- Preview has NOT been executed by parent; screenshots have NOT been generated or visually reviewed.

## Assets and screenshots

Required vendored font assets/licenses/sizes: unavailable due to execution approval blocker; no successful downloads reported. Expected screenshot matrix: nine pages in both Dark and Light (18), plus Dashboard and Connections at 520x360 in both themes (4), total 22. Actual verified screenshots: none.

## Safety / remaining work

No production executable, service, installer, CLI or package script was run. No service lifecycle operation, real WFP invocation, Graphify, ignored test, merge or push was performed. The preview uses an in-memory Client seam; full safety and fixture review must precede execution. Finish real fonts/icons, central-token audit, preview safety review and actual rendering, inspect and iterate screenshots, run full fmt/clippy/workspace tests, independent behavior review, and commit all remaining code/docs with the requested coauthor trailer before calling M17 done.
