# M17 New Look Implementation Plan

Software: calm, dense Windows network utility. Approved execution spec: user M17 prompt; native egui, not a website. Branch m17 from main1005c08/version0.5.0.

## Design system
Dark default: background #10151D, surface #18212D, raised #222E3D, border #35465B; text #EDF2F7, secondary #BCC9D9, muted #A4B4C8; accent/proxy #8AB8FF; direct #71D9AD; block/error #FF969D; warning #F4CA78. Light: background #F4F6F9, surface #FFFFFF, raised #E9EEF5, border #CCD5E0; text #18212D, secondary #384A60, muted #506177; accent/proxy #2459A8; direct #126B45; block/error #B52B3B; warning #825400. Validate text token contrast >=4.5 on background/surface (adjust tokens if needed).
Spacing4/8/12/16/24/32; radius controls6/cards10. Type page26/section18/body14/small12/mono12. Inter regular+mono+single icon TTF, licensed and total asset size ~1.5MB max. Never substitute default missing glyphs for named icons; coverage verified.

Reusable widgets: header/actions, card, section, stat, route pill, status indicator, primary/secondary/danger buttons, toggle row, table header/row/empty, inline severity/confirmation styles. Centralize constants and colors in theme.rs; do not change behavior or exact tested strings. Subtle borders instead of decoration. Narrow nav below640; wrap/stack content. Preserve virtualized table row heights and dpi_guard untouched.

## Tasks
- [ ] Theme/assets/icons/widgets: vendor licensed fonts, load include_bytes, theme apply Follow Windows, pure contrast/mapping/layout/coverage tests first.
- [ ] App shell/nav/banners + dashboard hero/groups; route/stats/health/sparklines, semantic tray colors. Existing requests intact.
- [ ] Connections/task groups, rule/proxy/DNS forms: use central tokens/widgets, real unchanged handlers; table virtualization and narrow layout.
- [ ] Data usage/log/settings/dialogs: consistent sections/cards and monospace logs with semantic levels; preserved wording/behavior.
- [ ] Safe fake preview seam and example: no pipe/mutex/tray/update/file/env live settings calls. Render actual pages from synthetic snapshots, requests recorded/no-op. All9 pages x Dark/Light plus Dashboard/Connections520x360 (both themes ideally), output dist/m17-shots. PNGs gitignored. Use existing renderer and dependency graph only; no new crates. Screenshot encode via existing available crate or minimal PNG writer if no accessible PNG dependency.
- [ ] Run preview example only; visually inspect screenshots and iterate. No production app/service/CLI/process lifecycle or scripts.
- [ ] Full fmt/clippy-Dwarnings/tests (loopback only), independent regression review, docs report asset licenses/byte totals/screenshots/tests/SHAs/limits. Small required-coauthor commits, no merge/push.

## Risks / boundaries
Existing UI may have coupled network client. Preview must use explicit mock client constructor rather than connect, avoid App::new production entry. Offscreen screenshot support/PNG encoding without new crates must be proven early. All screenshots fake documentation address203.0.113.x, never live environment. If runtime rendering blocked record exact blocker; do not fabricate images.

Strict no Graphify, no ignored tests, no ProgramData/APPDATA/live config reads, no internet test sockets, no new crates, do not change dpi_guard. Only cargo example preview may launch UI. Every commit ends Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>.
