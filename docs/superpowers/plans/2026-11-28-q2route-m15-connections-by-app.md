# M15 Connections by App Implementation Plan

**Goal:** Session-default By app view with virtualized expandable process groups, retaining the flat view and all M14 controls.
**Spec:** User M15 request in this session.
**Architecture:** Pure grouping/cache in views/conn_groups.rs; ConnectionsView owns mode, expanded keys and cached indexed visible rows. No service or IPC changes, no new crates.

## Constraints
- Branch m15 from clean main 0.3.0; no merge/push. No Graphify.
- No app/service lifecycle, scripts, installer, ignored tests, live configuration or external network. Existing loopback-only tests had prior explicit permission; no real APPDATA/ProgramData paths for tests.
- English UI, '+'/'-' collapse markers. Required co-author trailer on every commit.

## Task 1 — pure grouping and cache
Files: new crates/q2route-ui/src/views/conn_groups.rs; views/mod.rs.
Interfaces: process key (exe_path or exe, pid); group with child indices, active/total, byte totals, common route or Mixed, newest start; visible parent/child index rows; cache updated on data/filter/expanded changes only.
- [x] Write tests first for keys/fallback, counts and None sums, common/Mixed routes, sorting, domain/exe filtering, active-only, stable expanded state, ordered flattening, unchanged-input cache reuse.
- [x] Observe failures, implement minimal pure logic, run focused tests and commit.
Decisions: group only already-filtered connections; child order is source order. Sort active descending, bytes descending, case-insensitive name ascending, then stable key tie-break. Saturating counters avoid overflow. Preserve expanded keys across refresh/filter changes. Use data generation changed only when received data differs; cache does not rescan/clone connection data every frame.

## Task 2 — view integration
Files: crates/q2route-ui/src/views/connections.rs.
- [x] Add session view selector, default By app; flat view unchanged.
- [x] Uniform-height virtualized flattened parent/child rows; persistent toggles; Expand all/Collapse all.
- [x] Parent shows marker, filename/path tooltip, PID, matching active/total, byte sums, route summary and newest start time. Children indented with original columns and menus.
- [x] Extract/reuse M14 Block/Allow menu and shared request writer for parent (never invent name-only exact paths); retain original child menus.
- [x] Run UI tests and commit.

## Task 3 — documentation, review, final checks
Files: docs/SMOKE_TEST.md; .superpowers/sdd/m15/report.md.
- [x] Add M15 smoke table covering expand/refresh/filter/active/parent-child menus/flat switch/browser many tabs.
- [x] Independent review; fix important defects with regression tests.
- [x] cargo fmt --all --check; cargo clippy --workspace --all-targets -- -D warnings; cargo test --workspace. Run Cargo offline to prevent dependency network access; ignored tests remain skipped.
- [x] Report actual tests, SHAs and unverified live behavior; commit all task files, including requested report. Verify clean m15. No push/merge.
