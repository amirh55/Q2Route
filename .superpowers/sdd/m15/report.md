# M15: Connections by app

Status: implemented and verified on m15. Independent review found no important defects. No merge or push.

## Built
- Session-default By app selector with All connections preserving flat source order and existing columns/menus.
- Collapsed process parents keyed by nonempty exe_path (fallback exe) plus PID. '+'/'-' toggles, Expand all / Collapse all, stable caller-owned expanded keys across refresh and filtering.
- Parent shows filename/path tooltip, PID, filtered active/total counts, known byte sums, common route name or Mixed, newest start as UTC clock (raw epoch milliseconds tooltip).
- Children preserve source order, original columns and all M14 context actions, with filename indentation.
- Parent context menu reuses the M14 exact-path Block/Allow helpers and shared request writer. No service or IPC changes and no new crates.
- Uniform-height show_rows over flattened parent/child indices. Flat view reuses cached filtered indices too.

## Decisions
- Apply existing Filter before grouping; counts, routes, newest and bytes reflect only matching children. Exe-name matches all connections with that matching name. Active only still excludes ended children first.
- Sort active descending, known total bytes descending, lowercase name ascending, deterministic key tie-break.
- Unknown bytes ignored; all-unknown totals remain None (display unchanged unknown marker). Known sums saturate, never overflow.
- Compare incoming connection data only on accepted refresh. Data generation advances only on actual difference. Cache checks generation/filter/expanded state; expansion-only changes flatten rows without regrouping. No data scanning/grouping on unchanged paint frames.
- Collapse all clears retained expanded keys; Expand all expands displayed parents. Filtering itself does not prune expansion keys.
- Graphify skipped entirely.

## Tests
- Seven test-first grouping/cache tests: path/fallback + PID keys; counts/None byte totals/newest/common route; overflow and Mixed proxy routes; sorting; domain/exe and Active-only filter interactions; expansion retention and source-ordered flattening; unchanged-input cache reuse.
- Two connection-view tests: default/session mode; identical refresh generation and expanded-key retention.
- Focused views suite: 55 passed.
- Final cargo test --workspace --offline: 554 passed, 0 failed, 2 ignored (ignored tests not run).
- cargo fmt --all --check: passed.
- cargo clippy --workspace --all-targets --offline -- -D warnings: passed without warnings.
- git diff --check passed.
- Test log (ephemeral): C:/Users/Marketing-369/AppData/Local/hermes/cache/scratch/q2route-m15-final-tests.log.

## Commits
- Base: 89bd2a3 (main, version 0.3.0).
- 43260c9 — pure process grouping/cache and tests.
- be01077 — virtualized grouped view integration and shared parent menu.
- Documentation/report commit follows; retrieve its SHA from git log (a file cannot embed its own content-dependent commit hash).

## Unverified / safety
- No live GUI opened, no service lifecycle actions, no scripts/installer, no live ProgramData/APPDATA or v2ray config inspected, no ignored tests, merge or push.
- Workspace's existing tests use local loopback fixtures under prior explicit loopback permission; Cargo runs offline and no internet tests intentionally invoked.
- Actual browser-many-tabs smoothness, manual click/menu operation and live traffic behavior are not measured. M15 smoke-test table is added with results intentionally blank.
- Independent read-only review found no important defects. Nonblocking observation: By app compares the expanded-key sets twice per frame (no regrouping); this remains a deferred micro-optimization. The reviewer also mentioned summing counts, but the final code already uses cached filtered.len().
- No live GUI/performance evidence is claimed; automated verification is separate from manual acceptance.
