# M17 continuation for Hermes: finish, verify, commit

You are continuing M17 ("New look") in D:\Q2Route on branch `m17`. The review found that M17 is NOT finished. Fix the items below, then report.

## State the reviewer found
- The 4 commits on `m17` (cbca974..02b61cf) use `crate::theme`, `crate::widgets` and `crate::icons`. Those files are untracked: `src/theme.rs`, `src/widgets.rs`, `src/icons.rs`, `src/preview.rs`, `assets/`, `examples/` and `tests/design_system.rs`. The `mod` lines in `lib.rs` are uncommitted, so the committed branch does not compile on its own.
- Other uncommitted edits: client.rs, lib.rs, views/log.rs, views/settings.rs, views/usage.rs, docs/SMOKE_TEST.md.
- `cargo fmt --all --check` fails (examples/preview.rs imports).
- clippy `-D warnings` fails: `tests/design_system.rs:37` uses the deprecated `CentralPanel::show_inside`. In egui 0.37 it is renamed to `show`.
- `cargo test --workspace --offline` has one failure: `design_system::theme_and_widgets_render_without_platform_access` panics in epaint textures.rs:337 with "Dropped TexturesDelta with 1 unapplied deltas". Take the output of `ctx.run(...)` (or `end_pass`) and call `.textures_delta.clear()` on it, or otherwise handle it. Do not just delete the test.
- No screenshots exist in `dist\m17-shots`. docs/superpowers/plans/2026-11-29-m17-preview-safety.md says the preview was never run.
- `main` has moved on to 0.5.1 (commits ab2cbc8 and e6b54ed: a service-only kill-switch fix plus the version bump).

## Tasks, in order
1. Commit the untracked and uncommitted M17 work in small logical commits, so that every commit compiles on its own, or at least the final branch does.
2. Fix fmt, the clippy deprecation and the failing test.
3. Rebase `m17` onto `main` (`git rebase main`). Expect no conflicts, since main only changed service files and the version.
4. Verify on the final HEAD, and paste the last lines of each:
   - `cargo fmt --all --check`
   - `cargo clippy --workspace --all-targets --offline -- -D warnings`
   - `cargo test --workspace --offline`: every result must be ok. Report the total passed count.
5. Screenshots. Only if your terminal can run it, run `cargo run --offline -p q2route-ui --example preview` from the repo root. Confirm that 22 PNGs exist in `dist\m17-shots`: 9 pages at 1200x800 in both themes, plus Dashboard and Connections at 520x360 in both themes. If you cannot run it, say so plainly. The reviewer will run it.
6. Update the "Execution state" section of the preview-safety doc with what was actually run.

## Constraints (unchanged)
- Do NOT stop, start, install or uninstall the Q2Route service. Do NOT run .cmd scripts, the installer or scripts/package.ps1. Do NOT launch or kill q2route.exe or other processes. The preview example is the only exception.
- Do NOT run #[ignore] tests. Tests may use loopback sockets only, with no internet. No real %ProgramData% or %APPDATA%.
- Never open or print C:\ProgramData\Q2Route\config.toml or any v2rayN config. Never print the user's IPs.
- No new crates. Do not change service or core behavior; M17 is UI only.
- Commit, but do NOT merge or push.
- Every commit ends with: `Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>`

## Report
List the commit SHAs, the three command results, whether the screenshots exist, and anything you could not do.
