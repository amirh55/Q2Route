# M17 round 4 for Hermes: last fixes before merge

Continue M17 in D:\Q2Route on branch `m17`. The round-3 commits (aca5ef8, 33020c3) fixed most of the layout. The reviewer re-ran the preview:
- The columns, arrows, App rules rows, Groups badges, dashboard cards and sidebar wrapping are all good now.
- Tests pass (598).

What's left:

## Must fix
1. **clippy fails**: `items after a test module` at `crates/q2route-ui/src/widgets.rs:84`. `route_badge` (line ~112) comes after `mod tests`. Move `mod tests` to the end of the file.
2. **fmt fails**: the uncommitted `examples/preview.rs` still has a blank line before `}` in `struct Capture`. Run `cargo fmt --all`.
3. **Uncommitted work.** Commit it:
   - `examples/preview.rs`.
   - `src/preview.rs`, which now uses the real `crate::app::navigation`. Good, keep it.
   - The preview-safety doc.
4. **Fonts in `vendor/fonts/` are untracked and unused.** Nothing in the code references them, and the app still uses the default egui fonts. Choose one:
   - (a) **Delete `vendor/fonts/`.** Recommended: the default fonts look fine and keep the exe small.
   - (b) **Use them properly**:
     - Embed Inter (the subset is enough) and JetBrains Mono with `include_bytes!` in `theme::install_fonts`.
     - Commit the TTFs together with their OFL/LICENSE files.
     - Drop Phosphor unless icons actually use it.
     - Keep the default fonts as a fallback for missing glyphs.
     - Report how much the exe grows.
5. **The tray and chart traffic colors are now all grey.** Upload is 0xE3E7ED, download is 0xA4B4C8 and stopped is 0x777777, so the tray icon is three greys and Up/Down in the dashboard chart are nearly the same color.
   - Give upload and download two clearly different *hues* that are not the route colors. Suggestion: upload amber ~0xF0A04B, download violet ~0xA78BFA (dark theme), with matching darker values for light.
   - Keep `stopped` neutral grey.
   - Add a unit test in `tests/tray_render.rs` that upload, download and stopped differ from each other and from `proxy`/`direct`/`block` (for example, a minimum RGB distance).
6. **Connections Duration column is clipped** at 1200 px (`dark-02-connections.png` shows "Dura" and "3h 14"). Make the table fit the available width: shrink the Why/Group columns, or let the table scroll horizontally with the last column fully visible.

## Nice to have
7. **Preview captures for states nobody has seen yet.** Add 3 more captures, in dark theme only:
   - Connections with one app expanded, including one ended child row.
   - The kill-switch-active red banner.
   - Settings scrolled to the bottom (Backup and Updates).

## Verify and report
- `cargo fmt --all --check`, `cargo clippy --workspace --all-targets --offline -- -D warnings`, `cargo test --workspace --offline`: all must pass. Paste the last lines and the total passed count.
- `cargo run --offline -p q2route-ui --example preview`: regenerate the screenshots, look at each PNG, and list which PNG proves items 5, 6 and 7.
- `git status` must be clean except `dist/`. Report the commit SHAs.

## Constraints (unchanged)
- Do NOT stop, start, install or uninstall the Q2Route service. Do NOT run .cmd scripts, the installer or scripts/package.ps1. Do NOT launch or kill q2route.exe or other processes. The preview example is the only exception.
- Do NOT run #[ignore] tests. Tests may use loopback sockets only, with no internet. No real %ProgramData% or %APPDATA%.
- Never open or print C:\ProgramData\Q2Route\config.toml or any v2rayN config. Never print the user's IPs.
- No new crates. UI only: do not remove or change any button, request or confirmation.
- Commit, but do NOT merge, rebase or push. The reviewer rebases onto main. Every commit ends with: `Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>`
