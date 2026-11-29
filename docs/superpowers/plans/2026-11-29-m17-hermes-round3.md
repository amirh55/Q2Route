# M17 round 3 for Hermes: fix layout regressions

You are continuing M17 ("New look") in D:\Q2Route on branch `m17`. It is already rebased on main 0.5.1. Review result:
- clippy is clean, and all 591 tests pass.
- No page behavior was lost.
- The preview harness never reaches production.

But the screenshots in `dist\m17-shots` show layout regressions. Fix the items below, re-run the preview, and look at every PNG yourself before reporting.

## Must fix
1. **Connections columns drift off their headers.**
   - Where: `views/connections.rs`, `parent_row` (~351) and `row` (~457).
   - Each cell uses `allocate_ui_with_layout(vec2(w, ROW_HEIGHT), …)`. In egui 0.37 the cell only takes up its content width, so cells shrink while the headers (`add_sized`, ~255) stay at fixed widths.
   - Fix: call `ui.set_min_width(w)` inside each cell, or use `add_sized`, so every row cell is exactly its header's width.
   - Verify in `dark-02-connections.png`: PID under PID, the route badge under Route, Up/Down/Duration under their headers.
2. **The expand arrows `▾` / `▸` render as empty boxes.** egui's default fonts lack those glyphs. Use glyphs the default font has, for example `⏷`/`⏵`, or draw a small triangle with the painter as dashboard.rs does for its dot. Verify the arrows are visible in the screenshot.
3. **App rules are a tall vertical card per rule.**
   - Where: `views/app_rules.rs` ~130-210.
   - Restore one compact row per rule: checkbox, app name, route combo box, Remove. Keep the "On / App / Route" header aligned with those columns, using a Grid inside a card. Drop the duplicate route badge next to the combo box.
4. **The Groups list route badge wraps one letter per line.**
   - In `light-03-groups---rules.png`, the selected group's "V2Ray" badge is squeezed into a vertical strip.
   - Badges must never wrap (`wrap_mode(Extend)` / non-wrapping label). Give the group name the leftover width and truncate it with `…`.
   - The rename text field on the right is also truncated ("Shared names (not Iranian"). Make it wide enough, or let it fill the width.
5. **The Dashboard group cards overflow the right edge at 1200 px.** The 4th card's right border is clipped. Compute the number of columns from the available width, including spacing, so nothing touches or crosses the edge.
6. **The narrow window (520 px) breaks sidebar words mid-word**: "Q2Ro/ute", "Dashboa/rd", "Connecti/ons". The sidebar must never wrap words. Give it a minimum width that fits the longest label ("Groups & rules"), or switch to a compact sidebar below a width threshold. Verify in both `*-520x360.png` files.
7. **Ended connections look the same as active ones.** In `connections.rs` ~466, ended rows used `.weak()`. Now ended rows and indented child rows both get `secondary`. Keep ended rows visibly weaker than active child rows.
8. **The "stopped" color in the tray.** In `tray_icon_render.rs:19`, the stopped bars use `muted` 0xA4B4C8, which is too close to the running upload blue 0x8AB8FF at 16 px. Use a clearly neutral grey (for example 0x777777, or the theme's darkest neutral).

## Should fix
9. **Upload and download colors suggest proxy vs direct.** Upload and download are totals, but the tray (`tray_icon_render.rs:17-18`) and the dashboard `traffic_chart` paint them in the proxy and direct colors. Use neutral upload/download colors that don't reuse the route colors, and add a tiny "Up / Down" legend to the dashboard chart.
10. **`assets/fonts/README.md` is a leftover agent note.** Either rewrite it as a real note ("default egui fonts are used; no fonts vendored") or delete it, and the empty assets folder with it.
11. **The preview draws its own sidebar** (`preview.rs` ~822) instead of the real `App::nav`, so the production sidebar and the kill-switch banner were never captured. Use the real nav code in the preview if that's practical, and add one capture with the kill-switch-active banner (synthetic snapshot, `kill_switch_active = true`).
12. **Uncommitted edits.** `examples/preview.rs` and the preview-safety doc are uncommitted, and the blank line before `}` in `struct Capture` breaks `cargo fmt --all --check`. Commit them, fmt-clean.

## Verify and report
- `cargo fmt --all --check`, `cargo clippy --workspace --all-targets --offline -- -D warnings`, `cargo test --workspace --offline`: all must pass. Paste the last lines and the total passed count.
- `cargo run --offline -p q2route-ui --example preview`: regenerate the screenshots, then open and look at each PNG. In the report, list for each item 1–8 which PNG proves it fixed.
- Report the commit SHAs.

## Constraints (unchanged)
- Do NOT stop, start, install or uninstall the Q2Route service. Do NOT run .cmd scripts, the installer or scripts/package.ps1. Do NOT launch or kill q2route.exe or other processes. The preview example is the only exception.
- Do NOT run #[ignore] tests. Tests may use loopback sockets only, with no internet. No real %ProgramData% or %APPDATA%.
- Never open or print C:\ProgramData\Q2Route\config.toml or any v2rayN config. Never print the user's IPs.
- No new crates. UI only: do not change service or core behavior, and do not remove or change any button, request or confirmation.
- Commit, but do NOT merge or push. Every commit ends with: `Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>`
