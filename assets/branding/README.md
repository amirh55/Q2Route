# Q2Route Q2 monogram

Approved monochrome logo concept: a number 2 inside an open Q ring; the numeral's base extends into the outgoing Q tail.

- `q2-monogram.svg`: black vector on transparent background.
- `q2-monogram-white.svg`: white vector for dark backgrounds.
- `q2-monogram.png` / `q2-monogram-white.png`: transparent 512 × 512 raster variants.
- `q2-monogram.ico`: Windows icon containing 16, 24, 32, 48, 64, 128 and 256 px representations.

These are branding assets only. This change does not replace the live traffic tray icon, modify application behavior, or wire the logo into the executable/installer. Small-size optical refinement can be done separately before production integration.

Validation: both SVGs parsed as XML; PNG and ICO images decoded and verified with Pillow. No production application or service was launched.

## App icon (in use)

`scripts/make-icons.py` builds the icon the app actually uses: the monogram in the UI text colour (`#EDF2F7`) on a rounded tile in the UI dark background (`#10151D`), so it stays visible on both light and dark taskbars. Small sizes (16–24 px) use a larger mark and tighter corners.

- `q2route-app.ico`: 16–256 px, used by the installer (`SetupIconFile`).
- `q2route.rc` / `q2route.res`: links that icon into `q2route.exe` and `q2route-service.exe` (each crate's `build.rs`).
- `q2route-app-256.rgba`: the window and taskbar icon (`q2route_ui::app_icon`).
- `q2route-app.png`: 256 px preview.

The live traffic tray icon is unchanged. Re-run the script only if the monogram changes.
