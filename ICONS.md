# Q2Route icon style

Navigation icons are drawn in code (`crates/q2route-ui/src/icons.rs`) with the egui painter, so they stay sharp at any scale and follow the theme's text color.

- Canvas: 18 × 18 units; live area 2.5–15.5.
- Outline only: stroke weight 1.5, round caps and joins.
- Rounded corners: radius 1.5–2.
- Bars and small marks are lines, not outlined boxes, because outlines fill in at 18 px.
- New icons should match their neighbours: compare against Connections, Proxies and Settings.

App icons in Connections come from each program's own `.exe` (`crates/q2route-ui/src/app_icons.rs`); when one can't be read, the App rules icon is shown in a muted color.
