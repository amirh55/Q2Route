//! Q2Route desktop UI library: IPC client, views, settings and tray.

pub mod app;
pub mod app_icons;
pub mod client;
pub mod dpi_guard;
pub mod file_dialog;
pub mod icons;
pub mod leak;
pub mod preview;
pub mod settings;
pub mod theme;
pub mod tray;
pub mod tray_icon_render;
pub mod update;
pub mod views;
pub mod widgets;

/// Side of [`APP_ICON_RGBA`], in pixels.
pub const APP_ICON_SIZE: u32 = 256;
/// The Q2 app icon as raw RGBA (scripts/make-icons.py).
pub const APP_ICON_RGBA: &[u8] = include_bytes!("../../../assets/branding/q2route-app-256.rgba");

/// Window and taskbar icon (the exe icon is the linked resource).
pub fn app_icon() -> eframe::egui::IconData {
    eframe::egui::IconData {
        rgba: APP_ICON_RGBA.to_vec(),
        width: APP_ICON_SIZE,
        height: APP_ICON_SIZE,
    }
}

/// Formats a byte rate: `512 B/s`, `120 KB/s`, `2.4 MB/s` (decimal units).
pub fn format_speed(bps: u64) -> String {
    match bps {
        0..=999 => format!("{bps} B/s"),
        1_000..=999_999 => format!("{} KB/s", bps / 1_000),
        _ => format!("{:.1} MB/s", bps as f64 / 1_000_000.0),
    }
}

#[cfg(test)]
mod tests {
    use super::format_speed;

    #[test]
    fn app_icon_is_square_rgba_with_rounded_tile() {
        let icon = super::app_icon();
        let side = super::APP_ICON_SIZE as usize;
        assert_eq!(icon.rgba.len(), side * side * 4);
        let alpha = |x: usize, y: usize| icon.rgba[(y * side + x) * 4 + 3];
        // Rounded corners are transparent; the tile itself is opaque.
        assert_eq!(alpha(0, 0), 0);
        assert_eq!(alpha(side - 1, side - 1), 0);
        assert_eq!(alpha(side / 2, 4), 255);
    }

    #[test]
    fn speeds() {
        assert_eq!(format_speed(0), "0 B/s");
        assert_eq!(format_speed(512), "512 B/s");
        assert_eq!(format_speed(120_000), "120 KB/s");
        assert_eq!(format_speed(2_400_000), "2.4 MB/s");
    }
}
