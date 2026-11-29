//! Shared native design tokens. No platform settings or filesystem reads.
pub use crate::widgets;
use eframe::egui::{self, Color32, FontId, Stroke, TextStyle};

pub const XS: f32 = 4.0;
pub const SM: f32 = 8.0;
pub const MD: f32 = 12.0;
pub const LG: f32 = 16.0;
pub const XL: f32 = 24.0;
pub const XXL: f32 = 32.0;
pub const ROW_HEIGHT: f32 = 28.0;
pub const CONTROL_RADIUS: u8 = 6;
pub const CARD_RADIUS: u8 = 10;

#[derive(Clone, Copy, Debug)]
pub struct Palette {
    pub background: Color32,
    pub surface: Color32,
    pub raised: Color32,
    pub border: Color32,
    pub text: Color32,
    pub secondary: Color32,
    pub muted: Color32,
    pub accent: Color32,
    /// Route-independent traffic series (bright upload, dimmer download).
    pub upload: Color32,
    pub download: Color32,
    pub stopped: Color32,
    pub proxy: Color32,
    pub direct: Color32,
    pub block: Color32,
    pub error: Color32,
    pub warning: Color32,
}
const fn rgb(hex: u32) -> Color32 {
    Color32::from_rgb((hex >> 16) as u8, (hex >> 8) as u8, hex as u8)
}
impl Palette {
    pub const DARK: Self = Self {
        background: rgb(0x10151D),
        surface: rgb(0x18212D),
        raised: rgb(0x222E3D),
        border: rgb(0x35465B),
        text: rgb(0xEDF2F7),
        secondary: rgb(0xBCC9D9),
        muted: rgb(0xA4B4C8),
        accent: rgb(0x8AB8FF),
        upload: rgb(0xF0A04B),
        download: rgb(0xA78BFA),
        stopped: rgb(0x777777),
        proxy: rgb(0x8AB8FF),
        direct: rgb(0x71D9AD),
        block: rgb(0xFF969D),
        error: rgb(0xFF969D),
        warning: rgb(0xF4CA78),
    };
    pub const LIGHT: Self = Self {
        background: rgb(0xF4F6F9),
        surface: rgb(0xFFFFFF),
        raised: rgb(0xE9EEF5),
        border: rgb(0xCCD5E0),
        text: rgb(0x18212D),
        secondary: rgb(0x384A60),
        muted: rgb(0x506177),
        accent: rgb(0x2459A8),
        upload: rgb(0xA65B12),
        download: rgb(0x7543B5),
        stopped: rgb(0x777777),
        proxy: rgb(0x2459A8),
        direct: rgb(0x126B45),
        block: rgb(0xB52B3B),
        error: rgb(0xB52B3B),
        warning: rgb(0x825400),
    };
}
#[derive(Clone, Copy)]
pub enum ButtonKind {
    Primary,
    Secondary,
    Danger,
}
#[derive(Clone, Copy)]
pub enum MessageKind {
    Info,
    Success,
    Warning,
    Error,
}

pub fn palette(ui: &egui::Ui) -> Palette {
    if ui.visuals().dark_mode {
        Palette::DARK
    } else {
        Palette::LIGHT
    }
}
pub fn compact_navigation(width: f32) -> bool {
    width < 640.0
}
pub fn route_color(p: Palette, route: &q2route_core::decide::Route) -> Color32 {
    use q2route_core::decide::Route;
    match route {
        Route::Direct => p.direct,
        Route::Block => p.block,
        Route::Proxy(_) => p.proxy,
    }
}
pub fn contrast_ratio(a: Color32, b: Color32) -> f64 {
    fn luminance(c: Color32) -> f64 {
        let linear = |v: u8| {
            let s = f64::from(v) / 255.0;
            if s <= 0.04045 {
                s / 12.92
            } else {
                ((s + 0.055) / 1.055).powf(2.4)
            }
        };
        0.2126 * linear(c.r()) + 0.7152 * linear(c.g()) + 0.0722 * linear(c.b())
    }
    let (a, b) = (luminance(a), luminance(b));
    (a.max(b) + 0.05) / (a.min(b) + 0.05)
}

/// Install both styles once, then let egui resolve Follow Windows every frame.
impl From<bool> for crate::settings::Theme {
    fn from(dark: bool) -> Self {
        if dark {
            Self::Dark
        } else {
            Self::Light
        }
    }
}

/// Embedded OFL fonts, with egui defaults retained as missing-glyph fallbacks.
pub fn install_fonts(ctx: &egui::Context) {
    let mut fonts = egui::FontDefinitions::default();
    for (name, bytes, family) in [
        (
            "Inter",
            include_bytes!("../../../vendor/fonts/Inter-subset.ttf").as_slice(),
            egui::FontFamily::Proportional,
        ),
        (
            "JetBrains Mono",
            include_bytes!("../../../vendor/fonts/JetBrainsMono.ttf").as_slice(),
            egui::FontFamily::Monospace,
        ),
    ] {
        fonts
            .font_data
            .insert(name.into(), egui::FontData::from_static(bytes).into());
        fonts
            .families
            .entry(family)
            .or_default()
            .insert(0, name.into());
    }
    ctx.set_fonts(fonts);
}

pub fn apply(ctx: &egui::Context, theme: impl Into<crate::settings::Theme>) {
    ctx.set_theme(theme.into().preference());
    for (mode, p) in [
        (egui::Theme::Dark, Palette::DARK),
        (egui::Theme::Light, Palette::LIGHT),
    ] {
        ctx.style_mut_of(mode, |s| {
            s.text_styles
                .insert(TextStyle::Heading, FontId::proportional(26.0));
            s.text_styles
                .insert(TextStyle::Body, FontId::proportional(14.0));
            s.text_styles
                .insert(TextStyle::Button, FontId::proportional(14.0));
            s.text_styles
                .insert(TextStyle::Small, FontId::proportional(12.0));
            s.text_styles
                .insert(TextStyle::Monospace, FontId::monospace(12.0));
            s.spacing.item_spacing = egui::vec2(SM, SM);
            s.spacing.button_padding = egui::vec2(MD, 6.0);
            s.spacing.interact_size.y = 28.0;
            s.visuals.override_text_color = Some(p.text);
            s.visuals.panel_fill = p.background;
            s.visuals.window_fill = p.surface;
            s.visuals.extreme_bg_color = p.background;
            s.visuals.faint_bg_color = p.raised;
            s.visuals.window_stroke = Stroke::new(1.0, p.border);
            s.visuals.window_corner_radius = CARD_RADIUS.into();
            s.visuals.hyperlink_color = p.accent;
            s.visuals.warn_fg_color = p.warning;
            s.visuals.error_fg_color = p.error;
            s.visuals.selection.bg_fill = p.accent.gamma_multiply(0.22);
            s.visuals.selection.stroke = Stroke::new(1.0, p.text);
            for w in [
                &mut s.visuals.widgets.noninteractive,
                &mut s.visuals.widgets.inactive,
                &mut s.visuals.widgets.hovered,
                &mut s.visuals.widgets.active,
                &mut s.visuals.widgets.open,
            ] {
                w.corner_radius = CONTROL_RADIUS.into();
                w.bg_fill = p.surface;
                w.weak_bg_fill = p.raised;
                w.bg_stroke = Stroke::new(1.0, p.border);
                w.fg_stroke = Stroke::new(1.0, p.text);
            }
            s.visuals.widgets.hovered.bg_stroke = Stroke::new(1.0, p.accent);
            s.visuals.widgets.active.bg_fill = p.raised;
            s.visuals.widgets.active.bg_stroke = Stroke::new(1.0, p.accent);
        });
    }
}
