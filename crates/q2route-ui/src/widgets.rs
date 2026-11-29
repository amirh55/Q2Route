//! Shared widgets preserve caller-owned state and request handlers.
use crate::theme::{self, ButtonKind, MessageKind};
use eframe::egui::{self, Color32, InnerResponse, Response, RichText, Stroke, Ui};

pub fn header(ui: &mut Ui, title: &str, subtitle: &str) -> Response {
    let p = theme::palette(ui);
    let response = ui.label(RichText::new(title).size(26.0).strong().color(p.text));
    if !subtitle.is_empty() {
        ui.label(RichText::new(subtitle).color(p.secondary));
    }
    response
}
pub fn header_actions<R>(
    ui: &mut Ui,
    title: &str,
    subtitle: &str,
    actions: impl FnOnce(&mut Ui) -> R,
) -> InnerResponse<R> {
    ui.vertical(|ui| {
        header(ui, title, subtitle);
        ui.horizontal_wrapped(actions).inner
    })
}
pub fn card<R>(ui: &mut Ui, content: impl FnOnce(&mut Ui) -> R) -> InnerResponse<R> {
    let p = theme::palette(ui);
    egui::Frame::new()
        .fill(p.surface)
        .stroke(Stroke::new(1.0, p.border))
        .corner_radius(theme::CARD_RADIUS)
        .inner_margin(theme::LG)
        .show(ui, |ui| {
            ui.set_min_width((ui.available_width() - 1.0).max(0.0));
            content(ui)
        })
}
pub fn section(ui: &mut Ui, title: &str) -> Response {
    ui.label(RichText::new(title).size(18.0).strong())
}
pub fn stat(ui: &mut Ui, label: &str, value: &str, color: Color32) -> Response {
    ui.vertical(|ui| {
        ui.label(
            RichText::new(label)
                .size(12.0)
                .color(theme::palette(ui).secondary),
        );
        ui.label(RichText::new(value).size(24.0).strong().color(color))
    })
    .inner
}
pub fn button(ui: &mut Ui, text: &str, kind: ButtonKind) -> Response {
    let p = theme::palette(ui);
    let (fill, foreground, border) = match kind {
        ButtonKind::Primary => (p.accent, p.background, p.accent),
        ButtonKind::Secondary => (p.raised, p.text, p.border),
        ButtonKind::Danger => (p.surface, p.error, p.error),
    };
    ui.add(
        egui::Button::new(RichText::new(text).color(foreground))
            .fill(fill)
            .stroke(Stroke::new(1.0, border))
            .corner_radius(theme::CONTROL_RADIUS),
    )
}
pub fn toggle_row(ui: &mut Ui, value: &mut bool, title: &str, description: &str) -> Response {
    let response = ui.checkbox(value, title);
    if !description.is_empty() {
        ui.label(
            RichText::new(description)
                .size(12.0)
                .color(theme::palette(ui).secondary),
        );
    }
    response
}
pub fn status(ui: &mut Ui, text: &str, color: Color32) -> Response {
    ui.horizontal(|ui| {
        let (rect, _) = ui.allocate_exact_size(egui::vec2(8.0, 8.0), egui::Sense::hover());
        ui.painter().circle_filled(rect.center(), 3.0, color);
        ui.label(RichText::new(text).color(color))
    })
    .inner
}
pub fn route_badge(ui: &mut Ui, route: &q2route_core::decide::Route, text: &str) -> Response {
    let color = theme::route_color(theme::palette(ui), route);
    egui::Frame::new()
        .stroke(Stroke::new(1.0, color.gamma_multiply(0.5)))
        .corner_radius(theme::CONTROL_RADIUS)
        .inner_margin(egui::Margin::symmetric(6, 1))
        .show(ui, |ui| {
            ui.add(
                egui::Label::new(RichText::new(text).size(12.0).color(color))
                    .wrap_mode(egui::TextWrapMode::Extend),
            )
        })
        .inner
}
pub fn message(ui: &mut Ui, text: &str, kind: MessageKind) -> Response {
    let p = theme::palette(ui);
    let color = match kind {
        MessageKind::Info => p.accent,
        MessageKind::Success => p.direct,
        MessageKind::Warning => p.warning,
        MessageKind::Error => p.error,
    };
    egui::Frame::new()
        .fill(p.surface)
        .stroke(Stroke::new(1.0, color))
        .corner_radius(theme::CONTROL_RADIUS)
        .inner_margin(theme::SM)
        .show(ui, |ui| ui.label(RichText::new(text).color(color)))
        .inner
}
pub fn empty(ui: &mut Ui, text: &str) -> Response {
    ui.add_space(theme::LG);
    let response = ui.label(RichText::new(text).color(theme::palette(ui).muted));
    ui.add_space(theme::LG);
    response
}
pub fn table_header(ui: &mut Ui, text: &str) -> Response {
    ui.label(
        RichText::new(text)
            .size(12.0)
            .strong()
            .color(theme::palette(ui).secondary),
    )
}
/// Paint a row without allocating an extra row, preserving virtualized table heights.
pub fn table_row(ui: &Ui, rect: egui::Rect, alternate: bool) {
    let p = theme::palette(ui);
    if alternate {
        ui.painter().rect_filled(rect, 0, p.raised);
    }
    ui.painter()
        .hline(rect.x_range(), rect.bottom(), Stroke::new(1.0, p.border));
}
pub fn confirmation<R>(
    ui: &mut Ui,
    text: &str,
    actions: impl FnOnce(&mut Ui) -> R,
) -> InnerResponse<R> {
    card(ui, |ui| {
        message(ui, text, MessageKind::Warning);
        ui.horizontal_wrapped(actions).inner
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn route_badge_never_wraps_in_a_narrow_cell() {
        let ctx = egui::Context::default();
        let mut output = ctx.run_ui(egui::RawInput::default(), |ui| {
            egui::CentralPanel::default().show(ui, |ui| {
                ui.style_mut().wrap_mode = Some(egui::TextWrapMode::Wrap);
                ui.allocate_ui_with_layout(
                    egui::vec2(10.0, 100.0),
                    egui::Layout::top_down(egui::Align::Min),
                    |ui| {
                        let response = route_badge(
                            ui,
                            &q2route_core::decide::Route::Direct,
                            "V2Ray shared route",
                        );
                        assert!(response.rect.width() > 20.0);
                        assert!(response.rect.height() < 25.0);
                    },
                );
            });
        });
        output.textures_delta.clear();
    }
}
