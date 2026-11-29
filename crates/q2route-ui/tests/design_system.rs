use q2route_ui::theme::{compact_navigation, contrast_ratio, Palette};

#[test]
fn accessible_semantic_text_in_both_themes() {
    for p in [Palette::DARK, Palette::LIGHT] {
        for fg in [
            p.text,
            p.secondary,
            p.muted,
            p.accent,
            p.direct,
            p.block,
            p.warning,
        ] {
            for bg in [p.background, p.surface] {
                assert!(contrast_ratio(fg, bg) >= 4.5, "{fg:?} on {bg:?}");
            }
        }
    }
}

#[test]
fn all_pages_have_distinct_named_icons() {
    use q2route_ui::{app::Page, icons::Icon};
    let names: std::collections::HashSet<_> = Page::ALL.into_iter().map(Icon::for_page).collect();
    assert_eq!(names.len(), 9);
}

#[test]
fn theme_and_widgets_render_without_platform_access() {
    use eframe::egui;
    use q2route_ui::{icons::Icon, settings::Theme, theme, widgets};
    for selected in [Theme::Dark, Theme::Light, Theme::System] {
        let ctx = egui::Context::default();
        theme::apply(&ctx, selected);
        let mut output = ctx.run_ui(egui::RawInput::default(), |ui| {
            egui::CentralPanel::default().show(ui, |ui| {
                widgets::header(ui, "Heading", "Description");
                widgets::card(ui, |ui| {
                    widgets::section(ui, "Section");
                    widgets::stat(ui, "Traffic", "1 KB/s", theme::palette(ui).accent);
                    let mut on = false;
                    widgets::toggle_row(ui, &mut on, "Toggle", "Help");
                    for kind in [
                        theme::ButtonKind::Primary,
                        theme::ButtonKind::Secondary,
                        theme::ButtonKind::Danger,
                    ] {
                        widgets::button(ui, "Action", kind);
                    }
                    for kind in [
                        theme::MessageKind::Info,
                        theme::MessageKind::Success,
                        theme::MessageKind::Warning,
                        theme::MessageKind::Error,
                    ] {
                        widgets::message(ui, "Message", kind);
                    }
                    widgets::route_badge(ui, &q2route_core::decide::Route::Direct, "Direct");
                    for page in q2route_ui::app::Page::ALL {
                        Icon::for_page(page).show(ui, theme::palette(ui).text);
                    }
                });
            });
        });
        output.textures_delta.clear();
        assert!(!output.shapes.is_empty());
    }
}

#[test]
fn compact_navigation_switches_at_640_points() {
    assert!(compact_navigation(639.0));
    assert!(!compact_navigation(640.0));
}
