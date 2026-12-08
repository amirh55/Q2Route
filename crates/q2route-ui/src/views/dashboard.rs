//! Dashboard: run status header, banners and one card per group.

use eframe::egui::{self, Color32, RichText};
use q2route_core::config::{Action, Config, Group, ProxyProfile, Rule};
use q2route_core::ipc::{Request, StateSnapshot};

use crate::app::Requests;
use crate::client::Client;
use crate::format_speed;
use crate::theme::{self, widgets, ButtonKind};

/// Normalized chart geometry, independent of the painter and safe for idle traffic.
pub fn sparkline_points(samples: &[u64], width: f32, height: f32) -> Vec<[f32; 2]> {
    let width = width.max(0.0);
    let height = height.max(0.0);
    let scale = samples.iter().copied().max().unwrap_or(0).max(10_000) as f64;
    samples
        .iter()
        .enumerate()
        .map(|(i, &value)| {
            let x = if samples.len() == 1 {
                width
            } else {
                i as f32 * width / (samples.len() - 1) as f32
            };
            [x, height * (1.0 - (value as f64 / scale) as f32)]
        })
        .collect()
}

fn traffic_chart(ui: &mut egui::Ui, up: u64, down: u64) {
    // UI-local memory: no polling, network calls or invented historical samples.
    let id = ui.scope_id().with("traffic_history");
    let now = ui.input(|i| i.time);
    let (mut last, mut samples) = ui.ctx().data_mut(|data| {
        data.get_temp::<(f64, Vec<(u64, u64)>)>(id)
            .unwrap_or((-1.0, vec![]))
    });
    if now - last >= 0.25 || samples.is_empty() {
        last = now;
        samples.push((up, down));
        if samples.len() > 48 {
            samples.remove(0);
        }
        ui.ctx()
            .data_mut(|data| data.insert_temp(id, (last, samples.clone())));
    }
    let p = theme::palette(ui);
    ui.horizontal(|ui| {
        for (label, color) in [("Up", p.upload), ("Down", p.download)] {
            let (key, _) = ui.allocate_exact_size(egui::vec2(14.0, 12.0), egui::Sense::hover());
            ui.painter().line_segment(
                [key.left_center(), key.right_center()],
                egui::Stroke::new(2.0, color),
            );
            ui.label(RichText::new(label).small().color(color));
        }
    });
    let (rect, _) =
        ui.allocate_exact_size(egui::vec2(ui.available_width(), 48.0), egui::Sense::hover());
    ui.painter().line_segment(
        [rect.left_bottom(), rect.right_bottom()],
        egui::Stroke::new(1.0, p.border),
    );
    // Use the same scale for both series to retain their relative magnitudes.
    let scale = samples
        .iter()
        .map(|&(u, d)| u.max(d))
        .max()
        .unwrap_or(0)
        .max(10_000);
    for (upload, color) in [(true, p.upload), (false, p.download)] {
        let values: Vec<u64> = samples
            .iter()
            .map(|&(u, d)| if upload { u } else { d })
            .collect();
        let mut points = sparkline_points(&values, rect.width(), rect.height());
        let local_scale = values.iter().copied().max().unwrap_or(0).max(10_000);
        for point in &mut points {
            point[1] = rect.height()
                - (rect.height() - point[1]) * (local_scale as f64 / scale as f64) as f32;
        }
        let points: Vec<_> = points
            .into_iter()
            .map(|[x, y]| rect.min + egui::vec2(x, y))
            .collect();
        if points.len() > 1 {
            ui.painter()
                .add(egui::Shape::line(points, egui::Stroke::new(1.5, color)));
        }
    }
}

pub const DIRECT: Color32 = Color32::from_rgb(0x2e, 0x8b, 0x57);
pub const PROXY: Color32 = Color32::from_rgb(0x2d, 0x5b, 0xd7);
pub const BLOCK: Color32 = Color32::from_rgb(0xb7, 0x3a, 0x3a);

/// Narrowest a group card is allowed to get before a column is dropped.
const MIN_CARD_WIDTH: f32 = 220.0;
const CARD_SPACING: f32 = 10.0;

/// How many cards fit side by side in `avail` px and the width of each, so the
/// row is filled exactly: `N = max(1, floor((avail + spacing) / (min + spacing)))`.
pub fn card_columns(avail: f32, min: f32, spacing: f32) -> (usize, f32) {
    let avail = avail.max(0.0);
    let n = (((avail + spacing) / (min + spacing)).floor() as usize).max(1);
    (n, (avail - (n - 1) as f32 * spacing) / n as f32)
}

/// `s` without the ASCII `prefix`, matched case-insensitively.
fn strip_prefix_ci<'a>(s: &'a str, prefix: &str) -> Option<&'a str> {
    let n = prefix.len();
    s.get(..n)
        .filter(|h| h.eq_ignore_ascii_case(prefix))
        .map(|_| &s[n..])
}

/// One rule as a line, e.g. `steam.exe + children + port 443`.
pub fn rule_summary(r: &Rule) -> String {
    let mut parts = vec![];
    if !r.apps.is_empty() {
        let apps = r.apps.join(", ");
        parts.push(if r.include_children {
            format!("{apps} + children")
        } else {
            apps
        });
    }
    parts.extend(
        r.domains
            .iter()
            .map(|d| match strip_prefix_ci(d.trim(), "geosite:") {
                Some(code) => format!("GeoSite {}", code.trim().to_uppercase()),
                None => d.clone(),
            }),
    );
    parts.extend(
        r.ips
            .iter()
            .map(|i| match strip_prefix_ci(i.trim(), "geoip:") {
                Some(code) => format!("GeoIP {}", code.trim().to_uppercase()),
                None => i.clone(),
            }),
    );
    if !r.ports.is_empty() {
        parts.push(format!("port {}", r.ports.join(", ")));
    }
    if let Some(p) = r.protocol {
        parts.push(format!("{p:?}").to_uppercase());
    }
    parts.join(" + ")
}

/// What a seeded group is for, when its rules alone don't say it.
pub fn builtin_description(id: &str) -> Option<&'static str> {
    match id {
        "not-iranian" => Some("Non-Iranian sites listed in GeoSite IR by mistake; always proxied"),
        "everything-else" => Some("Anything no other group matches"),
        _ => None,
    }
}

/// Short human summary of a group's rules, e.g. `*.ir` or `steam.exe + children`.
pub fn summary(g: &Group) -> String {
    if g.catch_all {
        return "catch-all".into();
    }
    let rules: Vec<String> = g
        .rules
        .iter()
        .map(rule_summary)
        .filter(|s| !s.is_empty())
        .collect();
    if rules.is_empty() {
        "No rules yet".into()
    } else {
        rules.join("; ")
    }
}

pub fn banner(ui: &mut egui::Ui, fill: Color32, add: impl FnOnce(&mut egui::Ui)) {
    egui::Frame::new()
        .fill(theme::palette(ui).raised)
        .stroke(egui::Stroke::new(1.0, fill))
        .corner_radius(10)
        .inner_margin(12)
        .show(ui, |ui| {
            ui.set_width(ui.available_width());
            ui.horizontal_wrapped(|ui| {
                ui.visuals_mut().override_text_color = Some(theme::palette(ui).text);
                add(ui);
            });
        });
    ui.add_space(8.0);
}

/// Grey banner shown on every page while the pipe is not connected.
pub fn service_banner(ui: &mut egui::Ui) {
    banner(ui, theme::palette(ui).warning, |ui| {
        ui.spacing_mut().item_spacing.x = 0.0;
        ui.label("Service not running. Run ");
        ui.label(RichText::new("q2route-service install").code());
        ui.label(" as administrator.");
    });
}

pub fn profile<'a>(cfg: &'a Config, id: &str) -> Option<&'a ProxyProfile> {
    cfg.proxies.iter().find(|p| p.id == id)
}

/// Names of proxies used by an enabled group that the service reports down.
pub fn down_proxies(s: &StateSnapshot) -> Vec<String> {
    let mut out: Vec<String> = vec![];
    for g in s.config.groups.iter().filter(|g| g.enabled) {
        if let Action::Proxy(id) = &g.action {
            if s.proxy_up.get(id) == Some(&false) {
                let name = profile(&s.config, id).map_or(id.clone(), |p| p.name.clone());
                if !out.contains(&name) {
                    out.push(name);
                }
            }
        }
    }
    out
}

pub fn show(ui: &mut egui::Ui, snap: Option<&StateSnapshot>, client: &Client, req: &mut Requests) {
    let Some(s) = snap else {
        if client.connected() {
            ui.label("Connecting…");
        }
        return;
    };
    if s.running {
        for name in down_proxies(s) {
            banner(ui, theme::palette(ui).block, |ui| {
                ui.label(format!(
                    "Proxy '{name}' is not reachable. Traffic for proxied groups is blocked."
                ));
            });
        }
    }
    widgets::header(ui, "Dashboard", "");
    widgets::card(ui, |ui| {
        header(ui, s, client, req);
        ui.add_space(theme::SM);
        traffic_chart(ui, s.total_up_bps, s.total_down_bps);
    });
    ui.add_space(theme::MD);
    // Cards fill the width in equal columns; one column when the window is narrow.
    let (cols, width) = card_columns(ui.available_width(), MIN_CARD_WIDTH, CARD_SPACING);
    ui.spacing_mut().item_spacing = egui::vec2(CARD_SPACING, CARD_SPACING);
    for row in s.config.groups.chunks(cols) {
        ui.horizontal_top(|ui| {
            for g in row {
                card(ui, s, g, width, client, req);
            }
        });
    }
}

fn header(ui: &mut egui::Ui, s: &StateSnapshot, client: &Client, req: &mut Requests) {
    // Wraps onto further lines instead of overflowing when the window is narrow.
    ui.horizontal_wrapped(|ui| {
        if s.running {
            // Painted dot: "●" is missing from egui's default font.
            let green = theme::palette(ui).direct;
            let (dot, _) = ui.allocate_exact_size(egui::vec2(12.0, 16.0), egui::Sense::hover());
            ui.painter().circle_filled(dot.center(), 5.0, green);
            ui.label(RichText::new("Running").strong().size(16.0).color(green));
            if widgets::button(ui, "Stop", ButtonKind::Danger).clicked() {
                req.send(client, Request::Stop);
            }
        } else {
            ui.label(
                RichText::new(if s.kill_switch_active {
                    "Stopped: internet blocked by kill switch"
                } else {
                    "Stopped: all traffic direct"
                })
                .strong()
                .size(16.0)
                .color(theme::palette(ui).muted),
            );
            if widgets::button(ui, "Start", ButtonKind::Primary).clicked() {
                req.send(client, Request::Start);
            }
        }
        ui.separator();
        let default = profile(&s.config, &s.config.default_proxy)
            .map_or(s.config.default_proxy.clone(), |p| {
                format!("{} ({}:{})", p.name, p.host, p.port)
            });
        ui.weak(format!("Default: {default}"));
        ui.separator();
        ui.weak(format!(
            "Up {}  Down {}",
            format_speed(s.total_up_bps),
            format_speed(s.total_down_bps)
        ));
    });
}

/// The catch-all cannot be disabled (Ruling R18), so its card has no
/// Enabled checkbox.
pub fn has_enabled_toggle(g: &Group) -> bool {
    !g.catch_all
}

/// `width` is the card's outer width (frame margins included).
fn card(
    ui: &mut egui::Ui,
    s: &StateSnapshot,
    g: &Group,
    width: f32,
    client: &Client,
    req: &mut Requests,
) {
    let frame = egui::Frame::new()
        .fill(theme::palette(ui).surface)
        .stroke(egui::Stroke::new(1.0, theme::palette(ui).border))
        .corner_radius(10)
        .inner_margin(12);
    frame.show(ui, |ui| {
        ui.set_width((width - frame.total_margin().sum().x).max(0.0));
        ui.vertical(|ui| {
            ui.horizontal(|ui| {
                let mut enabled = g.enabled;
                if has_enabled_toggle(g)
                    && ui
                        .checkbox(&mut enabled, "")
                        .on_hover_text("Enabled")
                        .changed()
                {
                    req.send(
                        client,
                        Request::SetGroupEnabled {
                            group_id: g.id.clone(),
                            enabled,
                        },
                    );
                }
                ui.add(egui::Label::new(RichText::new(&g.name).strong().size(15.0)).truncate());
            });
            // One line, ellipsised; the full text is in the tooltip. Built-in
            // groups whose rules don't explain themselves show what they are.
            let sum = summary(g);
            let line = builtin_description(&g.id).unwrap_or(&sum);
            // Half a point of slack: egui's "…" can overshoot by a fraction.
            let w = (ui.available_width() - 0.5).max(0.0);
            ui.scope(|ui| {
                ui.set_max_width(w);
                ui.add(egui::Label::new(RichText::new(line).weak()).truncate())
            })
            .inner
            .on_hover_text(match builtin_description(&g.id) {
                Some(d) => format!(
                    "{d}
Rules: {sum}"
                ),
                None => sum.clone(),
            });
            let stats = s.groups.get(&g.id);
            let (up, down) = stats.map_or((0, 0), |st| (st.up_bps, st.down_bps));
            ui.weak(format!(
                "Up {}  Down {}",
                format_speed(up),
                format_speed(down)
            ));
            ui.add_space(4.0);
            action_switch(ui, s, g, client, req);
        });
    });
}

pub fn action_switch(
    ui: &mut egui::Ui,
    s: &StateSnapshot,
    g: &Group,
    client: &Client,
    req: &mut Requests,
) {
    let mut set = |a: Action| {
        req.send(
            client,
            Request::SetGroupAction {
                group_id: g.id.clone(),
                action: a,
            },
        )
    };
    let fallback = if profile(&s.config, &s.config.default_proxy).is_some() {
        Some(s.config.default_proxy.clone())
    } else {
        s.config.proxies.first().map(|p| p.id.clone())
    };
    // Segments shrink (down to 48 px) so the three always fit a narrow card.
    let avail = ui.available_width();
    let seg_w = ((avail - 2.0 * ui.spacing().item_spacing.x) / 3.0).clamp(48.0, 70.0);
    let palette = theme::palette(ui);
    ui.horizontal(|ui| {
        // Keep label padding inside the computed segment width, even at 220 px.
        ui.spacing_mut().button_padding.x = 6.0;
        let seg = |ui: &mut egui::Ui, on: bool, text: &str, color: Color32| {
            let b = egui::Button::new(RichText::new(text).color(if on {
                color
            } else {
                palette.secondary
            }))
            .fill(if on { palette.raised } else { palette.surface })
            .stroke(egui::Stroke::new(
                1.0,
                if on { color } else { palette.border },
            ))
            .min_size(egui::vec2(seg_w, 28.0));
            ui.add(b).clicked() && !on
        };
        if seg(ui, g.action == Action::Direct, "Direct", palette.direct) {
            set(Action::Direct);
        }
        let is_proxy = matches!(g.action, Action::Proxy(_));
        ui.add_enabled_ui(is_proxy || fallback.is_some(), |ui| {
            if seg(ui, is_proxy, "Proxy", palette.proxy) {
                if let Some(id) = fallback.clone() {
                    set(Action::Proxy(id));
                }
            }
        });
        if seg(ui, g.action == Action::Block, "Block", palette.block) {
            set(Action::Block);
        }
    });
    if let Action::Proxy(current) = &g.action {
        let name = profile(&s.config, current).map_or(current.clone(), |p| p.name.clone());
        egui::ComboBox::from_id_salt(("proxy", &g.id))
            .selected_text(name)
            .width((avail - 20.0).clamp(60.0, 230.0))
            .show_ui(ui, |ui| {
                for p in &s.config.proxies {
                    if ui.selectable_label(&p.id == current, &p.name).clicked() && &p.id != current
                    {
                        set(Action::Proxy(p.id.clone()));
                    }
                }
            });
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sparkline_handles_empty_idle_and_extreme_samples() {
        assert!(sparkline_points(&[], 100.0, 30.0).is_empty());
        assert_eq!(sparkline_points(&[0], 100.0, 30.0), vec![[100.0, 30.0]]);
        let points = sparkline_points(&[0, u64::MAX], 100.0, 30.0);
        assert_eq!(points, vec![[0.0, 30.0], [100.0, 0.0]]);
        for p in sparkline_points(&[1, 2, 3], -1.0, -2.0) {
            assert_eq!(p, [0.0, 0.0]);
        }
    }

    #[test]
    fn group_card_rows_stay_inside_available_width() {
        let ctx = egui::Context::default();
        theme::apply(&ctx, true);
        let s = StateSnapshot {
            running: true,
            kill_switch_active: false,
            kill_switch_skipped_apps: vec![],
            config: Config::seed(),
            groups: Default::default(),
            proxy_up: Default::default(),
            total_up_bps: 0,
            total_down_bps: 0,
            proxy_servers: vec![],
        };
        let (client, _) = Client::preview(s.clone(), |_| q2route_core::ipc::Response::Ok);
        for width in [300.0, 520.0, 1000.0, 1200.0] {
            let mut output = ctx.run_ui(
                egui::RawInput {
                    screen_rect: Some(egui::Rect::from_min_size(
                        egui::Pos2::ZERO,
                        egui::vec2(width, 700.0),
                    )),
                    ..Default::default()
                },
                |ui| {
                    egui::CentralPanel::default().show(ui, |ui| {
                        ui.spacing_mut().item_spacing.x = CARD_SPACING;
                        let edge = ui.max_rect().right();
                        let (cols, width) =
                            card_columns(ui.available_width(), MIN_CARD_WIDTH, CARD_SPACING);
                        let row = ui.horizontal_top(|ui| {
                            for g in s.config.groups.iter().take(cols) {
                                card(ui, &s, g, width, &client, &mut Requests::default());
                            }
                        });
                        assert!(
                            row.response.rect.right() <= edge + 0.1,
                            "row right {} exceeds {}",
                            row.response.rect.right(),
                            edge
                        );
                    });
                },
            );
            output.textures_delta.clear();
        }
    }

    #[test]
    fn seed_summaries() {
        let cfg = Config::seed();
        let s: Vec<String> = cfg.groups.iter().map(summary).collect();
        assert_eq!(
            s,
            [
                "*.co.com + *.pe.hu + *.info.com + *.f.com",
                "*.ir + GeoSite IR; GeoIP IR",
                "steam.exe + children; GeoSite STEAM",
                "No rules yet",
                "catch-all"
            ]
        );
    }

    #[test]
    fn rule_summary_geosite_attr() {
        let rule = Rule {
            domains: vec!["geosite:ads@ads".into()],
            ..Rule::default()
        };
        assert_eq!(rule_summary(&rule), "GeoSite ADS@ADS");
    }

    #[test]
    fn rule_summary_geo_prefix_is_case_insensitive() {
        let rule = Rule {
            domains: vec!["GEOSITE:ir".into()],
            ips: vec!["GEOIP:ir".into()],
            ..Rule::default()
        };
        assert_eq!(rule_summary(&rule), "GeoSite IR + GeoIP IR");
        let rule = Rule {
            domains: vec!["GEOSITE:ir".into()],
            ..Rule::default()
        };
        assert_eq!(rule_summary(&rule), "GeoSite IR");
        let rule = Rule {
            ips: vec!["GEOIP:ir".into()],
            ..Rule::default()
        };
        assert_eq!(rule_summary(&rule), "GeoIP IR");
    }

    #[test]
    fn card_columns_math() {
        let c = |a| card_columns(a, 220.0, 10.0);
        assert_eq!(c(0.0), (1, 0.0));
        assert_eq!(c(-5.0), (1, 0.0));
        assert_eq!(c(180.0), (1, 180.0)); // narrower than min: one shrunken column
        assert_eq!(c(340.0), (1, 340.0));
        assert_eq!(c(449.0), (1, 449.0));
        assert_eq!(c(450.0), (2, 220.0)); // exactly two minimum cards
        assert_eq!(c(500.0), (2, 245.0));
        assert_eq!(c(1000.0), (4, 242.5));
        for a in [100.0, 333.0, 690.0, 777.0, 1234.0, 2000.0] {
            let (n, w) = c(a);
            assert!((n as f32 * w + (n - 1) as f32 * 10.0 - a).abs() < 0.01);
        }
    }

    #[test]
    fn catch_all_has_no_enabled_toggle() {
        let cfg = Config::seed();
        let shown: Vec<bool> = cfg.groups.iter().map(has_enabled_toggle).collect();
        assert_eq!(shown, [true, true, true, true, false]);
    }
}
