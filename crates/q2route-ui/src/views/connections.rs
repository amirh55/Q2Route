//! Connections: live table of active and recently ended connections, with
//! an add-to-group context menu.

use std::collections::HashSet;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use super::conn_groups::{AppGroup, GroupCache, GroupKey, VisibleRow};

use eframe::egui::{self, RichText};
use q2route_core::config::{GroupId, Rule};
use q2route_core::decide::Route;
use q2route_core::ipc::{ConnInfo, Request, Response, StateSnapshot};
use q2route_core::suggest::{app_rule, domain_patterns, ip_patterns};
use tokio::sync::oneshot;

use crate::app::Requests;
use crate::client::Client;
use crate::theme::{self, widgets};
use crate::views::dashboard;

const POLL: Duration = Duration::from_secs(1);
const ROW_HEIGHT: f32 = theme::ROW_HEIGHT;

#[cfg(test)]
#[test]
fn connection_rows_use_design_system_height() {
    assert_eq!(ROW_HEIGHT, 28.0);
}
/// Column widths: App, PID, Destination, Proto, Route, Group, Why, up, down, Duration.
const COLS: [f32; 10] = [
    110.0, 50.0, 250.0, 40.0, 90.0, 100.0, 130.0, 62.0, 62.0, 90.0,
];
const HEADERS: [&str; 10] = [
    "App",
    "PID",
    "Destination",
    "Proto",
    "Route",
    "Group",
    "Why",
    "Up",
    "Down",
    "Duration",
];

#[derive(Clone, Debug, PartialEq)]
pub struct Filter {
    pub text: String,
    pub active_only: bool,
}

impl Default for Filter {
    fn default() -> Self {
        Filter {
            text: String::new(),
            active_only: true,
        }
    }
}

/// Connections matching the filter; text is matched case-insensitively
/// against exe, domain, destination IP and group id.
pub fn filter<'a>(conns: &'a [ConnInfo], f: &Filter) -> Vec<&'a ConnInfo> {
    let needle = f.text.trim().to_lowercase();
    conns
        .iter()
        .filter(|c| !(f.active_only && c.ended_ms.is_some()))
        .filter(|c| {
            needle.is_empty()
                || [
                    Some(c.exe.as_str()),
                    c.domain.as_deref(),
                    c.group_id.as_deref(),
                ]
                .into_iter()
                .flatten()
                .any(|s| s.to_lowercase().contains(&needle))
                || c.dst.ip().to_string().contains(&needle)
        })
        .collect()
}

pub fn route_label(r: &Route) -> String {
    match r {
        Route::Direct => "Direct".into(),
        Route::Block => "Block".into(),
        Route::Proxy(id) => format!("Proxy ({id})"),
    }
}

pub fn human_bytes(n: Option<u64>) -> String {
    let Some(n) = n else { return "\u{2014}".into() };
    if n < 1024 {
        return format!("{n} B");
    }
    let mut v = n as f64;
    let mut unit = "B";
    for u in ["KB", "MB", "GB", "TB"] {
        v /= 1024.0;
        unit = u;
        if v < 1024.0 {
            break;
        }
    }
    format!("{v:.1} {unit}")
}

pub fn duration_label(ms: u64) -> String {
    let s = ms / 1000;
    match s {
        0..=59 => format!("{s}s"),
        60..=3599 => format!("{}m {:02}s", s / 60, s % 60),
        _ => format!("{}h {:02}m", s / 3600, s % 3600 / 60),
    }
}

/// Whether the next poll may go out: nothing in flight and the last send is
/// at least `POLL` ago (or there was none).
fn due(in_flight: bool, since_last: Option<Duration>) -> bool {
    !in_flight && since_last.is_none_or(|d| d >= POLL)
}

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_millis() as u64)
}

#[derive(Default, Clone, Copy, PartialEq, Eq, Debug)]
enum ViewMode {
    #[default]
    ByApp,
    AllConnections,
}

#[derive(Default)]
pub struct ConnectionsView {
    mode: ViewMode,
    expanded: HashSet<GroupKey>,
    cache: GroupCache,
    generation: u64,
    filter: Filter,
    conns: Vec<ConnInfo>,
    pending: Option<oneshot::Receiver<Response>>,
    /// A received list held back while a context menu is open, so the row
    /// under the pointer cannot change between aiming and clicking.
    incoming: Option<Vec<ConnInfo>>,
    last_sent: Option<Instant>,
}

impl ConnectionsView {
    /// Synthetic data only; preview clients never poll IPC.
    pub fn preview(conns: Vec<ConnInfo>) -> Self {
        let mut view = Self::default();
        view.replace_connections(conns);
        view
    }

    /// Synthetic preview state: show an expanded app including ended children.
    pub fn preview_expand_first(&mut self) {
        self.filter.active_only = false;
        self.cache
            .update(&self.conns, self.generation, &self.filter, &self.expanded);
        if let Some(group) = self.cache.groups.first() {
            self.expanded.insert(group.key.clone());
        }
    }

    /// Called only on a received refresh, not every paint frame.
    fn replace_connections(&mut self, conns: Vec<ConnInfo>) -> bool {
        if self.conns == conns {
            return false;
        }
        self.conns = conns;
        self.generation = self.generation.wrapping_add(1);
        true
    }

    /// Collects a finished poll and sends the next one when due.
    fn poll(&mut self, ctx: &egui::Context, client: &Client, req: &mut Requests) {
        if let Some(rx) = self.pending.as_mut() {
            match rx.try_recv() {
                Ok(Response::Connections(v)) => {
                    self.incoming = Some(v);
                    self.pending = None;
                }
                Ok(Response::Error(e)) => {
                    // The app already shows a banner while disconnected.
                    if e != "disconnected" && req.last_error.as_ref() != Some(&e) {
                        req.last_error = Some(e);
                    }
                    self.pending = None;
                }
                Ok(_) | Err(oneshot::error::TryRecvError::Closed) => self.pending = None,
                Err(oneshot::error::TryRecvError::Empty) => {}
            }
        }
        if self.incoming.is_some() && !egui::Popup::is_any_open(ctx) {
            let incoming = self.incoming.take().unwrap_or_default();
            self.replace_connections(incoming);
        }
        if due(self.pending.is_some(), self.last_sent.map(|t| t.elapsed())) {
            self.pending = Some(client.send(Request::GetConnections));
            self.last_sent = Some(Instant::now());
        }
    }

    pub fn show(
        &mut self,
        ui: &mut egui::Ui,
        snap: Option<&StateSnapshot>,
        client: &Client,
        req: &mut Requests,
    ) {
        widgets::header(ui, "Connections", "");
        if !client.is_preview() {
            self.poll(ui.ctx(), client, req);
        }
        ui.horizontal_wrapped(|ui| {
            ui.label("Search:");
            ui.add(
                egui::TextEdit::singleline(&mut self.filter.text)
                    .desired_width(ui.available_width().min(COLS[2])),
            );
            ui.checkbox(&mut self.filter.active_only, "Active only");
        });
        ui.horizontal(|ui| {
            ui.selectable_value(&mut self.mode, ViewMode::ByApp, "By app");
            ui.selectable_value(&mut self.mode, ViewMode::AllConnections, "All connections");
        });
        self.cache
            .update(&self.conns, self.generation, &self.filter, &self.expanded);
        if self.mode == ViewMode::ByApp {
            ui.horizontal(|ui| {
                if ui.small_button("Expand all").clicked() {
                    self.expanded
                        .extend(self.cache.groups.iter().map(|g| g.key.clone()));
                }
                if ui.small_button("Collapse all").clicked() {
                    self.expanded.clear();
                }
            });
            self.cache
                .update(&self.conns, self.generation, &self.filter, &self.expanded);
        }
        ui.label(format!("{} connections shown", self.cache.filtered.len()));
        ui.separator();
        ui.spacing_mut().item_spacing.x = theme::SM;
        let now = now_ms();
        let scroll_h = (ui.available_height() - theme::XL).max(ROW_HEIGHT);
        let grouped = self.mode == ViewMode::ByApp;
        // Both views virtualize fixed-height rows. Only visible rows format labels.
        let flat_rows = &self.cache.filtered;
        let len = if grouped {
            self.cache.rows.len()
        } else {
            flat_rows.len()
        };
        let mut toggled = None;
        egui::ScrollArea::horizontal()
            .id_salt("connections_table")
            .show(ui, |ui| {
                // Reserve the full table before laying out cells. Otherwise the last
                // cell inherits the viewport's remaining width and truncates even
                // though the outer scroll area supports horizontal scrolling.
                ui.set_min_width(COLS.iter().sum::<f32>() + theme::SM * (COLS.len() - 1) as f32);
                ui.horizontal(|ui| {
                    for (h, w) in HEADERS.iter().zip(COLS) {
                        ui.add_sized(
                            [w, ROW_HEIGHT],
                            egui::Label::new(RichText::new(*h).strong()),
                        );
                    }
                });
                egui::ScrollArea::vertical()
                    .id_salt(("connections_rows", grouped))
                    .auto_shrink([true, false])
                    .max_height((scroll_h - ROW_HEIGHT - theme::MD).max(ROW_HEIGHT))
                    .show_rows(ui, ROW_HEIGHT, len, |ui, range| {
                        // Explicit row height prevents long paths from breaking virtualization.
                        for index in range {
                            if grouped {
                                match &self.cache.rows[index] {
                                    VisibleRow::Parent(group) => {
                                        let g = &self.cache.groups[*group];
                                        if parent_row(
                                            ui,
                                            g,
                                            self.expanded.contains(&g.key),
                                            snap,
                                            client,
                                            req,
                                        ) {
                                            toggled = Some(g.key.clone());
                                        }
                                    }
                                    VisibleRow::Child(child) => {
                                        if let Some(request) = row(
                                            ui,
                                            &self.conns[*child],
                                            snap,
                                            now,
                                            client,
                                            req,
                                            true,
                                        ) {
                                            req.send(client, request);
                                        }
                                    }
                                }
                            } else if let Some(request) = row(
                                ui,
                                &self.conns[flat_rows[index]],
                                snap,
                                now,
                                client,
                                req,
                                false,
                            ) {
                                req.send(client, request);
                            }
                        }
                    });
            });
        if let Some(key) = toggled {
            if !self.expanded.remove(&key) {
                self.expanded.insert(key);
            }
        }
        ui.weak("Block internet applies live. Allow disables the exact app rule and restores normal routing.");
    }
}

fn parent_row(
    ui: &mut egui::Ui,
    g: &AppGroup,
    expanded: bool,
    snap: Option<&StateSnapshot>,
    client: &Client,
    req: &mut Requests,
) -> bool {
    let route = match &g.route {
        None => "Mixed".into(),
        Some(Route::Proxy(id)) => snap
            .and_then(|s| dashboard::profile(&s.config, id))
            .map_or_else(|| format!("Proxy ({id})"), |p| p.name.clone()),
        Some(route) => route_label(route),
    };
    let cells = [
        g.exe.clone(),
        g.key.pid.to_string(),
        format!("{} active / {} total", g.active, g.total),
        String::new(),
        route,
        String::new(),
        String::new(),
        human_bytes(g.up),
        human_bytes(g.down),
        // Same unit as the children's Duration column: age of the newest connection.
        duration_label(now_ms().saturating_sub(g.newest_ms)),
    ];
    let inner = ui.horizontal(|ui| {
        for (i, (text, width)) in cells.into_iter().zip(COLS).enumerate() {
            let response = ui
                .allocate_ui_with_layout(
                    egui::vec2(width, ROW_HEIGHT),
                    egui::Layout::left_to_right(egui::Align::Center),
                    |ui| {
                        ui.set_min_width(width);
                        if i == 0 {
                            let (rect, _) = ui
                                .allocate_exact_size(egui::vec2(10.0, 10.0), egui::Sense::hover());
                            let c = rect.center();
                            let points = if expanded {
                                vec![
                                    c + egui::vec2(-4.0, -2.0),
                                    c + egui::vec2(4.0, -2.0),
                                    c + egui::vec2(0.0, 3.0),
                                ]
                            } else {
                                vec![
                                    c + egui::vec2(-2.0, -4.0),
                                    c + egui::vec2(3.0, 0.0),
                                    c + egui::vec2(-2.0, 4.0),
                                ]
                            };
                            ui.painter().add(egui::Shape::convex_polygon(
                                points,
                                theme::palette(ui).secondary,
                                egui::Stroke::NONE,
                            ));
                            crate::app_icons::show(ui, &g.exe_path);
                        }
                        if i == 4 {
                            if let Some(route) = &g.route {
                                widgets::route_badge(ui, route, &text);
                            } else {
                                widgets::status(ui, &text, theme::palette(ui).secondary);
                            }
                        } else {
                            let text = RichText::new(text).strong();
                            let text = if matches!(i, 1 | 7..=9) {
                                text.monospace()
                            } else {
                                text
                            };
                            ui.add(egui::Label::new(text).truncate());
                        }
                    },
                )
                .response;
            if i == 0 {
                response.on_hover_text(&g.exe_path);
            } else if i == 9 {
                response.on_hover_text("Time since this app's newest connection started");
            }
        }
    });
    let response = ui.interact(
        inner.response.rect,
        ui.make_persistent_id(("app_parent", &g.key)),
        egui::Sense::click(),
    );
    row_finish(ui, &response);
    response.context_menu(|ui| internet_menu(ui, &g.exe, &g.exe_path, snap.is_some(), client, req));
    response.clicked()
}

fn row_finish(ui: &egui::Ui, response: &egui::Response) {
    let palette = theme::palette(ui);
    if response.hovered() {
        ui.painter().rect_stroke(
            response.rect,
            egui::CornerRadius::ZERO,
            egui::Stroke::new(
                ui.visuals().widgets.noninteractive.bg_stroke.width,
                palette.border,
            ),
            egui::StrokeKind::Inside,
        );
    }
    ui.painter().hline(
        response.rect.x_range(),
        response.rect.bottom(),
        egui::Stroke::new(
            ui.visuals().widgets.noninteractive.bg_stroke.width,
            palette.border,
        ),
    );
}

fn group_name(snap: Option<&StateSnapshot>, c: &ConnInfo) -> String {
    let Some(id) = c.group_id.as_ref() else {
        return "\u{2014}".into();
    };
    snap.and_then(|s| s.config.groups.iter().find(|g| &g.id == id))
        .map_or(id.clone(), |g| g.name.clone())
}

/// One table row; returns the (group, rule) picked in its context menu.
fn row(
    ui: &mut egui::Ui,
    c: &ConnInfo,
    snap: Option<&StateSnapshot>,
    now: u64,
    client: &Client,
    req: &mut Requests,
    indent: bool,
) -> Option<Request> {
    let ended = c.ended_ms.is_some();
    let dest = match &c.domain {
        Some(d) => format!("{d} {}", c.dst),
        None => c.dst.to_string(),
    };
    let route = match (&c.route, snap) {
        (Route::Proxy(id), Some(s)) => dashboard::profile(&s.config, id)
            .map_or_else(|| route_label(&c.route), |p| format!("Proxy ({})", p.name)),
        _ => route_label(&c.route),
    };
    let proto = format!("{:?}", c.proto).to_uppercase();
    let dur = duration_label(c.ended_ms.unwrap_or(now).saturating_sub(c.started_ms));
    let cells = [
        c.exe.clone(),
        c.pid.to_string(),
        dest,
        proto,
        route,
        group_name(snap, c),
        c.reason.clone(),
        human_bytes(c.up),
        human_bytes(c.down),
        dur,
    ];
    let inner = ui.horizontal(|ui| {
        for (i, (text, w)) in cells.into_iter().zip(COLS).enumerate() {
            ui.allocate_ui_with_layout(
                egui::vec2(w, ROW_HEIGHT),
                egui::Layout::left_to_right(egui::Align::Center),
                |ui| {
                    ui.set_min_width(w);
                    if i == 4 {
                        widgets::route_badge(ui, &c.route, &text);
                    } else {
                        if i == 0 && indent {
                            ui.add_space(theme::LG);
                        }
                        // Flat list: each row shows its app's icon; under a
                        // parent the icon is already on the parent row.
                        if i == 0 && !indent {
                            crate::app_icons::show(ui, &c.exe_path);
                        }
                        let mut t = RichText::new(text);
                        if ended {
                            t = t.color(theme::palette(ui).muted);
                        } else if indent {
                            t = t.color(theme::palette(ui).secondary);
                        }
                        if matches!(i, 1 | 7..=9) {
                            t = t.monospace();
                        }
                        ui.add(egui::Label::new(t).truncate());
                    }
                },
            );
        }
    });
    let resp = ui.interact(
        inner.response.rect,
        ui.make_persistent_id(("conn_row", c.id)),
        egui::Sense::click(),
    );
    row_finish(ui, &resp);
    let mut pick = None;
    resp.context_menu(|ui| pick = menu(ui, c, snap, client, req));
    pick
}

fn group_items(
    ui: &mut egui::Ui,
    snap: Option<&StateSnapshot>,
    rule: &Rule,
    pick: &mut Option<(GroupId, Rule)>,
) {
    let Some(s) = snap else { return };
    for g in s.config.groups.iter().filter(|g| !g.catch_all) {
        if ui.button(&g.name).clicked() {
            *pick = Some((g.id.clone(), rule.clone()));
            ui.close();
        }
    }
}

/// Shared M14 exact-path controls for both connection and process rows.
fn internet_menu(
    ui: &mut egui::Ui,
    exe: &str,
    path: &str,
    available: bool,
    client: &Client,
    req: &mut Requests,
) {
    if available {
        let known = super::app_rules::exact_exe(path);
        let mut allow = None;
        ui.add_enabled_ui(known && client.connected() && req.app_rules_ready(), |ui| {
            if ui.button(format!("Block internet for {}", exe)).clicked() {
                allow = Some(false);
            }
            if ui.button(format!("Allow internet for {}", exe)).clicked() {
                allow = Some(true);
            }
        })
        .response
        .on_hover_text(if known {
            path
        } else {
            "Full executable path is unavailable"
        });
        if let Some(allow) = allow {
            let mut rules = req.app_rules().to_vec();
            if super::app_rules::set_internet(&mut rules, path, allow).is_ok() {
                ui.close();
                req.write_app_rules(rules, |r| client.send(r));
                return;
            }
        }
        if !req.app_rules_ready() {
            ui.weak("Waiting for service state…");
        }
        ui.separator();
    }
}

fn menu(
    ui: &mut egui::Ui,
    c: &ConnInfo,
    snap: Option<&StateSnapshot>,
    client: &Client,
    req: &mut Requests,
) -> Option<Request> {
    internet_menu(ui, &c.exe, &c.exe_path, snap.is_some(), client, req);
    let mut pick = None;
    if let Some(rule) = app_rule(&c.exe) {
        let label = if rule.include_children {
            format!("Add {} (and apps it starts) to group", c.exe)
        } else {
            format!("Add {} to group", c.exe)
        };
        ui.menu_button(label, |ui| group_items(ui, snap, &rule, &mut pick));
    }
    let domains = c.domain.as_deref().map(domain_patterns).unwrap_or_default();
    if !domains.is_empty() {
        ui.menu_button("Add domain to group", |ui| {
            for p in domains {
                ui.menu_button(p.clone(), |ui| {
                    let rule = Rule {
                        domains: vec![p],
                        ..Rule::default()
                    };
                    group_items(ui, snap, &rule, &mut pick)
                });
            }
        });
    }
    let ips = ip_patterns(c.dst.ip());
    if !ips.is_empty() {
        ui.menu_button("Add IP to group", |ui| {
            for p in ips {
                ui.menu_button(p.clone(), |ui| {
                    let rule = Rule {
                        ips: vec![p],
                        ..Rule::default()
                    };
                    group_items(ui, snap, &rule, &mut pick)
                });
            }
        });
    }
    pick.map(|(group_id, rule)| Request::AddRule { group_id, rule })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn preview_expansion_includes_ended_children() {
        let mut view = ConnectionsView::preview(vec![
            conn("demo.exe", None, "127.0.0.1:443", None, false),
            conn("demo.exe", None, "127.0.0.1:443", None, true),
        ]);
        view.preview_expand_first();
        view.cache
            .update(&view.conns, view.generation, &view.filter, &view.expanded);
        assert!(!view.filter.active_only);
        assert_eq!(view.expanded.len(), 1);
        assert_eq!(view.cache.rows.len(), 3);
    }

    #[test]
    fn duration_is_fully_visible_after_horizontal_scroll_at_1200px() {
        for mode in [ViewMode::ByApp, ViewMode::AllConnections] {
            let ctx = egui::Context::default();
            theme::apply(&ctx, crate::settings::Theme::Dark);
            let (client, _) = Client::preview(crate::preview::snapshot(), |_| Response::Ok);
            let mut req = Requests::default();
            let mut c = conn("demo.exe", None, "127.0.0.1:443", None, true);
            c.ended_ms = Some(11_640_000);
            let mut view = ConnectionsView::preview(vec![c]);
            view.filter.active_only = false;
            view.mode = mode;
            let mut output = None;
            for frame in 0..4 {
                output = Some(ctx.run_ui(
                    egui::RawInput {
                        screen_rect: Some(egui::Rect::from_min_size(
                            egui::Pos2::ZERO,
                            egui::vec2(1200.0, 800.0),
                        )),
                        events: if frame == 1 {
                            vec![
                                egui::Event::PointerMoved(egui::pos2(700.0, 350.0)),
                                egui::Event::MouseWheel {
                                    unit: egui::MouseWheelUnit::Point,
                                    delta: egui::vec2(-10_000.0, 0.0),
                                    phase: egui::TouchPhase::Move,
                                    source: egui::MouseWheelSource::Unknown,
                                    modifiers: egui::Modifiers::NONE,
                                },
                            ]
                        } else {
                            vec![]
                        },
                        ..Default::default()
                    },
                    |ui| {
                        egui::Panel::left("sidebar")
                            .exact_size(220.0)
                            .show(ui, |_| {});
                        egui::CentralPanel::default().show(ui, |ui| {
                            view.show(ui, None, &client, &mut req);
                        });
                    },
                ));
                output.as_mut().unwrap().textures_delta.clear();
            }
            let output = output.unwrap();
            for needle in if mode == ViewMode::AllConnections {
                vec!["Duration", "3h 14m"]
            } else {
                vec!["Duration"]
            } {
                let shape = output
                    .shapes
                    .iter()
                    .find_map(|shape| match &shape.shape {
                        egui::Shape::Text(text) if text.galley.job.text == needle => {
                            Some((shape.clip_rect, text))
                        }
                        _ => None,
                    })
                    .unwrap_or_else(|| panic!("missing {needle} in {mode:?}"));
                assert!(!shape.1.galley.elided, "{needle} truncated in {mode:?}");
                let rect = shape.1.galley.rect.translate(shape.1.pos.to_vec2());
                assert!(
                    shape.0.contains_rect(rect),
                    "{needle} clipped in {mode:?}: {rect:?} vs {:?}",
                    shape.0
                );
            }
        }
    }

    #[test]
    fn ended_connection_text_is_weaker_than_active_children() {
        for selected in [crate::settings::Theme::Dark, crate::settings::Theme::Light] {
            let ctx = egui::Context::default();
            theme::apply(&ctx, selected);
            let (client, _) = Client::preview(crate::preview::snapshot(), |_| Response::Ok);
            let mut req = Requests::default();
            let mut active = conn("active.exe", None, "127.0.0.1:443", None, false);
            let mut ended = active.clone();
            ended.exe = "ended.exe".into();
            ended.id = 2;
            ended.ended_ms = Some(10);
            active.id = 1;
            let mut output = ctx.run_ui(egui::RawInput::default(), |ui| {
                egui::CentralPanel::default().show(ui, |ui| {
                    row(ui, &active, None, 100, &client, &mut req, true);
                    row(ui, &ended, None, 100, &client, &mut req, true);
                });
            });
            output.textures_delta.clear();
            let color = |name: &str| {
                output
                    .shapes
                    .iter()
                    .find_map(|shape| match &shape.shape {
                        egui::Shape::Text(text) if text.galley.job.text == name => {
                            Some(text.galley.job.sections[0].format.color)
                        }
                        _ => None,
                    })
                    .unwrap()
            };
            let palette = match selected {
                crate::settings::Theme::Dark => theme::Palette::DARK,
                _ => theme::Palette::LIGHT,
            };
            assert!(
                theme::contrast_ratio(color("ended.exe"), palette.background)
                    < theme::contrast_ratio(color("active.exe"), palette.background)
            );
        }
    }

    #[test]
    fn connection_cells_keep_header_column_offsets() {
        let ctx = egui::Context::default();
        let snap = crate::preview::snapshot();
        let (client, _) = Client::preview(snap, |_| Response::Ok);
        let mut req = Requests::default();
        let c = conn("a.exe", Some("example.test"), "127.0.0.1:443", None, false);
        let mut output = ctx.run_ui(egui::RawInput::default(), |ui| {
            egui::CentralPanel::default().show(ui, |ui| {
                ui.spacing_mut().item_spacing.x = theme::SM;
                row(ui, &c, None, 100, &client, &mut req, false);
            });
        });
        output.textures_delta.clear();
        let text_x = |needle: &str| {
            output
                .shapes
                .iter()
                .find_map(|shape| match &shape.shape {
                    egui::Shape::Text(text) if text.galley.job.text == needle => Some(text.pos.x),
                    _ => None,
                })
                .unwrap_or_else(|| panic!("missing text: {needle}"))
        };
        // The app cell starts with its icon; columns are measured from the cell.
        let app_x = text_x("a.exe") - crate::app_icons::SHOWN - theme::SM;
        assert!((text_x("1") - app_x - COLS[0] - theme::SM).abs() < 1.0);
        assert!(
            (text_x("example.test 127.0.0.1:443") - app_x - COLS[0] - COLS[1] - 2.0 * theme::SM)
                .abs()
                < 1.0
        );
    }

    #[test]
    fn grouped_view_is_default_and_session_mode_is_retained() {
        let mut view = ConnectionsView::default();
        assert_eq!(view.mode, ViewMode::ByApp);
        view.mode = ViewMode::AllConnections;
        assert!(!view.replace_connections(vec![]));
        assert_eq!(view.mode, ViewMode::AllConnections);
    }

    #[test]
    fn identical_refresh_keeps_generation_and_expanded_keys() {
        let mut view = ConnectionsView::default();
        let rows = vec![conn("demo.exe", None, "192.0.2.1:443", None, false)];
        assert!(view.replace_connections(rows.clone()));
        let generation = view.generation;
        let key = GroupKey {
            app: rows[0].exe_path.clone(),
            pid: rows[0].pid,
        };
        view.expanded.insert(key.clone());
        assert!(!view.replace_connections(rows.clone()));
        assert_eq!(view.generation, generation);
        let mut updated = rows;
        updated[0].up = Some(10);
        assert!(view.replace_connections(updated));
        assert!(view.expanded.contains(&key));
    }
    use q2route_core::config::Protocol;

    fn conn(
        exe: &str,
        domain: Option<&str>,
        dst: &str,
        group: Option<&str>,
        ended: bool,
    ) -> ConnInfo {
        ConnInfo {
            id: 1,
            proto: Protocol::Tcp,
            pid: 1,
            exe: exe.into(),
            exe_path: format!(r"C:\Apps\{exe}"),
            local: "127.0.0.1:5000".parse().unwrap(),
            dst: dst.parse().unwrap(),
            domain: domain.map(String::from),
            route: Route::Direct,
            group_id: group.map(String::from),
            reason: "own".into(),
            started_ms: 0,
            ended_ms: ended.then_some(10),
            up: None,
            down: None,
        }
    }

    fn f(text: &str, active_only: bool) -> Filter {
        Filter {
            text: text.into(),
            active_only,
        }
    }

    #[test]
    fn filter_matches_each_field() {
        let v = vec![conn(
            "Steam.exe",
            Some("www.Digikala.com"),
            "185.1.2.3:443",
            Some("iran"),
            false,
        )];
        for t in ["", "steam", "DIGIKALA", "185.1.2", "IRA"] {
            assert_eq!(filter(&v, &f(t, true)).len(), 1, "{t}");
        }
        assert!(filter(&v, &f("nomatch", true)).is_empty());
        assert!(filter(&v, &f("443", true)).is_empty()); // ip only, not port
    }

    #[test]
    fn active_only_hides_ended() {
        let v = vec![conn("a.exe", None, "1.1.1.1:1", None, true)];
        assert!(filter(&v, &f("", true)).is_empty());
        assert_eq!(filter(&v, &f("", false)).len(), 1);
    }

    #[test]
    fn labels_and_units() {
        assert_eq!(route_label(&Route::Direct), "Direct");
        assert_eq!(route_label(&Route::Block), "Block");
        assert_eq!(route_label(&Route::Proxy("v2ray".into())), "Proxy (v2ray)");
        assert_eq!(human_bytes(None), "\u{2014}");
        assert_eq!(human_bytes(Some(0)), "0 B");
        assert_eq!(human_bytes(Some(1536)), "1.5 KB");
        assert_eq!(human_bytes(Some(5_000_000)), "4.8 MB");
        assert_eq!(duration_label(999), "0s");
        assert_eq!(duration_label(65_000), "1m 05s");
        assert_eq!(duration_label(3_726_000), "1h 02m");
    }

    #[test]
    fn polling_is_throttled_and_not_stacked() {
        assert!(due(false, None));
        assert!(!due(true, None));
        assert!(!due(false, Some(Duration::from_millis(500))));
        assert!(due(false, Some(Duration::from_secs(1))));
        assert!(!due(true, Some(Duration::from_secs(5))));
    }
}
