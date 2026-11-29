//! "Test a domain" + "Add to group…" panel.

use std::net::IpAddr;

use eframe::egui::{self, RichText};
use q2route_core::config::{Config, Group, GroupId, Rule};
use q2route_core::decide::Route;
use q2route_core::ipc::{DomainTestResult, Request, Response, StateSnapshot};
use q2route_core::matchers::DomainPattern;
use tokio::sync::oneshot;

use crate::client::Client;
use crate::theme::{self, widgets, ButtonKind, MessageKind};
use crate::views::connections::route_label;
use crate::views::dashboard;
use crate::views::groups::ProcPicker;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub enum PatternMode {
    Exact,
    #[default]
    Wildcard,
}

/// Returns `(rule_pattern, explanation)` for `host` under `mode`.
pub fn pattern_preview(host: &str, mode: PatternMode) -> (String, String) {
    let clean = host.trim().trim_end_matches('.').to_lowercase();
    match mode {
        PatternMode::Exact => (
            clean.clone(),
            format!("Matches only '{clean}' (not subdomains)."),
        ),
        PatternMode::Wildcard => {
            let pat = format!("*.{clean}");
            (
                pat,
                format!("Matches '{clean}' and all subdomains (e.g. sub.{clean})."),
            )
        }
    }
}

/// The service hit its overall deadline: the route was never decided.
pub fn is_timed_out(res: &DomainTestResult) -> bool {
    res.reason == "timed out"
        && res
            .error
            .as_deref()
            .is_some_and(|e| e.starts_with("timed out"))
}

/// Hint when the user typed a bare exe name while path-based app rules exist.
pub fn bare_app_hint(app: &str, cfg: &Config) -> Option<&'static str> {
    let trimmed = app.trim();
    if trimmed.is_empty() || trimmed.contains('\\') || trimmed.contains('/') {
        return None;
    }
    let has_path_rule = cfg
        .app_rules
        .iter()
        .any(|r| r.enabled && (r.app.contains('\\') || r.app.contains('/')));
    has_path_rule.then_some("Pick the app to match path-based app rules.")
}

/// True if `group` already has a pure-domain rule matching `host`.
pub fn already_in_group(group: &Group, host: &str) -> bool {
    let clean = host.trim().trim_end_matches('.').to_lowercase();
    if clean.is_empty() {
        return false;
    }
    group.rules.iter().any(|r| {
        r.apps.is_empty()
            && r.ips.is_empty()
            && r.ports.is_empty()
            && r.protocol.is_none()
            && r.domains
                .iter()
                .any(|d| DomainPattern::parse(d).is_ok_and(|p| p.matches(&clean)))
    })
}

enum PendingTest {
    Idle,
    Waiting(oneshot::Receiver<Response>),
}

enum PendingAdd {
    Idle,
    Waiting(oneshot::Receiver<Response>),
}

pub struct DomainTestView {
    target: String,
    app: String,
    picking_app: Option<ProcPicker>,
    pending_test: PendingTest,
    result: Option<DomainTestResult>,
    error: Option<String>,
    selected_group: Option<GroupId>,
    pattern_mode: PatternMode,
    pending_add: PendingAdd,
    add_status: Option<Result<String, String>>,
}

impl Default for DomainTestView {
    fn default() -> Self {
        Self {
            target: String::new(),
            app: String::new(),
            picking_app: None,
            pending_test: PendingTest::Idle,
            result: None,
            error: None,
            selected_group: None,
            pattern_mode: PatternMode::Wildcard,
            pending_add: PendingAdd::Idle,
            add_status: None,
        }
    }
}

impl DomainTestView {
    fn start_test(&mut self, client: &Client) {
        let target = self.target.trim().to_string();
        if target.is_empty() {
            self.error = Some("Enter a domain, URL, or IP address.".into());
            return;
        }
        let app = {
            let a = self.app.trim();
            if a.is_empty() {
                None
            } else {
                Some(a.to_string())
            }
        };
        self.error = None;
        self.add_status = None;
        self.pending_test = PendingTest::Waiting(client.send(Request::TestDomain { target, app }));
    }

    fn poll(&mut self, client: &Client) {
        if let PendingTest::Waiting(rx) = &mut self.pending_test {
            match rx.try_recv() {
                Ok(Response::DomainTest(res)) => {
                    self.result = Some(res);
                    self.error = None;
                    self.pending_test = PendingTest::Idle;
                }
                Ok(Response::Error(e)) => {
                    self.error = Some(e);
                    self.pending_test = PendingTest::Idle;
                }
                Ok(_) => {
                    self.error = Some("unexpected response from service".into());
                    self.pending_test = PendingTest::Idle;
                }
                Err(oneshot::error::TryRecvError::Closed) => {
                    self.error = Some("disconnected".into());
                    self.pending_test = PendingTest::Idle;
                }
                Err(oneshot::error::TryRecvError::Empty) => {}
            }
        }

        if let PendingAdd::Waiting(rx) = &mut self.pending_add {
            match rx.try_recv() {
                Ok(Response::Ok) => {
                    self.pending_add = PendingAdd::Idle;
                    self.add_status = Some(Ok("Rule added.".into()));
                    self.start_test(client);
                }
                Ok(Response::Error(e)) => {
                    self.pending_add = PendingAdd::Idle;
                    self.add_status = Some(Err(e));
                }
                Ok(_) => {
                    self.pending_add = PendingAdd::Idle;
                    self.add_status = Some(Err("unexpected response from service".into()));
                }
                Err(oneshot::error::TryRecvError::Closed) => {
                    self.pending_add = PendingAdd::Idle;
                    self.add_status = Some(Err("disconnected".into()));
                }
                Err(oneshot::error::TryRecvError::Empty) => {}
            }
        }
    }

    pub fn show(&mut self, ui: &mut egui::Ui, snap: &StateSnapshot, client: &Client) {
        self.poll(client);

        widgets::section(ui, "Test a domain");
        ui.label(
            RichText::new(
                "See which route a site takes and measure a connection through that route.",
            )
            .color(theme::palette(ui).secondary),
        );
        ui.add_space(theme::SM);

        let testing = matches!(self.pending_test, PendingTest::Waiting(_));
        let adding = matches!(self.pending_add, PendingAdd::Waiting(_));
        let busy = testing || adding;

        let mut trigger_test = false;
        ui.horizontal_wrapped(|ui| {
            let target_resp = ui.add_enabled(
                !busy,
                egui::TextEdit::singleline(&mut self.target)
                    .desired_width(240.0)
                    .hint_text("domain or URL"),
            );
            if target_resp.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter)) {
                trigger_test = true;
            }

            let app_resp = ui.add_enabled(
                !busy,
                egui::TextEdit::singleline(&mut self.app)
                    .desired_width(170.0)
                    .hint_text("optional app (e.g. chrome.exe)"),
            );
            if app_resp.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter)) {
                trigger_test = true;
            }

            let pick = ui
                .add_enabled_ui(!busy, |ui| {
                    widgets::button(ui, "Pick app…", ButtonKind::Secondary)
                })
                .inner;
            if pick.clicked() {
                self.picking_app = Some(ProcPicker::new(client));
            }
            if !self.app.is_empty() {
                let clear = ui
                    .add_enabled_ui(!busy, |ui| {
                        widgets::button(ui, "Clear", ButtonKind::Secondary)
                    })
                    .inner;
                if clear.clicked() {
                    self.app.clear();
                }
            }

            let test = ui
                .add_enabled_ui(!busy && client.connected(), |ui| {
                    widgets::button(ui, "Test", ButtonKind::Primary)
                })
                .inner;
            if test.clicked() {
                trigger_test = true;
            }

            if testing {
                ui.spinner();
            }
        });

        if let Some(picker) = self.picking_app.as_mut() {
            let (close, picked) = picker.show(ui, true);
            if let Some(exe) = picked {
                self.app = exe;
                self.picking_app = None;
            } else if close {
                self.picking_app = None;
            }
        }

        if let Some(hint) = bare_app_hint(&self.app, &snap.config) {
            ui.weak(hint);
        }

        if trigger_test && !busy && client.connected() {
            self.start_test(client);
        }

        if let Some(err) = &self.error {
            ui.add_space(theme::SM);
            widgets::message(ui, err, MessageKind::Error);
        }

        if let Some(res) = self.result.clone() {
            ui.add_space(6.0);
            self.show_result(ui, snap, client, &res, busy);
        }
    }

    fn show_result(
        &mut self,
        ui: &mut egui::Ui,
        snap: &StateSnapshot,
        client: &Client,
        res: &DomainTestResult,
        busy: bool,
    ) {
        let timed_out = is_timed_out(res);
        let badge_text = match &res.route {
            Route::Direct => "Direct".to_string(),
            Route::Block => "Block".to_string(),
            Route::Proxy(id) => dashboard::profile(&snap.config, id).map_or_else(
                || route_label(&res.route),
                |p| format!("Proxy ({})", p.name),
            ),
        };

        ui.horizontal(|ui| {
            ui.label(RichText::new(format!("{}:{}", res.host, res.port)).strong());
            if timed_out {
                // The route is unknown when the overall deadline hit; never
                // show the placeholder Block route as if it were a decision.
                ui.label(RichText::new("Timed out").color(theme::palette(ui).warning));
            } else {
                widgets::route_badge(ui, &res.route, &badge_text);
            }
        });
        if timed_out {
            return;
        }

        egui::Grid::new("domain_test_result_grid")
            .num_columns(2)
            .spacing([12.0, 4.0])
            .show(ui, |ui| {
                if let Some(app_rule) = &res.app_rule {
                    ui.weak("App rule");
                    ui.label(app_rule);
                    ui.end_row();
                } else {
                    ui.weak("Group");
                    ui.label(
                        res.group_name
                            .as_deref()
                            .or(res.group_id.as_deref())
                            .unwrap_or("—"),
                    );
                    ui.end_row();
                }

                ui.weak("Why");
                ui.label(&res.reason);
                ui.end_row();

                ui.weak("Resolved IPs");
                if res.resolved.is_empty() {
                    ui.label("—");
                } else {
                    let ips: Vec<String> = res.resolved.iter().map(|ip| ip.to_string()).collect();
                    ui.label(ips.join(", "));
                }
                ui.end_row();

                ui.weak("Connect");
                match (&res.route, res.connect_ms, &res.error) {
                    (Route::Block, _, _) => {
                        ui.label("Blocked");
                    }
                    (_, Some(ms), None) => {
                        ui.label(format!("{ms} ms"));
                    }
                    (_, _, Some(err)) => {
                        ui.colored_label(theme::palette(ui).error, err);
                    }
                    _ => {
                        ui.label("—");
                    }
                }
                ui.end_row();
            });

        if res.reason.contains("matched resolved IP") {
            ui.weak("Hint: this route depended on the resolved IP (e.g. GeoIP or IP rule).");
        }

        ui.add_space(6.0);
        self.show_add_to_group(ui, snap, client, res, busy);
    }

    fn show_add_to_group(
        &mut self,
        ui: &mut egui::Ui,
        snap: &StateSnapshot,
        client: &Client,
        res: &DomainTestResult,
        busy: bool,
    ) {
        let groups: Vec<&Group> = snap.config.groups.iter().filter(|g| !g.catch_all).collect();
        if groups.is_empty() {
            return;
        }
        let selected_valid = self
            .selected_group
            .as_ref()
            .is_some_and(|id| groups.iter().any(|g| &g.id == id));
        if !selected_valid {
            self.selected_group = Some(groups[0].id.clone());
        }
        let current_group = self
            .selected_group
            .as_ref()
            .and_then(|id| groups.iter().find(|g| &g.id == id).copied())
            .unwrap_or(groups[0]);

        let is_ip = res.host.parse::<IpAddr>().is_ok();
        let (pattern, preview) = pattern_preview(&res.host, self.pattern_mode);
        let duplicate = !is_ip && already_in_group(current_group, &res.host);

        ui.horizontal(|ui| {
            ui.label("Add to group:");
            egui::ComboBox::from_id_salt("domain_test_group_combo")
                .selected_text(&current_group.name)
                .show_ui(ui, |ui| {
                    for g in &groups {
                        ui.selectable_value(&mut self.selected_group, Some(g.id.clone()), &g.name);
                    }
                });

            ui.radio_value(&mut self.pattern_mode, PatternMode::Exact, "exact");
            ui.radio_value(&mut self.pattern_mode, PatternMode::Wildcard, "*.domain");

            let add_enabled = !busy && !is_ip && client.connected();
            let add = ui
                .add_enabled_ui(add_enabled, |ui| {
                    widgets::button(ui, "Add", ButtonKind::Primary)
                })
                .inner;
            if add.clicked() {
                self.add_status = None;
                self.pending_add = PendingAdd::Waiting(client.send(Request::AddRule {
                    group_id: current_group.id.clone(),
                    rule: Rule {
                        domains: vec![pattern.clone()],
                        ..Rule::default()
                    },
                }));
            }
        });

        if is_ip {
            ui.weak("Add to group is disabled for IP literals.");
        } else {
            ui.weak(format!("Pattern '{pattern}': {preview}"));
            if duplicate {
                widgets::message(
                    ui,
                    &format!(
                        "'{}' is already matched by a rule in '{}'.",
                        res.host, current_group.name
                    ),
                    MessageKind::Warning,
                );
            }
        }

        if let Some(status) = &self.add_status {
            match status {
                Ok(msg) => widgets::message(ui, msg, MessageKind::Success),
                Err(err) => widgets::message(ui, err, MessageKind::Error),
            };
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use q2route_core::config::{Action, AppRule};

    #[test]
    fn pattern_preview_exact_and_wildcard() {
        let (pat, desc) = pattern_preview("Example.COM.", PatternMode::Exact);
        assert_eq!(pat, "example.com");
        assert!(desc.contains("only 'example.com'"));

        let (pat, desc) = pattern_preview("Example.COM.", PatternMode::Wildcard);
        assert_eq!(pat, "*.example.com");
        assert!(desc.contains("example.com"));
        assert!(desc.contains("subdomains"));

        let (pat, _) = pattern_preview("bbc.co.uk", PatternMode::Wildcard);
        assert_eq!(pat, "*.bbc.co.uk");

        let (pat, _) = pattern_preview("www.example.com", PatternMode::Wildcard);
        assert_eq!(pat, "*.www.example.com");
    }

    #[test]
    fn deadline_result_is_shown_as_timed_out_not_block() {
        let mut res = DomainTestResult {
            host: "slow.example".into(),
            port: 443,
            route: Route::Block,
            group_id: None,
            group_name: None,
            reason: "timed out".into(),
            app_rule: None,
            resolved: vec![],
            connect_ms: None,
            error: Some("timed out after 8 s".into()),
        };
        assert!(is_timed_out(&res));
        // A real Block decision is never mistaken for a timeout.
        res.reason = "Group 'Ads'".into();
        res.error = None;
        assert!(!is_timed_out(&res));
        // A connect timeout on a decided route keeps its route badge.
        res.route = Route::Direct;
        res.error = Some("connection timed out".into());
        assert!(!is_timed_out(&res));
    }

    #[test]
    fn bare_app_hint_triggers_only_for_bare_name_with_path_rules() {
        let mut cfg = Config::seed();
        assert_eq!(bare_app_hint("chrome.exe", &cfg), None);

        cfg.app_rules.push(AppRule {
            app: r"C:\Program Files\App\app.exe".into(),
            action: Action::Direct,
            enabled: true,
        });
        assert_eq!(
            bare_app_hint("chrome.exe", &cfg),
            Some("Pick the app to match path-based app rules.")
        );
        assert_eq!(bare_app_hint(r"C:\Tools\chrome.exe", &cfg), None);
        assert_eq!(bare_app_hint("", &cfg), None);
    }

    #[test]
    fn already_in_group_checks_exact_and_suffix_rules() {
        let g = Group {
            id: "direct".into(),
            name: "Direct".into(),
            action: Action::Direct,
            enabled: true,
            catch_all: false,
            rules: vec![Rule {
                domains: vec!["*.ir".into(), "exact.example".into()],
                ..Rule::default()
            }],
        };

        assert!(already_in_group(&g, "shop.ir"));
        assert!(already_in_group(&g, "ir"));
        assert!(already_in_group(&g, "Exact.Example."));
        assert!(!already_in_group(&g, "sub.exact.example"));
        assert!(!already_in_group(&g, "other.com"));
    }
}
