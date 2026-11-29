//! Groups & rules: ordered group list, per-group editor and the rule form.

use std::collections::HashSet;

use eframe::egui;
use q2route_core::config::{Action, Group, GroupId, Protocol, Rule};
use q2route_core::decide::Route;
use q2route_core::ipc::{ProcEntry, Request, Response, StateSnapshot};
use tokio::sync::oneshot;

use crate::app::Requests;
use crate::client::Client;
use crate::theme::{self, widgets, ButtonKind};
use crate::views::dashboard::{self, action_switch, rule_summary};

const HINT: &str = "One per line. Apps: steam.exe, C:\\Games\\x.exe or a folder ending in \\. \
Domains: example.com, *.ir, keyword:steam, geosite:ir. IPs: 1.2.3.4, 5.0.0.0/8, geoip:ir. \
Ports: 443 or 27000-27100.";
const LIST_WIDTH: f32 = 300.0;
/// Below this much room the group list and the editor stack vertically.
const SPLIT_MIN_WIDTH: f32 = 640.0;

/// Entries separated by newlines or commas, trimmed, blanks dropped.
pub fn split_entries(text: &str) -> Vec<String> {
    text.split([',', '\n'])
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(String::from)
        .collect()
}

pub fn join_entries(v: &[String]) -> String {
    v.join("\n")
}

/// Text-field state of the rule form.
#[derive(Clone, Debug, PartialEq)]
pub struct RuleForm {
    pub apps: String,
    pub domains: String,
    pub ips: String,
    pub ports: String,
    pub protocol: Option<Protocol>,
    pub include_children: bool,
}

impl Default for RuleForm {
    fn default() -> Self {
        RuleForm {
            apps: String::new(),
            domains: String::new(),
            ips: String::new(),
            ports: String::new(),
            protocol: None,
            include_children: true,
        }
    }
}

impl RuleForm {
    pub fn from_rule(r: &Rule) -> RuleForm {
        RuleForm {
            apps: join_entries(&r.apps),
            domains: join_entries(&r.domains),
            ips: join_entries(&r.ips),
            ports: join_entries(&r.ports),
            protocol: r.protocol,
            include_children: r.include_children,
        }
    }
}

pub fn rule_from_form(f: &RuleForm) -> Rule {
    Rule {
        apps: split_entries(&f.apps),
        domains: split_entries(&f.domains),
        ips: split_entries(&f.ips),
        ports: split_entries(&f.ports),
        protocol: f.protocol,
        include_children: f.include_children,
    }
}

/// Whether the up / down buttons of group `i` are enabled. The catch-all
/// stays last, so nothing moves into or past its slot.
pub fn can_move(groups: &[Group], i: usize) -> (bool, bool) {
    if groups.get(i).is_none_or(|g| g.catch_all) {
        return (false, false);
    }
    let next_is_catch_all = groups.get(i + 1).is_none_or(|g| g.catch_all);
    (i > 0, !next_is_catch_all)
}

/// The rule list after saving `rule`: replaces `base[index]` or appends when
/// `index` is None. None when `current` no longer equals `base` (the index
/// would point at the wrong rule) or the index is out of range.
pub fn apply_edit(
    current: &[Rule],
    base: &[Rule],
    index: Option<usize>,
    rule: Rule,
) -> Option<Vec<Rule>> {
    if current != base {
        return None;
    }
    let mut rules = current.to_vec();
    match index {
        Some(i) if i < rules.len() => rules[i] = rule,
        Some(_) => return None,
        None => rules.push(rule),
    }
    Some(rules)
}

fn action_badge(ui: &mut egui::Ui, s: &StateSnapshot, a: &Action) {
    let (label, route): (String, Route) = match a {
        Action::Direct => ("Direct".into(), Route::Direct),
        Action::Block => ("Block".into(), Route::Block),
        Action::Proxy(id) => (
            dashboard::profile(&s.config, id).map_or(id.clone(), |p| p.name.clone()),
            Route::Proxy(id.clone()),
        ),
    };
    widgets::route_badge(ui, &route, &label);
}

fn protocol_name(p: Option<Protocol>) -> &'static str {
    match p {
        None => "Any",
        Some(Protocol::Tcp) => "TCP",
        Some(Protocol::Udp) => "UDP",
    }
}

struct RuleEditor {
    /// The group's rules when the editor opened; `index` refers to these.
    base: Vec<Rule>,
    /// `Some(i)` while editing rule `i`; `None` for a new rule.
    index: Option<usize>,
    form: RuleForm,
    error: Option<String>,
    saving: Option<oneshot::Receiver<Response>>,
    picking: Option<ProcPicker>,
}

pub(super) struct ProcPicker {
    rx: Option<oneshot::Receiver<Response>>,
    procs: Vec<ProcEntry>,
    filter: String,
    error: Option<String>,
}

impl ProcPicker {
    pub(super) fn new(client: &Client) -> Self {
        Self {
            rx: Some(client.send(Request::ListProcesses)),
            procs: vec![],
            filter: String::new(),
            error: None,
        }
    }

    /// Shared picker: groups use names; app rules retain exact executable paths.
    pub(super) fn show(&mut self, ui: &mut egui::Ui, full_path: bool) -> (bool, Option<String>) {
        if let Some(rx) = self.rx.as_mut() {
            match rx.try_recv() {
                Ok(Response::Processes(v)) => {
                    self.procs = v;
                    self.rx = None;
                }
                Ok(Response::Error(e)) => {
                    self.error = Some(e);
                    self.rx = None;
                }
                Ok(_) | Err(oneshot::error::TryRecvError::Closed) => {
                    self.error = Some("Could not list processes".into());
                    self.rx = None;
                }
                Err(oneshot::error::TryRecvError::Empty) => {}
            }
        }
        let (mut close, mut picked) = (false, None);
        ui.group(|ui| {
            ui.horizontal_wrapped(|ui| {
                ui.label("Filter");
                ui.text_edit_singleline(&mut self.filter);
                close = widgets::button(ui, "Close", ButtonKind::Secondary).clicked();
            });
            if self.rx.is_some() {
                ui.spinner();
            }
            if let Some(error) = &self.error {
                ui.colored_label(theme::palette(ui).error, error);
            }
            let needle = self.filter.to_lowercase();
            let mut seen = HashSet::new();
            egui::ScrollArea::vertical()
                .max_height(theme::XXL * 5.0)
                .id_salt("procs")
                .show(ui, |ui| {
                    for e in &self.procs {
                        let value = if full_path { &e.path } else { &e.name };
                        let hit = e.name.to_lowercase().contains(&needle)
                            || e.path.to_lowercase().contains(&needle);
                        if hit && !value.is_empty() && seen.insert(value.to_lowercase()) {
                            let label = if full_path {
                                format!("{} ({})", e.name, e.path)
                            } else {
                                e.name.clone()
                            };
                            if ui
                                .selectable_label(false, label)
                                .on_hover_text(&e.path)
                                .clicked()
                            {
                                picked = Some(value.clone());
                            }
                        }
                    }
                });
        });
        (close, picked)
    }
}

#[derive(Default)]
pub struct GroupsView {
    selected: Option<GroupId>,
    new_name: String,
    rename: String,
    /// Group whose name is in `rename`; reset when the selection changes.
    loaded: Option<GroupId>,
    confirm_delete: bool,
    editor: Option<RuleEditor>,
}

impl GroupsView {
    pub fn show(
        &mut self,
        ui: &mut egui::Ui,
        snap: Option<&StateSnapshot>,
        client: &Client,
        req: &mut Requests,
    ) {
        let Some(s) = snap else { return };
        let groups = &s.config.groups;
        if !self
            .selected
            .as_ref()
            .is_some_and(|id| groups.iter().any(|g| &g.id == id))
        {
            self.selected = groups.first().map(|g| g.id.clone());
        }
        if self.loaded != self.selected {
            self.loaded = self.selected.clone();
            self.rename = groups
                .iter()
                .find(|g| Some(&g.id) == self.selected.as_ref())
                .map_or(String::new(), |g| g.name.clone());
            self.confirm_delete = false;
            self.editor = None;
        }
        let sel = groups
            .iter()
            .find(|g| Some(&g.id) == self.selected.as_ref());
        if ui.available_width() < SPLIT_MIN_WIDTH {
            // Narrow: list on top, editor below, instead of overflowing sideways.
            widgets::card(ui, |ui| self.list(ui, s, client, req));
            ui.add_space(theme::MD);
            if let Some(g) = sel {
                widgets::card(ui, |ui| self.detail(ui, s, g, client, req));
            }
            return;
        }
        ui.horizontal_top(|ui| {
            ui.vertical(|ui| {
                ui.set_width(LIST_WIDTH);
                widgets::card(ui, |ui| self.list(ui, s, client, req));
            });
            ui.separator();
            ui.vertical(|ui| {
                if let Some(g) = sel {
                    widgets::card(ui, |ui| self.detail(ui, s, g, client, req));
                }
            });
        });
    }

    fn list(&mut self, ui: &mut egui::Ui, s: &StateSnapshot, client: &Client, req: &mut Requests) {
        widgets::header(ui, "Groups", "");
        let groups = &s.config.groups;
        for (i, g) in groups.iter().enumerate() {
            let (up, down) = can_move(groups, i);
            ui.horizontal(|ui| {
                if ui.add_enabled(up, egui::Button::new("^")).clicked() {
                    let group_id = g.id.clone();
                    req.send(
                        client,
                        Request::MoveGroup {
                            group_id,
                            to: i - 1,
                        },
                    );
                }
                if ui.add_enabled(down, egui::Button::new("v")).clicked() {
                    let group_id = g.id.clone();
                    req.send(
                        client,
                        Request::MoveGroup {
                            group_id,
                            to: i + 1,
                        },
                    );
                }
                let mut enabled = g.enabled;
                if dashboard::has_enabled_toggle(g)
                    && ui
                        .checkbox(&mut enabled, "")
                        .on_hover_text("Enabled")
                        .changed()
                {
                    let group_id = g.id.clone();
                    req.send(client, Request::SetGroupEnabled { group_id, enabled });
                }
                let on = Some(&g.id) == self.selected.as_ref();
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    action_badge(ui, s, &g.action);
                    let name_w = ui.available_width().max(0.0);
                    let r = ui.add_sized(
                        [name_w, ui.spacing().interact_size.y],
                        egui::Button::selectable(on, &g.name).truncate(),
                    );
                    if r.on_hover_text(&g.name).clicked() {
                        self.selected = Some(g.id.clone());
                    }
                });
            });
        }
        ui.add_space(theme::SM);
        ui.horizontal_wrapped(|ui| {
            ui.add(egui::TextEdit::singleline(&mut self.new_name).desired_width(theme::XL * 6.25));
            let name = self.new_name.trim().to_string();
            if ui
                .add_enabled(!name.is_empty(), egui::Button::new("Add group"))
                .clicked()
            {
                let action = Action::Direct;
                req.send(client, Request::AddGroup { name, action });
                self.new_name.clear();
            }
        });
    }

    fn detail(
        &mut self,
        ui: &mut egui::Ui,
        s: &StateSnapshot,
        g: &Group,
        client: &Client,
        req: &mut Requests,
    ) {
        widgets::header(ui, &g.name, "");
        if g.catch_all {
            ui.label("Everything not matched above goes here.");
            ui.add_space(theme::SM);
            action_switch(ui, s, g, client, req);
            return;
        }
        ui.vertical(|ui| {
            ui.add(
                egui::TextEdit::singleline(&mut self.rename).desired_width(ui.available_width()),
            );
            let name = self.rename.trim().to_string();
            let changed = !name.is_empty() && name != g.name;
            if ui
                .add_enabled(changed, egui::Button::new("Rename"))
                .clicked()
            {
                let group_id = g.id.clone();
                req.send(client, Request::RenameGroup { group_id, name });
            }
        });
        ui.add_space(theme::SM);
        action_switch(ui, s, g, client, req);
        ui.add_space(theme::SM);
        if self.confirm_delete {
            ui.horizontal_wrapped(|ui| {
                ui.label(format!("Delete '{}' and its rules?", g.name));
                if widgets::button(ui, "Yes, delete", ButtonKind::Danger).clicked() {
                    let group_id = g.id.clone();
                    req.send(client, Request::DeleteGroup { group_id });
                    self.confirm_delete = false;
                }
                if widgets::button(ui, "Cancel", ButtonKind::Secondary).clicked() {
                    self.confirm_delete = false;
                }
            });
        } else if widgets::button(ui, "Delete group", ButtonKind::Danger).clicked() {
            self.confirm_delete = true;
        }
        ui.separator();
        self.rules(ui, g, client, req);
    }

    fn rules(&mut self, ui: &mut egui::Ui, g: &Group, client: &Client, req: &mut Requests) {
        ui.horizontal_wrapped(|ui| {
            ui.heading("Rules");
            if widgets::button(ui, "Add rule", ButtonKind::Primary).clicked() {
                self.open_editor(g, None, RuleForm::default());
            }
        });
        if g.rules.is_empty() {
            ui.weak("No rules yet");
        }
        let mut edit = None;
        let mut remove = None;
        for (i, r) in g.rules.iter().enumerate() {
            ui.horizontal_wrapped(|ui| {
                if ui.small_button("Edit").clicked() {
                    edit = Some(i);
                }
                if ui.small_button("Remove").clicked() {
                    remove = Some(i);
                }
                ui.label(rule_summary(r));
            });
        }
        if let Some(i) = edit {
            self.open_editor(g, Some(i), RuleForm::from_rule(&g.rules[i]));
        }
        if let Some(i) = remove {
            let mut rules = g.rules.clone();
            rules.remove(i);
            let group_id = g.id.clone();
            req.send(client, Request::SetGroupRules { group_id, rules });
        }
        self.rule_form(ui, g, client);
    }

    fn open_editor(&mut self, g: &Group, index: Option<usize>, form: RuleForm) {
        self.editor = Some(RuleEditor {
            base: g.rules.clone(),
            index,
            form,
            error: None,
            saving: None,
            picking: None,
        });
    }

    fn rule_form(&mut self, ui: &mut egui::Ui, g: &Group, client: &Client) {
        let Some(ed) = self.editor.as_mut() else {
            return;
        };
        if ed.saving.is_none() && g.rules != ed.base {
            // Rules changed under the editor; its index is stale.
            self.editor = None;
            return;
        }
        if let Some(rx) = ed.saving.as_mut() {
            match rx.try_recv() {
                Ok(Response::Error(e)) => {
                    ed.error = Some(e);
                    ed.saving = None;
                }
                Ok(_) => {
                    self.editor = None;
                    return;
                }
                Err(oneshot::error::TryRecvError::Closed) => {
                    ed.error = Some("disconnected".into());
                    ed.saving = None;
                }
                Err(oneshot::error::TryRecvError::Empty) => {}
            }
        }
        ui.add_space(theme::SM);
        ui.separator();
        ui.strong(if ed.index.is_some() {
            "Edit rule"
        } else {
            "Add rule"
        });
        let f = &mut ed.form;
        for (label, text) in [
            ("Apps", &mut f.apps),
            ("Domains", &mut f.domains),
            ("IPs", &mut f.ips),
            ("Ports", &mut f.ports),
        ] {
            ui.label(label);
            ui.add(
                egui::TextEdit::multiline(text)
                    .desired_rows(2)
                    .desired_width(f32::INFINITY),
            );
        }
        ui.weak(HINT);
        ui.horizontal_wrapped(|ui| {
            ui.label("Protocol");
            egui::ComboBox::from_id_salt("rule-protocol")
                .selected_text(protocol_name(f.protocol))
                .show_ui(ui, |ui| {
                    for p in [None, Some(Protocol::Tcp), Some(Protocol::Udp)] {
                        ui.selectable_value(&mut f.protocol, p, protocol_name(p));
                    }
                });
            widgets::toggle_row(ui, &mut f.include_children, "Include child processes", "");
        });
        if widgets::button(ui, "Pick running app…", ButtonKind::Secondary).clicked()
            && ed.picking.is_none()
        {
            ed.picking = Some(ProcPicker::new(client));
        }
        if let Some(p) = ed.picking.as_mut() {
            let (close, picked) = p.show(ui, false);
            if let Some(name) = picked {
                let mut apps = split_entries(&ed.form.apps);
                if !apps.iter().any(|a| a.eq_ignore_ascii_case(&name)) {
                    apps.push(name);
                }
                ed.form.apps = join_entries(&apps);
            }
            if close {
                ed.picking = None;
            }
        }
        let rule = rule_from_form(&ed.form);
        let (mut save, mut cancel) = (false, false);
        ui.horizontal_wrapped(|ui| {
            let ready = !rule.is_empty() && ed.saving.is_none();
            save = ui.add_enabled(ready, egui::Button::new("Save")).clicked();
            cancel = widgets::button(ui, "Cancel", ButtonKind::Secondary).clicked();
            if ed.saving.is_some() {
                ui.spinner();
            }
        });
        if let Some(e) = &ed.error {
            ui.colored_label(theme::palette(ui).error, e);
        }
        if save {
            match apply_edit(&g.rules, &ed.base, ed.index, rule) {
                Some(rules) => {
                    ed.error = None;
                    let group_id = g.id.clone();
                    ed.saving = Some(client.send(Request::SetGroupRules { group_id, rules }));
                }
                None => {
                    ed.error = Some("This group's rules changed; reopen the rule.".into());
                }
            }
        }
        if cancel {
            self.editor = None;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use q2route_core::config::Config;

    #[test]
    fn split_entries_commas_and_lines() {
        assert_eq!(
            split_entries(" a.com, b.com\n\n*.ir \r\n"),
            ["a.com", "b.com", "*.ir"]
        );
    }

    #[test]
    fn form_roundtrip() {
        let r = Rule {
            apps: vec!["steam.exe".into(), "C:\\Games\\".into()],
            domains: vec!["*.ir".into(), "keyword:steam".into()],
            ips: vec!["5.0.0.0/8".into(), "geoip:ir".into()],
            ports: vec!["443".into(), "27000-27100".into()],
            protocol: Some(Protocol::Udp),
            include_children: false,
        };
        assert_eq!(rule_from_form(&RuleForm::from_rule(&r)), r);
    }

    #[test]
    fn empty_form_is_empty_rule() {
        let r = rule_from_form(&RuleForm::default());
        assert!(r.is_empty());
        assert!(r.include_children);
    }

    #[test]
    fn apply_edit_replaces_appends_and_rejects_stale() {
        let rule = |d: &str| Rule {
            domains: vec![d.into()],
            ..Rule::default()
        };
        let base = vec![rule("a"), rule("b"), rule("c")];
        let edited = apply_edit(&base, &base, Some(1), rule("x")).unwrap();
        assert_eq!(edited, [rule("a"), rule("x"), rule("c")]);
        let added = apply_edit(&base, &base, None, rule("x")).unwrap();
        assert_eq!(added, [rule("a"), rule("b"), rule("c"), rule("x")]);
        let current = vec![rule("b"), rule("c")];
        assert_eq!(apply_edit(&current, &base, Some(1), rule("x")), None);
        assert_eq!(apply_edit(&base, &base, Some(3), rule("x")), None);
    }

    #[test]
    fn move_buttons_respect_edges_and_catch_all() {
        // Seed: four movable groups then the catch-all.
        let g = Config::seed().groups;
        assert_eq!(g.len(), 5);
        let m: Vec<_> = (0..5).map(|i| can_move(&g, i)).collect();
        assert_eq!(
            m,
            [
                (false, true),
                (true, true),
                (true, true),
                (true, false),
                (false, false)
            ]
        );
    }
}
