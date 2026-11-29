//! Proxies: profile list with Test / Edit / Delete, plus an add/edit form.

use std::collections::HashMap;

use eframe::egui::{self, RichText};
use q2route_core::config::{Config, ProfileId, ProxyKind, ProxyProfile};
use q2route_core::ipc::{Request, Response, StateSnapshot};
use tokio::sync::oneshot;

use crate::app::Requests;
use crate::client::Client;
use crate::theme::{self, widgets, ButtonKind};
use crate::views::placeholder::LATER;

const KINDS: [(ProxyKind, &str); 3] = [
    (ProxyKind::Socks5, "SOCKS5"),
    (ProxyKind::Socks4, "SOCKS4/4a"),
    (ProxyKind::Http, "HTTP CONNECT"),
];

fn kind_label(k: ProxyKind) -> &'static str {
    KINDS.iter().find(|(x, _)| *x == k).map_or("?", |(_, l)| l)
}

/// Hint under the "Proxy IPv6 traffic" checkbox.
pub const PROXY_IPV6_HINT: &str =
    "Turn off if your VPN server has no IPv6 — apps then fall back to IPv4.";

enum TestState {
    Running(oneshot::Receiver<Response>),
    Done { ok: bool, text: String },
}

/// Turns a TestProxy response into its one-line result.
fn outcome(r: Response) -> TestState {
    let (ok, text) = match r {
        Response::ProxyTest(t) if t.tcp_ok => (
            true,
            format!(
                "TCP OK{} · {}",
                t.latency_ms
                    .map_or(String::new(), |ms| format!(", {ms} ms")),
                match t.udp_ok {
                    Some(true) => "UDP OK",
                    Some(false) => "UDP not working (enable UDP in the proxy's SOCKS inbound)",
                    None => "UDP not supported (SOCKS5 only)",
                }
            ),
        ),
        Response::ProxyTest(t) => (
            false,
            format!(
                "TCP failed: {}",
                t.error.as_deref().unwrap_or("unreachable")
            ),
        ),
        Response::Error(e) => (false, format!("Test failed: {e}")),
        other => (false, format!("Unexpected reply: {other:?}")),
    };
    TestState::Done { ok, text }
}

#[derive(Clone)]
struct Form {
    /// `Some(id)` while editing an existing profile.
    editing: Option<ProfileId>,
    name: String,
    kind: ProxyKind,
    host: String,
    port: String,
    username: String,
    password: String,
    has_password: bool,
    clear_password: bool,
}

impl Default for Form {
    fn default() -> Form {
        Form {
            editing: None,
            name: String::new(),
            kind: ProxyKind::Socks5,
            host: "127.0.0.1".into(),
            port: String::new(),
            username: String::new(),
            password: String::new(),
            has_password: false,
            clear_password: false,
        }
    }
}

impl Form {
    fn from_profile(p: &ProxyProfile) -> Form {
        Form {
            editing: Some(p.id.clone()),
            name: p.name.clone(),
            kind: p.kind,
            host: p.host.clone(),
            port: p.port.to_string(),
            username: p.username.clone().unwrap_or_default(),
            password: String::new(),
            has_password: p.has_password,
            clear_password: false,
        }
    }

    fn password_hint(&self) -> &'static str {
        if self.has_password && !self.clear_password {
            "•••• saved (leave empty to keep)"
        } else {
            ""
        }
    }

    fn clear_password(&mut self) {
        self.password.clear();
        self.clear_password = true;
    }

    fn request(&self, cfg: &Config) -> Result<Request, &'static str> {
        self.to_profile(cfg).map(Request::UpsertProxy)
    }

    fn to_profile(&self, cfg: &Config) -> Result<ProxyProfile, &'static str> {
        let name = self.name.trim();
        if name.is_empty() {
            return Err("Name is required");
        }
        let host = self.host.trim();
        if host.is_empty() {
            return Err("Host is required");
        }
        let port = match self.port.trim().parse::<u16>() {
            Ok(p) if p != 0 => p,
            _ => return Err("Port must be 1-65535"),
        };
        let opt = |s: &str| (!s.is_empty()).then(|| s.to_string());
        Ok(ProxyProfile {
            id: self.editing.clone().unwrap_or_else(|| new_id(cfg, name)),
            name: name.into(),
            kind: self.kind,
            host: host.into(),
            port,
            username: opt(self.username.trim()),
            password: opt(&self.password),
            password_enc: None,
            has_password: false,
            password_unreadable: false,
            clear_password: self.clear_password && self.password.is_empty(),
        })
    }
}

fn password_warning(unreadable: bool) -> Option<&'static str> {
    unreadable.then_some("Password can't be read on this PC; enter it again.")
}

/// A unique id derived from `name`: lowercase alphanumerics and dashes.
pub fn new_id(cfg: &Config, name: &str) -> ProfileId {
    let slug: String = name
        .to_lowercase()
        .chars()
        .map(|c| if c.is_ascii_alphanumeric() { c } else { '-' })
        .collect::<String>()
        .split('-')
        .filter(|s| !s.is_empty())
        .collect::<Vec<_>>()
        .join("-");
    let base = if slug.is_empty() {
        "proxy".to_string()
    } else {
        slug
    };
    let taken = |id: &str| cfg.proxies.iter().any(|p| p.id == id);
    let mut id = base.clone();
    let mut n = 2;
    while taken(&id) {
        id = format!("{base}-{n}");
        n += 1;
    }
    id
}

#[derive(Default)]
pub struct ProxiesView {
    form: Option<Form>,
    form_error: Option<&'static str>,
    tests: HashMap<ProfileId, TestState>,
    /// A SetProxyIpv6 request awaiting its reply.
    ipv6_pending: Option<oneshot::Receiver<Response>>,
}

impl ProxiesView {
    pub fn show(
        &mut self,
        ui: &mut egui::Ui,
        snap: Option<&StateSnapshot>,
        client: &Client,
        req: &mut Requests,
    ) {
        let Some(s) = snap else { return };
        for t in self.tests.values_mut() {
            if let TestState::Running(rx) = t {
                match rx.try_recv() {
                    Ok(r) => *t = outcome(r),
                    Err(oneshot::error::TryRecvError::Closed) => {
                        *t = outcome(Response::Error("disconnected".into()))
                    }
                    Err(oneshot::error::TryRecvError::Empty) => {}
                }
            }
        }
        if let Some(rx) = self.ipv6_pending.as_mut() {
            match rx.try_recv() {
                Ok(Response::Error(e)) => {
                    req.last_error = Some(e);
                    self.ipv6_pending = None;
                }
                Ok(_) | Err(oneshot::error::TryRecvError::Closed) => self.ipv6_pending = None,
                Err(oneshot::error::TryRecvError::Empty) => {}
            }
        }
        ui.horizontal_wrapped(|ui| {
            widgets::header(ui, "Proxies", "");
            if widgets::button(ui, "Add proxy", ButtonKind::Primary).clicked() {
                self.form = Some(Form::default());
                self.form_error = None;
            }
        });
        ui.add_space(theme::SM);
        // One wrapping block per proxy (not a wide grid) so a narrow window never scrolls sideways.
        for p in &s.config.proxies {
            widgets::card(ui, |ui| self.row(ui, s, p, client, req));
            ui.add_space(theme::SM);
        }
        ui.add_space(theme::SM);
        // State comes from the live snapshot; the click is sent at once.
        let mut v6 = s.config.settings.proxy_ipv6;
        let busy = self.ipv6_pending.is_some();
        let clicked = ui
            .add_enabled_ui(!busy, |ui| {
                widgets::toggle_row(ui, &mut v6, "Proxy IPv6 traffic", PROXY_IPV6_HINT)
            })
            .inner
            .changed();
        if clicked && !busy {
            self.ipv6_pending = Some(client.send(Request::SetProxyIpv6 { enabled: v6 }));
        }
        if let Some(form) = self.form.as_mut() {
            ui.add_space(theme::MD);
            ui.separator();
            let mut close = false;
            let mut save = false;
            ui.heading(if form.editing.is_some() {
                "Edit proxy"
            } else {
                "Add proxy"
            });
            egui::Grid::new("proxy-form")
                .num_columns(2)
                .spacing([theme::MD, theme::SM])
                .show(ui, |ui| {
                    ui.label("Name");
                    ui.text_edit_singleline(&mut form.name);
                    ui.end_row();
                    ui.label("Type");
                    egui::ComboBox::from_id_salt("proxy-kind")
                        .selected_text(kind_label(form.kind))
                        .show_ui(ui, |ui| {
                            for (k, l) in KINDS {
                                ui.selectable_value(&mut form.kind, k, l);
                            }
                        });
                    ui.end_row();
                    ui.label("Host");
                    ui.text_edit_singleline(&mut form.host);
                    ui.end_row();
                    ui.label("Port");
                    ui.add(
                        egui::TextEdit::singleline(&mut form.port).desired_width(theme::LG * 5.0),
                    );
                    ui.end_row();
                    ui.label("Username");
                    ui.text_edit_singleline(&mut form.username);
                    ui.end_row();
                    ui.label("Password");
                    let hint = form.password_hint();
                    ui.horizontal(|ui| {
                        ui.add(
                            egui::TextEdit::singleline(&mut form.password)
                                .password(true)
                                .hint_text(hint),
                        );
                        if widgets::button(ui, "Clear password", ButtonKind::Secondary).clicked() {
                            form.clear_password();
                        }
                    });
                    ui.end_row();
                });
            ui.horizontal_wrapped(|ui| {
                save = widgets::button(ui, "Save", ButtonKind::Primary).clicked();
                close = widgets::button(ui, "Cancel", ButtonKind::Secondary).clicked();
            });
            if save {
                match form.request(&s.config) {
                    Ok(request) => {
                        req.send(client, request);
                        close = true;
                    }
                    Err(e) => self.form_error = Some(e),
                }
            }
            if let Some(e) = self.form_error {
                ui.colored_label(theme::palette(ui).error, e);
            }
            if close {
                self.form = None;
                self.form_error = None;
            }
        }
    }

    fn row(
        &mut self,
        ui: &mut egui::Ui,
        s: &StateSnapshot,
        p: &ProxyProfile,
        client: &Client,
        req: &mut Requests,
    ) {
        let mut name = RichText::new(&p.name).strong();
        if p.id == s.config.default_proxy {
            name = RichText::new(format!("{} (default)", p.name)).strong();
        }
        ui.horizontal_wrapped(|ui| {
            ui.label(name);
            match s.proxy_up.get(&p.id) {
                Some(true) => {
                    widgets::status(ui, "Up", theme::palette(ui).direct);
                }
                Some(false) => {
                    widgets::status(ui, "Down", theme::palette(ui).error);
                }
                None => {
                    widgets::status(ui, "Not in use", theme::palette(ui).muted);
                }
            };
        });
        ui.monospace(format!("{} {}:{}", kind_label(p.kind), p.host, p.port));
        if let Some(warning) = password_warning(p.password_unreadable) {
            ui.colored_label(theme::palette(ui).warning, warning);
        }
        ui.horizontal_wrapped(|ui| {
            let testing = matches!(self.tests.get(&p.id), Some(TestState::Running(_)));
            if ui
                .add_enabled(!testing, egui::Button::new("Test"))
                .clicked()
            {
                self.tests.insert(
                    p.id.clone(),
                    TestState::Running(client.send(Request::TestProxy { id: p.id.clone() })),
                );
            }
            if widgets::button(ui, "Edit", ButtonKind::Secondary).clicked() {
                self.form = Some(Form::from_profile(p));
                self.form_error = None;
            }
            if widgets::button(ui, "Delete", ButtonKind::Danger).clicked() {
                req.send(client, Request::DeleteProxy { id: p.id.clone() });
            }
            ui.add_enabled(false, egui::Button::new("Set as default"))
                .on_disabled_hover_text(LATER);
        });
        match self.tests.get(&p.id) {
            Some(TestState::Running(_)) => {
                ui.spinner();
            }
            Some(TestState::Done { ok: true, text }) => {
                ui.colored_label(theme::palette(ui).direct, text);
            }
            Some(TestState::Done { ok: false, text }) => {
                ui.colored_label(theme::palette(ui).error, text);
            }
            None => {}
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn editing_never_prefills_a_password_and_empty_keeps_it() {
        let cfg = Config::seed();
        let mut proxy = cfg.proxies[0].clone();
        proxy.password = Some("hunter2".into());
        proxy.has_password = true;
        let form = Form::from_profile(&proxy);
        assert!(form.password.is_empty());
        assert_eq!(form.password_hint(), "•••• saved (leave empty to keep)");
        let Request::UpsertProxy(mapped) = form.request(&cfg).unwrap() else {
            panic!("expected UpsertProxy");
        };
        assert_eq!(mapped.password, None);
        assert_eq!(mapped.password_enc, None);
        assert!(!mapped.clear_password);
    }

    #[test]
    fn clear_is_explicit_and_a_replacement_overrides_clear() {
        let cfg = Config::seed();
        let mut form = Form::from_profile(&cfg.proxies[0]);
        form.password = "hunter2".into();
        form.clear_password();
        assert!(form.password.is_empty());
        assert_eq!(form.password_hint(), "");
        let Request::UpsertProxy(cleared) = form.request(&cfg).unwrap() else {
            panic!("expected UpsertProxy");
        };
        assert!(cleared.clear_password);
        assert_eq!(cleared.password, None);
        form.password = "hunter2 replacement".into();
        let Request::UpsertProxy(replaced) = form.request(&cfg).unwrap() else {
            panic!("expected UpsertProxy");
        };
        assert_eq!(replaced.password.as_deref(), Some("hunter2 replacement"));
        assert!(!replaced.clear_password);
    }

    #[test]
    fn new_password_hint_and_unreadable_warning_are_exact() {
        assert_eq!(Form::default().password_hint(), "");
        assert_eq!(password_warning(false), None);
        assert_eq!(
            password_warning(true),
            Some("Password can't be read on this PC; enter it again.")
        );
    }

    #[test]
    fn unreadable_password_is_kept_unless_explicitly_cleared() {
        let cfg = Config::seed();
        let mut proxy = cfg.proxies[0].clone();
        proxy.password_enc = Some("dpapi:fake-unreadable".into());
        proxy.password_unreadable = true;
        proxy.has_password = true;
        let form = Form::from_profile(&proxy);
        let Request::UpsertProxy(mapped) = form.request(&cfg).unwrap() else {
            panic!("expected UpsertProxy");
        };
        assert!(form.password.is_empty());
        assert!(!mapped.clear_password);
        assert!(!mapped.password_unreadable);
        assert!(mapped.password_enc.is_none());
    }

    #[test]
    fn replacement_password_preserves_whitespace() {
        let cfg = Config::seed();
        let mut form = Form::from_profile(&cfg.proxies[0]);
        form.password = " hunter2 ".into();
        let Request::UpsertProxy(mapped) = form.request(&cfg).unwrap() else {
            panic!("expected UpsertProxy");
        };
        assert_eq!(mapped.password.as_deref(), Some(" hunter2 "));
        assert!(!mapped.clear_password);
    }

    #[test]
    fn ids_are_unique_slugs() {
        let cfg = Config::seed();
        assert_eq!(new_id(&cfg, "My Proxy #1"), "my-proxy-1");
        assert_eq!(new_id(&cfg, "V2Ray"), "v2ray-2");
        assert_eq!(new_id(&cfg, "!!!"), "proxy");
    }

    #[test]
    fn proxy_ipv6_hint_text() {
        assert_eq!(
            PROXY_IPV6_HINT,
            "Turn off if your VPN server has no IPv6 — apps then fall back to IPv4."
        );
    }

    #[test]
    fn outcome_shows_udp() {
        let text = |udp_ok| {
            let r = Response::ProxyTest(q2route_core::proxy::ProxyTestResult {
                tcp_ok: true,
                latency_ms: Some(42),
                error: None,
                udp_ok,
            });
            match outcome(r) {
                TestState::Done { text, .. } => text,
                TestState::Running(_) => unreachable!(),
            }
        };
        assert_eq!(text(Some(true)), "TCP OK, 42 ms · UDP OK");
        assert_eq!(
            text(Some(false)),
            "TCP OK, 42 ms · UDP not working (enable UDP in the proxy's SOCKS inbound)"
        );
        assert_eq!(
            text(None),
            "TCP OK, 42 ms · UDP not supported (SOCKS5 only)"
        );
    }
}
