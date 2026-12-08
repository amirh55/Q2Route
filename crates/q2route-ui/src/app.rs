//! App shell: left navigation, page routing, request bookkeeping.

use std::time::{Duration, Instant};

use eframe::egui;
use q2route_core::ipc::{Request, Response};
use tokio::sync::oneshot;

use crate::client::Client;
use crate::icons::{self, Icon};
use crate::settings::UiSettings;
use crate::theme::{self, widgets, ButtonKind};
use crate::tray::{Tray, TrayAction};
use crate::update::Updater;
use crate::views::{
    app_rules::AppRulesView, connections::ConnectionsView, dashboard, dns::DnsView,
    groups::GroupsView, log::LogView, placeholder, proxies::ProxiesView, settings as settings_view,
    usage::UsageView,
};

/// How often the UI and the tray refresh from `Client::latest()`.
pub const REFRESH: Duration = Duration::from_millis(250);

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Page {
    Dashboard,
    Connections,
    Groups,
    AppRules,
    Proxies,
    Dns,
    DataUsage,
    Log,
    Settings,
}

impl Page {
    pub const ALL: [Page; 9] = [
        Page::Dashboard,
        Page::Connections,
        Page::Groups,
        Page::AppRules,
        Page::Proxies,
        Page::Dns,
        Page::DataUsage,
        Page::Log,
        Page::Settings,
    ];

    pub fn label(self) -> &'static str {
        match self {
            Page::Dashboard => "Dashboard",
            Page::Connections => "Connections",
            Page::Groups => "Groups & rules",
            Page::AppRules => "App rules",
            Page::Proxies => "Proxies",
            Page::Dns => "DNS",
            Page::DataUsage => "Data usage",
            Page::Log => "Log",
            Page::Settings => "Settings",
        }
    }
}

/// Fire-and-forget requests whose errors are surfaced in the status bar.
#[derive(Default)]
pub struct Requests {
    pending: Vec<oneshot::Receiver<Response>>,
    pub last_error: Option<String>,
    app_rule_write: Option<AppRuleWrite>,
    app_rules: Option<Vec<q2route_core::config::AppRule>>,
    observed_app_rules: Option<Vec<q2route_core::config::AppRule>>,
    kill_switch_write: Option<AppRuleWrite>,
    kill_switch: Option<settings_view::KillSwitchDraft>,
    observed_kill_switch: Option<settings_view::KillSwitchDraft>,
}

/// One global gate, shared by every app-rule editor, including while hidden.
enum AppRuleWrite {
    Saving(oneshot::Receiver<Response>),
    Refreshing(oneshot::Receiver<Response>),
}

impl Requests {
    pub fn kill_switch_ready(&self) -> bool {
        self.kill_switch.is_some() && self.kill_switch_write.is_none()
    }

    pub fn kill_switch(&self) -> Option<&settings_view::KillSwitchDraft> {
        self.kill_switch.as_ref()
    }

    // Like app rules, never rebuild a replacement payload from a stale event.
    fn observe_kill_switch(
        &mut self,
        snap: &q2route_core::ipc::StateSnapshot,
        send: impl FnOnce(Request) -> oneshot::Receiver<Response>,
    ) {
        let draft = settings_view::KillSwitchDraft::from_config(&snap.config);
        let first = self.observed_kill_switch.is_none();
        let changed = self.observed_kill_switch.as_ref() != Some(&draft);
        self.observed_kill_switch = Some(draft.clone());
        if first && self.kill_switch_write.is_none() {
            self.kill_switch = Some(draft);
        } else if self.kill_switch_write.is_none() && (changed || self.kill_switch.is_none()) {
            self.kill_switch_write = Some(AppRuleWrite::Refreshing(send(Request::GetState)));
        }
    }

    pub fn write_kill_switch(
        &mut self,
        draft: settings_view::KillSwitchDraft,
        send: impl FnOnce(Request) -> oneshot::Receiver<Response>,
    ) {
        if self.kill_switch_ready() {
            self.kill_switch_write = Some(AppRuleWrite::Saving(send(draft.request())));
        }
    }

    fn poll_kill_switch(&mut self, send: impl FnOnce(Request) -> oneshot::Receiver<Response>) {
        let Some(write) = self.kill_switch_write.as_mut() else {
            return;
        };
        let refreshing = matches!(write, AppRuleWrite::Refreshing(_));
        let rx = match write {
            AppRuleWrite::Saving(rx) | AppRuleWrite::Refreshing(rx) => rx,
        };
        let result = rx.try_recv();
        if matches!(result, Err(oneshot::error::TryRecvError::Empty)) {
            return;
        }
        self.kill_switch_write = None;
        match result {
            Ok(Response::Ok) if !refreshing => {
                self.kill_switch_write = Some(AppRuleWrite::Refreshing(send(Request::GetState)));
            }
            Ok(Response::State(snap)) if refreshing => {
                self.kill_switch = Some(settings_view::KillSwitchDraft::from_config(&snap.config));
            }
            other => {
                self.last_error = Some(match other {
                    Ok(Response::Error(e)) => e,
                    _ => "Kill switch update was not acknowledged".into(),
                });
                self.kill_switch = None;
            }
        }
    }

    pub fn app_rules_ready(&self) -> bool {
        self.app_rules.is_some() && self.app_rule_write.is_none()
    }

    pub fn app_rules(&self) -> &[q2route_core::config::AppRule] {
        self.app_rules.as_deref().unwrap_or_default()
    }

    /// The snapshot cache has no revision. Never adopt a changed cache value
    /// directly: a queued pre-write event may arrive after the write's response.
    /// GetState is ordered after our write and provides the authoritative base.
    fn observe_app_rules(
        &mut self,
        snap: &q2route_core::ipc::StateSnapshot,
        send: impl FnOnce(Request) -> oneshot::Receiver<Response>,
    ) {
        let rules = &snap.config.app_rules;
        let first = self.observed_app_rules.is_none();
        let changed = self.observed_app_rules.as_ref() != Some(rules);
        self.observed_app_rules = Some(rules.clone());
        if first && self.app_rule_write.is_none() {
            self.app_rules = Some(rules.clone());
        } else if self.app_rule_write.is_none() && (changed || self.app_rules.is_none()) {
            self.app_rule_write = Some(AppRuleWrite::Refreshing(send(Request::GetState)));
        }
    }

    pub fn write_app_rules(
        &mut self,
        rules: Vec<q2route_core::config::AppRule>,
        send: impl FnOnce(Request) -> oneshot::Receiver<Response>,
    ) {
        if self.app_rules_ready() {
            self.app_rule_write = Some(AppRuleWrite::Saving(send(Request::SetAppRules(rules))));
        }
    }

    fn poll_app_rules(&mut self, send: impl FnOnce(Request) -> oneshot::Receiver<Response>) {
        let Some(write) = self.app_rule_write.as_mut() else {
            return;
        };
        let refreshing = matches!(write, AppRuleWrite::Refreshing(_));
        let rx = match write {
            AppRuleWrite::Saving(rx) | AppRuleWrite::Refreshing(rx) => rx,
        };
        let result = rx.try_recv();
        if matches!(result, Err(oneshot::error::TryRecvError::Empty)) {
            return;
        }
        self.app_rule_write = None;
        match result {
            Ok(Response::Ok) if !refreshing => {
                self.app_rule_write = Some(AppRuleWrite::Refreshing(send(Request::GetState)));
            }
            Ok(Response::State(snap)) if refreshing => {
                self.app_rules = Some(snap.config.app_rules);
            }
            other => {
                self.last_error = Some(match other {
                    Ok(Response::Error(e)) => e,
                    _ => "App rules update was not acknowledged".into(),
                });
                // A failed/closed write may have reached the service; require
                // an authoritative refresh before allowing another replacement.
                self.app_rules = None;
            }
        }
    }

    pub fn send(&mut self, client: &Client, r: Request) {
        self.pending.push(client.send(r));
    }

    /// Collects finished responses; keeps the latest error.
    pub fn poll(&mut self) {
        self.pending.retain_mut(|rx| match rx.try_recv() {
            Ok(Response::Error(e)) => {
                self.last_error = Some(e);
                false
            }
            Ok(_) | Err(oneshot::error::TryRecvError::Closed) => false,
            Err(oneshot::error::TryRecvError::Empty) => true,
        });
    }
}

pub struct App {
    pub client: Client,
    pub page: Page,
    pub settings: UiSettings,
    pub requests: Requests,
    proxies: ProxiesView,
    dns: DnsView,
    usage: UsageView,
    groups: GroupsView,
    app_rules: AppRulesView,
    connections: ConnectionsView,
    log: LogView,
    leak: settings_view::LeakState,
    backup: settings_view::SettingsState,

    updater: Updater,
    tray: Option<Tray>,
    /// Set by the tray's Exit: the next close request is not turned into hide.
    exiting: bool,
    hide_on_start: bool,
    /// The window has been subclassed by `dpi_guard`.
    dpi_hooked: bool,
    /// True while we keep the window hidden in the tray.
    hidden: bool,
}

/// Shared offline-safe navigation. Creates only egui widgets; no App or client required.
pub fn navigation(ui: &mut egui::Ui, current: &mut Page) {
    let narrow = theme::compact_navigation(ui.available_width());
    egui::Panel::left("nav")
        .resizable(false)
        .frame(
            egui::Frame::new()
                .fill(theme::palette(ui).surface)
                .inner_margin(12),
        )
        .exact_size(if narrow { 164.0 } else { 184.0 })
        .show(ui, |ui| {
            egui::ScrollArea::vertical().show(ui, |ui| navigation_contents(ui, current));
        });
}

pub fn navigation_contents(ui: &mut egui::Ui, current: &mut Page) {
    let palette = theme::palette(ui);
    ui.add_space(theme::MD);
    ui.add(
        egui::Label::new(
            egui::RichText::new("Q2Route")
                .size(22.0)
                .strong()
                .color(palette.text),
        )
        .wrap_mode(egui::TextWrapMode::Extend),
    );
    ui.add_space(theme::XL);
    for page in Page::ALL {
        if matches!(page, Page::Proxies | Page::Log) {
            ui.add_space(theme::MD);
        }
        let selected = *current == page;
        let (rect, r) =
            ui.allocate_exact_size(egui::vec2(ui.available_width(), 36.0), egui::Sense::click());
        r.widget_info(|| {
            egui::WidgetInfo::selected(egui::Role::Button, true, selected, page.label())
        });
        let fill = if selected || r.hovered() {
            palette.raised
        } else {
            palette.surface
        };
        let painter = ui.painter();
        painter.rect(
            rect,
            theme::CONTROL_RADIUS,
            fill,
            egui::Stroke::new(1.0, if selected { palette.border } else { fill }),
            egui::StrokeKind::Inside,
        );
        let color = if selected {
            palette.accent
        } else if r.hovered() {
            palette.text
        } else {
            palette.secondary
        };
        // Left-aligned: icon, then the label.
        let icon_rect = egui::Rect::from_center_size(
            egui::pos2(rect.left() + 12.0 + icons::SIZE / 2.0, rect.center().y),
            egui::vec2(icons::SIZE, icons::SIZE),
        );
        Icon::for_page(page).paint(painter, icon_rect, color);
        painter.text(
            egui::pos2(icon_rect.right() + 10.0, rect.center().y),
            egui::Align2::LEFT_CENTER,
            page.label(),
            egui::FontId::proportional(14.0),
            color,
        );
        if selected {
            ui.painter().rect_filled(
                egui::Rect::from_min_size(
                    r.rect.left_top() + egui::vec2(0.0, 8.0),
                    egui::vec2(3.0, 20.0),
                ),
                1,
                palette.accent,
            );
        }
        if r.clicked() {
            *current = page;
        }
    }
}

/// Shared banner using an injected client (the preview can supply Client::preview).
pub fn kill_switch_banner(
    ui: &mut egui::Ui,
    active: bool,
    connected: bool,
    client: &Client,
    requests: &mut Requests,
) {
    if !active {
        return;
    }
    egui::Frame::new()
        .fill(theme::palette(ui).raised)
        .stroke(egui::Stroke::new(1.0, theme::palette(ui).error))
        .corner_radius(10)
        .inner_margin(12.0)
        .show(ui, |ui| {
            ui.visuals_mut().override_text_color = Some(theme::palette(ui).text);
            ui.label("Kill switch is blocking the internet because routing is stopped.");
            ui.horizontal(|ui| {
                if ui
                    .add_enabled(connected, egui::Button::new("Start routing"))
                    .clicked()
                {
                    requests.send(client, Request::Start);
                }
                if ui
                    .add_enabled(
                        connected && requests.kill_switch_ready(),
                        egui::Button::new("Turn off kill switch"),
                    )
                    .clicked()
                {
                    if let Some(draft) = requests.kill_switch().cloned() {
                        requests.write_kill_switch(draft.disabled(), |r| client.send(r));
                    }
                }
            });
        });
    ui.add_space(8.0);
}

impl App {
    /// `hidden` (`--minimized`): start in the tray. eframe always shows the
    /// window after its first frame, so it is hidden again from the first
    /// `logic` call; without a tray icon it stays visible.
    pub fn new(
        cc: &eframe::CreationContext<'_>,
        client: Client,
        settings: UiSettings,
        hidden: bool,
    ) -> App {
        let ctx = &cc.egui_ctx;
        theme::apply(ctx, settings.theme);
        let mut requests = Requests::default();
        let tray = Tray::new(ctx)
            .map_err(|e| requests.last_error = Some(format!("Tray icon: {e}")))
            .ok();
        App {
            client,
            page: Page::Dashboard,
            settings,
            requests,
            proxies: ProxiesView::default(),
            dns: DnsView::default(),
            usage: UsageView::default(),
            groups: GroupsView::default(),
            app_rules: AppRulesView::default(),
            connections: ConnectionsView::default(),
            log: LogView::default(),
            leak: settings_view::LeakState::default(),
            backup: settings_view::SettingsState::default(),

            updater: Updater::new(Instant::now()),
            hide_on_start: hidden && tray.is_some(),
            dpi_hooked: false,
            tray,
            exiting: false,
            hidden: false,
        }
    }

    fn hide_window(&mut self, ctx: &egui::Context) {
        self.hidden = true;
        ctx.send_viewport_cmd(egui::ViewportCommand::Visible(false));
    }

    fn show_window(&mut self, ctx: &egui::Context) {
        self.hidden = false;
        ctx.send_viewport_cmd(egui::ViewportCommand::Visible(true));
        ctx.send_viewport_cmd(egui::ViewportCommand::Minimized(false));
        ctx.send_viewport_cmd(egui::ViewportCommand::Focus);
    }
}

impl eframe::App for App {
    fn logic(&mut self, ctx: &egui::Context, frame: &mut eframe::Frame) {
        self.requests.poll();
        self.requests.poll_app_rules(|r| self.client.send(r));
        self.requests.poll_kill_switch(|r| self.client.send(r));
        // A started setup closes and relaunches the UI itself (taskkill in
        // PrepareToInstall); exiting here would lose the window if UAC is cancelled.
        let _ = self.updater.poll(ctx, self.settings.check_updates);
        if !self.dpi_hooked && frame.winit_window().is_some() {
            // One attempt only: the handle either exists now or never will.
            self.dpi_hooked = true;
            if let Ok(h) = raw_window_handle::HasWindowHandle::window_handle(frame) {
                if let raw_window_handle::RawWindowHandle::Win32(w) = h.as_raw() {
                    let hwnd = w.hwnd.get() as windows_sys::Win32::Foundation::HWND;
                    // SAFETY: eframe's own window, and we run on its UI thread.
                    unsafe { crate::dpi_guard::install(hwnd) };
                    crate::file_dialog::set_owner(hwnd);
                }
            }
        }
        if std::mem::take(&mut self.hide_on_start) {
            self.hide_window(ctx);
        }
        // A second instance shows us with ShowWindow behind winit's back;
        // re-send Visible(true) so winit's own visibility flag matches again.
        let shown = frame.winit_window().and_then(|w| w.is_visible());
        if self.hidden && shown == Some(true) {
            self.show_window(ctx);
        }
        let actions = match self.tray.as_mut() {
            Some(tray) => {
                tray.tick(self.client.latest().as_ref(), self.settings.tray_graph);
                tray.poll()
            }
            None => vec![],
        };
        for a in actions {
            match a {
                TrayAction::Open => self.show_window(ctx),
                TrayAction::Exit => {
                    // Closes the UI only; the service keeps routing.
                    self.exiting = true;
                    ctx.send_viewport_cmd(egui::ViewportCommand::Close);
                }
                TrayAction::Send(r) => self.requests.send(&self.client, *r),
            }
        }
        let close = ctx.input(|i| i.viewport().close_requested());
        if close && !self.exiting && self.settings.close_to_tray && self.tray.is_some() {
            ctx.send_viewport_cmd(egui::ViewportCommand::CancelClose);
            self.hide_window(ctx);
        }
        ctx.request_repaint_after(REFRESH);
    }

    fn ui(&mut self, ui: &mut egui::Ui, _frame: &mut eframe::Frame) {
        ui.ctx().set_theme(self.settings.theme.preference());
        let snap = self.client.latest();
        let connected = self.client.connected();
        if let Some(snap) = snap.as_ref().filter(|_| connected) {
            self.requests
                .observe_app_rules(snap, |r| self.client.send(r));
            self.requests
                .observe_kill_switch(snap, |r| self.client.send(r));
        } else {
            self.requests.app_rules = None;
            self.requests.observed_app_rules = None;
            self.requests.kill_switch = None;
            self.requests.observed_kill_switch = None;
        }
        navigation(ui, &mut self.page);
        if let Some(err) = self.requests.last_error.clone() {
            egui::Panel::bottom("status").show(ui, |ui| {
                ui.horizontal(|ui| {
                    ui.colored_label(ui.visuals().error_fg_color, format!("Error: {err}"));
                    if widgets::button(ui, "Dismiss", ButtonKind::Secondary).clicked() {
                        self.requests.last_error = None;
                    }
                });
            });
        }
        egui::CentralPanel::default_margins().show(ui, |ui| {
            self.updater.banner(ui);
            kill_switch_banner(
                ui,
                snap.as_ref().is_some_and(|s| s.kill_switch_active),
                connected,
                &self.client,
                &mut self.requests,
            );
            if !connected {
                dashboard::service_banner(ui);
            }
            if self.page == Page::Connections {
                // Has its own virtualised scroll area.
                self.connections
                    .show(ui, snap.as_ref(), &self.client, &mut self.requests);
                return;
            }
            if self.page == Page::Log {
                // Has its own virtualised scroll area.
                self.log.show(ui, &self.client);
                return;
            }
            egui::ScrollArea::vertical()
                .auto_shrink(false)
                .show(ui, |ui| match self.page {
                    Page::Dashboard => {
                        dashboard::show(ui, snap.as_ref(), &self.client, &mut self.requests)
                    }
                    Page::Groups => {
                        self.groups
                            .show(ui, snap.as_ref(), &self.client, &mut self.requests)
                    }
                    Page::AppRules => {
                        self.app_rules
                            .show(ui, snap.as_ref(), &self.client, &mut self.requests)
                    }
                    Page::Proxies => {
                        self.proxies
                            .show(ui, snap.as_ref(), &self.client, &mut self.requests)
                    }
                    Page::Dns => self.dns.show(ui, snap.as_ref(), &self.client),
                    Page::DataUsage => {
                        self.usage
                            .show(ui, snap.as_ref(), &self.client, &mut self.requests)
                    }
                    Page::Settings => {
                        settings_view::show(
                            ui,
                            &mut self.settings,
                            &mut self.requests,
                            &self.client,
                            &mut self.leak,
                            &mut self.backup,
                            &mut self.updater,
                        );
                    }
                    _ => placeholder::show(ui, self.page.label()),
                });
        });
    }
}

#[cfg(test)]
mod app_rule_write_tests {
    use super::*;
    use q2route_core::config::Config;
    use q2route_core::ipc::StateSnapshot;

    fn snapshot(rules: Vec<q2route_core::config::AppRule>) -> StateSnapshot {
        StateSnapshot {
            running: false,
            kill_switch_active: false,
            kill_switch_skipped_apps: vec![],
            config: Config {
                app_rules: rules,
                ..Config::seed()
            },
            groups: Default::default(),
            proxy_up: Default::default(),
            total_up_bps: 0,
            total_down_bps: 0,
            proxy_servers: vec![],
        }
    }

    #[test]
    fn kill_switch_serializes_writes_and_ignores_stale_cache() {
        let mut req = Requests::default();
        let old = snapshot(vec![]);
        req.observe_kill_switch(&old, |_| panic!("initial"));
        let mut draft = req.kill_switch().unwrap().clone();
        draft.enabled = true;
        draft.allow_lan = false;
        draft.apps.push(r"C:\A.exe".into());
        let (tx, rx) = oneshot::channel();
        req.write_kill_switch(draft.clone(), |r| {
            assert_eq!(r, draft.request());
            rx
        });
        req.write_kill_switch(draft.disabled(), |_| panic!("busy gate"));
        assert!(!req.kill_switch_ready());
        tx.send(Response::Ok).unwrap();
        let (tx, rx) = oneshot::channel();
        req.poll_kill_switch(|r| {
            assert_eq!(r, Request::GetState);
            rx
        });
        assert!(!req.kill_switch_ready());
        let mut fresh = old.clone();
        fresh.config.settings.kill_switch = true;
        fresh.config.settings.kill_switch_allow_lan = false;
        fresh.config.settings.kill_switch_apps = draft.apps.clone();
        tx.send(Response::State(fresh)).unwrap();
        req.poll_kill_switch(|_| panic!("no request"));
        req.observe_kill_switch(&old, |_| panic!("unchanged stale cache"));
        assert!(req.kill_switch_ready());
        assert_eq!(req.kill_switch(), Some(&draft));
        let (_tx, rx) = oneshot::channel();
        req.write_kill_switch(req.kill_switch().unwrap().disabled(), |r| {
            assert_eq!(r, draft.disabled().request());
            rx
        });
    }

    #[test]
    fn changed_kill_switch_event_uses_ordered_read_and_closed_read_recovers() {
        let mut req = Requests::default();
        let old = snapshot(vec![]);
        req.observe_kill_switch(&old, |_| panic!("initial"));
        let mut changed = old.clone();
        changed
            .config
            .settings
            .kill_switch_apps
            .push(r"C:\Other.exe".into());
        let (tx, rx) = oneshot::channel();
        req.observe_kill_switch(&changed, |r| {
            assert_eq!(r, Request::GetState);
            rx
        });
        assert!(!req.kill_switch_ready());
        assert!(req.kill_switch().unwrap().apps.is_empty());
        drop(tx);
        req.poll_kill_switch(|_| panic!("closed read"));
        assert!(req.kill_switch().is_none());
        let (tx, rx) = oneshot::channel();
        req.observe_kill_switch(&changed, |_| rx);
        tx.send(Response::State(changed.clone())).unwrap();
        req.poll_kill_switch(|_| panic!("done"));
        assert!(req.kill_switch_ready());
        assert_eq!(
            req.kill_switch().unwrap().apps,
            changed.config.settings.kill_switch_apps
        );
    }

    #[test]
    fn failed_kill_switch_write_requires_authoritative_recovery() {
        let mut req = Requests::default();
        let snap = snapshot(vec![]);
        req.observe_kill_switch(&snap, |_| panic!("initial"));
        let (tx, rx) = oneshot::channel();
        req.write_kill_switch(req.kill_switch().unwrap().disabled(), |_| rx);
        tx.send(Response::Error("denied".into())).unwrap();
        req.poll_kill_switch(|_| panic!("no request"));
        assert!(!req.kill_switch_ready());
        assert_eq!(req.last_error.as_deref(), Some("denied"));
        let (tx, rx) = oneshot::channel();
        req.observe_kill_switch(&snap, |r| {
            assert_eq!(r, Request::GetState);
            rx
        });
        tx.send(Response::State(snap)).unwrap();
        req.poll_kill_switch(|_| panic!("no request"));
        assert!(req.kill_switch_ready());
    }

    #[test]
    fn rapid_blocks_are_globally_gated_then_use_fresh_rules() {
        let mut req = Requests::default();
        let mut sent = vec![];
        let mut replies = vec![];
        let mut send = |r| {
            sent.push(r);
            let (tx, rx) = oneshot::channel();
            replies.push(tx);
            rx
        };
        req.observe_app_rules(&snapshot(vec![]), &mut send);
        let mut a = req.app_rules().to_vec();
        crate::views::app_rules::set_internet(&mut a, r"C:\A.exe", false).unwrap();
        req.write_app_rules(a.clone(), &mut send);
        assert!(!req.app_rules_ready());
        req.write_app_rules(vec![], &mut send); // Another page cannot overwrite A.
        drop(send);
        assert_eq!(sent.len(), 1);
        replies.remove(0).send(Response::Ok).unwrap();
        let (tx, rx) = oneshot::channel();
        req.poll_app_rules(|r| {
            assert_eq!(r, Request::GetState);
            rx
        });
        assert!(!req.app_rules_ready());
        tx.send(Response::State(snapshot(a.clone()))).unwrap();
        req.poll_app_rules(|_| panic!("no request"));
        assert!(req.app_rules_ready());
        let mut b = req.app_rules().to_vec();
        crate::views::app_rules::set_internet(&mut b, r"C:\B.exe", false).unwrap();
        assert_eq!(b.len(), 2);
        assert!(b.contains(&a[0]));
        let (_tx, rx) = oneshot::channel();
        req.write_app_rules(b.clone(), |r| {
            assert_eq!(r, Request::SetAppRules(b));
            rx
        });
        assert!(!req.app_rules_ready());
    }

    #[test]
    fn delayed_stale_event_requires_ordered_read_not_cache_adoption() {
        let mut req = Requests::default();
        let mut rules = vec![];
        crate::views::app_rules::set_internet(&mut rules, r"C:\A.exe", false).unwrap();
        req.observe_app_rules(&snapshot(rules.clone()), |_| panic!("initial"));
        let (tx, rx) = oneshot::channel();
        req.observe_app_rules(&snapshot(vec![]), |r| {
            assert_eq!(r, Request::GetState);
            rx
        });
        assert!(!req.app_rules_ready());
        assert_eq!(req.app_rules(), rules);
        tx.send(Response::State(snapshot(rules.clone()))).unwrap();
        req.poll_app_rules(|_| panic!("no request"));
        assert!(req.app_rules_ready());
        assert_eq!(req.app_rules(), rules);
    }

    #[test]
    fn closed_write_requires_refresh_and_recovers() {
        let mut req = Requests::default();
        let snap = snapshot(vec![]);
        req.observe_app_rules(&snap, |_| panic!("initial"));
        let (tx, rx) = oneshot::channel();
        req.write_app_rules(vec![], |_| rx);
        drop(tx);
        req.poll_app_rules(|_| panic!("no request"));
        assert!(!req.app_rules_ready());
        assert!(req.last_error.is_some());
        let (tx, rx) = oneshot::channel();
        req.observe_app_rules(&snap, |_| rx);
        tx.send(Response::State(snap)).unwrap();
        req.poll_app_rules(|_| panic!("no request"));
        assert!(req.app_rules_ready());
    }

    #[test]
    fn cross_page_supersession_and_stale_snapshot_do_not_freeze_or_regress() {
        let mut req = Requests::default();
        let old = snapshot(vec![]);
        req.observe_app_rules(&old, |_| panic!("initial snapshot needs no read"));
        let mut submitted = vec![];
        crate::views::app_rules::set_internet(&mut submitted, r"C:\A.exe", false).unwrap();
        let (tx, rx) = oneshot::channel();
        req.write_app_rules(submitted.clone(), |_| rx);
        tx.send(Response::Ok).unwrap();
        let (tx, rx) = oneshot::channel();
        req.poll_app_rules(|_| rx);
        // Fresh state can supersede the submitted historical value.
        let mut fresh = submitted;
        crate::views::app_rules::set_internet(&mut fresh, r"C:\B.exe", false).unwrap();
        tx.send(Response::State(snapshot(fresh.clone()))).unwrap();
        req.poll_app_rules(|_| panic!("no request"));
        req.observe_app_rules(&old, |_| panic!("unchanged stale cache ignored"));
        assert!(req.app_rules_ready());
        assert_eq!(req.app_rules(), fresh);
        fresh[0].enabled = false; // App rules edit starts from coordinator, not old page state.
        let (_tx, rx) = oneshot::channel();
        req.write_app_rules(fresh.clone(), |r| {
            assert_eq!(r, Request::SetAppRules(fresh));
            rx
        });
        assert!(!req.app_rules_ready());
    }
}

#[cfg(test)]
mod navigation_tests {
    use super::*;

    #[test]
    fn shared_navigation_keeps_every_label_on_one_line() {
        for width in [520.0, 1200.0] {
            let ctx = egui::Context::default();
            theme::apply(&ctx, true);
            let mut page = Page::Dashboard;
            let mut output = ctx.run_ui(
                egui::RawInput {
                    screen_rect: Some(egui::Rect::from_min_size(
                        egui::Pos2::ZERO,
                        egui::vec2(width, 700.0),
                    )),
                    ..Default::default()
                },
                |ui| navigation(ui, &mut page),
            );
            let mut labels = Vec::new();
            fn collect(shape: &egui::Shape, labels: &mut Vec<(String, usize, f32)>) {
                match shape {
                    egui::Shape::Vec(shapes) => {
                        for shape in shapes {
                            collect(shape, labels);
                        }
                    }
                    egui::Shape::Text(text) => labels.push((
                        text.galley.job.text.clone(),
                        text.galley.rows.len(),
                        text.pos.x + text.galley.size().x,
                    )),
                    _ => {}
                }
            }
            for shape in &output.shapes {
                collect(&shape.shape, &mut labels);
            }
            for label in std::iter::once("Q2Route").chain(Page::ALL.map(Page::label)) {
                let (_, rows, right) = labels
                    .iter()
                    .find(|(text, _, _)| text == label)
                    .unwrap_or_else(|| panic!("missing {label}"));
                assert_eq!(*rows, 1, "{label} wraps at {width}");
                assert!(
                    *right < if width < 640.0 { 164.0 } else { 184.0 },
                    "{label} escapes sidebar"
                );
            }
            assert_eq!(page, Page::Dashboard);
            output.textures_delta.clear();
        }
    }
}
