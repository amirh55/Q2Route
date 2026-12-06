//! Settings page: General, Appearance, Geo data, Backup, Updates, Leak check.

use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use eframe::egui;
use q2route_core::config::Config;
use q2route_core::ipc::{GeoFile, GeoStatus, Request, Response};
use q2route_core::leak::{Level, Verdict};
use tokio::sync::oneshot;

use crate::app::Requests;
use crate::client::Client;
use crate::file_dialog;
use crate::leak::LeakCheck;
use crate::settings::{set_autostart, Theme, UiSettings};
use crate::theme::{self, widgets, ButtonKind, MessageKind};
use crate::update::{self, Updater};
use crate::views::log::local_offset_min;
use crate::views::usage::fmt_bytes;

/// Complete replacement payload, always based on the ordered service read.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct KillSwitchDraft {
    pub enabled: bool,
    pub allow_lan: bool,
    pub apps: Vec<String>,
}

impl KillSwitchDraft {
    pub fn from_config(cfg: &Config) -> Self {
        Self {
            enabled: cfg.settings.kill_switch,
            allow_lan: cfg.settings.kill_switch_allow_lan,
            apps: cfg.settings.kill_switch_apps.clone(),
        }
    }

    pub fn request(&self) -> Request {
        Request::SetKillSwitch {
            enabled: self.enabled,
            allow_lan: self.allow_lan,
            apps: self.apps.clone(),
        }
    }

    pub fn disabled(&self) -> Self {
        Self {
            enabled: false,
            ..self.clone()
        }
    }

    pub fn add_app(&mut self, app: String) -> Result<(), String> {
        use super::app_rules::{exact_exe, pattern_key};
        if !exact_exe(&app) {
            return Err("Choose a full executable path".into());
        }
        if self
            .apps
            .iter()
            .any(|p| pattern_key(p) == pattern_key(&app))
        {
            return Err("Allowed app already exists".into());
        }
        self.apps.push(app);
        Ok(())
    }
}

fn allowed_app_warning(path: &str) -> String {
    format!("Allowed app not found: {path}")
}

#[derive(Default)]
pub struct KillSwitchView {
    picking: Option<super::groups::ProcPicker>,
    message: Option<String>,
}

impl KillSwitchView {
    pub fn show(&mut self, ui: &mut egui::Ui, client: &Client, req: &mut Requests) {
        widgets::section(ui, "Kill switch");
        ui.label("Blocks the internet whenever Q2Route is not routing (stopped, crashed or starting up), so nothing goes out with your real IP.");
        if let Some(snapshot) = client.latest() {
            for path in &snapshot.kill_switch_skipped_apps {
                widgets::message(ui, &allowed_app_warning(path), MessageKind::Warning);
            }
        }
        let ready = client.connected() && req.kill_switch_ready();
        let preview_draft = if client.is_preview() {
            client
                .latest()
                .map(|s| KillSwitchDraft::from_config(&s.config))
        } else {
            None
        };
        let Some(mut draft) = preview_draft.or_else(|| req.kill_switch().cloned()) else {
            ui.weak("Waiting for service state…");
            return;
        };
        let mut changed = false;
        ui.add_enabled_ui(ready, |ui| {
            changed |=
                widgets::toggle_row(ui, &mut draft.enabled, "Enable kill switch", "").changed();
            changed |=
                widgets::toggle_row(ui, &mut draft.allow_lan, "Allow local network", "").changed();
            ui.label("Allowed apps (can access the internet while blocked):");
            let mut app = None;
            ui.horizontal(|ui| {
                if widgets::button(ui, "Add running process…", ButtonKind::Secondary).clicked() {
                    self.picking = Some(super::groups::ProcPicker::new(client));
                }
                if widgets::button(ui, "Add exe…", ButtonKind::Secondary).clicked() {
                    app = file_dialog::pick_exe().map(|p| p.to_string_lossy().into_owned());
                }
            });
            if let Some(picker) = self.picking.as_mut() {
                let (close, picked) = picker.show(ui, true);
                if picked.is_some() || close {
                    app = picked;
                    self.picking = None;
                }
            }
            if let Some(app) = app {
                match draft.add_app(app) {
                    Ok(()) => {
                        changed = true;
                        self.message = None;
                    }
                    Err(e) => self.message = Some(e),
                }
            }
            let mut remove = None;
            for (i, app) in draft.apps.iter().enumerate() {
                ui.push_id(("kill_switch_app", i), |ui| {
                    ui.horizontal(|ui| {
                        ui.label(app);
                        if widgets::button(ui, "Remove", ButtonKind::Danger).clicked() {
                            remove = Some(i);
                        }
                    });
                });
            }
            if let Some(i) = remove {
                draft.apps.remove(i);
                changed = true;
            }
        });
        if changed {
            req.write_kill_switch(draft, |r| client.send(r));
        }
        if !ready {
            ui.weak("Waiting for service state…");
        }
        if let Some(message) = &self.message {
            widgets::message(ui, message, MessageKind::Error);
        }
    }
}

#[cfg(test)]
mod kill_switch_tests {
    use super::*;

    #[test]
    fn missing_allowed_app_warning_preserves_exact_path() {
        assert_eq!(
            allowed_app_warning(r"C:\Missing\proxy.exe"),
            r"Allowed app not found: C:\Missing\proxy.exe"
        );
    }

    #[test]
    fn allowed_apps_require_exact_exe_and_reject_normalized_duplicates() {
        let mut draft = KillSwitchDraft {
            enabled: true,
            allow_lan: false,
            apps: vec![],
        };
        assert!(draft.add_app(r"C:\Apps\One.exe".into()).is_ok());
        assert!(draft.add_app("c:/apps/ONE.exe".into()).is_err());
        for invalid in ["one.exe", r"C:\Apps\", r"C:\Apps\*.exe"] {
            assert!(draft.add_app(invalid.into()).is_err());
        }
        assert_eq!(draft.apps, vec![r"C:\Apps\One.exe"]);
    }

    #[test]
    fn disabling_preserves_lan_and_app_exceptions() {
        let draft = KillSwitchDraft {
            enabled: true,
            allow_lan: false,
            apps: vec![r"C:\A.exe".into()],
        };
        assert_eq!(
            draft.disabled().request(),
            Request::SetKillSwitch {
                enabled: false,
                allow_lan: false,
                apps: draft.apps.clone(),
            }
        );
        assert!(draft.enabled);
    }
}

/// Import files bigger than this are refused before parsing.
pub const MAX_IMPORT_BYTES: u64 = 1024 * 1024;

/// Leak-check state kept by the app: the running probe and the last verdict.
#[derive(Default)]
pub struct LeakState {
    check: Option<LeakCheck>,
    verdict: Option<Verdict>,
}

/// Settings-page state kept by the app, including geo data, backup and kill switch.
#[derive(Default)]
pub struct SettingsState {
    kill_switch: KillSwitchView,
    geo: Option<GeoStatus>,
    geo_rx: Option<oneshot::Receiver<Response>>,
    /// The pending request is an `UpdateGeo` (not a plain status read).
    geo_updating: bool,
    /// Line shown under the geo buttons after an update.
    geo_msg: Option<String>,
    last_shown: Option<Instant>,
    include_passwords: bool,
    /// A parsed import waiting for the Yes/No answer.
    confirm: Option<Config>,
    import_rx: Option<oneshot::Receiver<Response>>,
    export_pending: Option<(PathBuf, oneshot::Receiver<Response>)>,
    /// Result line under the Backup buttons.
    message: Option<(bool, String)>,
}

const EXPORT_PASSWORD_WARNING: &str = "The file will contain your proxy passwords in plain text.";

fn export_request(include_passwords: bool) -> Request {
    Request::ExportConfig { include_passwords }
}

fn export_reply(reply: Response) -> Result<(String, usize), String> {
    match reply {
        // Older services did not report omitted passwords.
        Response::ConfigText(text) => Ok((text, 0)),
        Response::ConfigExport {
            text,
            unreadable_passwords,
        } => Ok((text, unreadable_passwords)),
        Response::Error(error) => Err(format!("Export failed: {error}")),
        _ => Err("Export failed: unexpected service reply.".into()),
    }
}

fn write_export(path: &Path, reply: Response) -> Result<String, String> {
    let (text, unreadable_passwords) = export_reply(reply)?;
    std::fs::write(path, text).map_err(|e| format!("Export failed: {e}"))?;
    let mut message = format!("Exported to {}", path.display());
    if unreadable_passwords > 0 {
        message.push_str(&format!(
            "\n{unreadable_passwords} proxy password(s) couldn't be read and were not exported."
        ));
    }
    Ok(message)
}

/// Reads and validates an import file (at most 1 MiB).
pub fn read_import(path: &Path) -> Result<Config, String> {
    let len = std::fs::metadata(path)
        .map_err(|e| format!("Import failed: {e}"))?
        .len();
    if len > MAX_IMPORT_BYTES {
        return Err("Import failed: the file is bigger than 1 MiB.".into());
    }
    let bytes = std::fs::read(path).map_err(|e| format!("Import failed: {e}"))?;
    let text = String::from_utf8(bytes)
        .map_err(|_| "Import failed: the file is not a text (TOML) file.".to_string())?;
    // Some editors save UTF-8 with a BOM, which TOML does not allow.
    let text = text.strip_prefix('\u{feff}').unwrap_or(&text);
    Config::parse(text).map_err(|e| format!("Import failed: {e}"))
}

/// (year, month, day) of a day count since 1970-01-01 (proleptic Gregorian).
fn civil_from_days(z: i64) -> (i64, u32, u32) {
    let z = z + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let m = if mp < 10 { mp + 3 } else { mp - 9 } as u32;
    let y = yoe + era * 400 + i64::from(m <= 2);
    (y, m, d)
}

/// `2026-11-15 (4.1 MB)`, or `missing`. `offset_min` is the local UTC offset.
pub fn fmt_geo(f: Option<&GeoFile>, offset_min: i32) -> String {
    let Some(f) = f else {
        return "missing".into();
    };
    let secs = (f.modified_ms / 1000) as i64 + i64::from(offset_min) * 60;
    let (y, m, d) = civil_from_days(secs.div_euclid(86_400));
    format!("{y:04}-{m:02}-{d:02} ({})", fmt_bytes(f.size))
}

/// The line shown after an update.
pub fn geo_update_line(updated: &[String]) -> String {
    if updated.is_empty() {
        "No newer geo files found (v2rayN, xray, v2ray or sing-box must be running).".into()
    } else {
        format!("Updated: {}", updated.join(", "))
    }
}

pub fn level_color(palette: theme::Palette, level: Level) -> egui::Color32 {
    match level {
        Level::NoLeak => palette.direct,
        Level::Leak => palette.block,
        Level::CantTell => palette.muted,
    }
}

pub fn show(
    ui: &mut egui::Ui,
    s: &mut UiSettings,
    req: &mut Requests,
    client: &Client,
    leak: &mut LeakState,
    backup: &mut SettingsState,
    updater: &mut Updater,
) {
    widgets::header(ui, "Settings", "");
    ui.add_space(theme::SM);
    widgets::card(ui, |ui| {
        let mut changed = false;
        if widgets::toggle_row(ui, &mut s.start_with_windows, "Start with Windows", "").changed() {
            match set_autostart(s.start_with_windows) {
                Ok(()) => changed = true,
                Err(e) => {
                    s.start_with_windows = !s.start_with_windows;
                    req.last_error = Some(format!("Start with Windows: {e}"));
                }
            }
        }
        changed |= widgets::toggle_row(ui, &mut s.close_to_tray, "Close to tray", "").changed();
        if changed {
            if let Err(e) = s.save() {
                req.last_error = Some(format!("Saving settings: {e}"));
            }
        }
    });
    widgets::card(ui, |ui| appearance_section(ui, s, req));
    widgets::card(ui, |ui| backup.kill_switch.show(ui, client, req));
    widgets::card(ui, |ui| geo_section(ui, client, req, backup));
    widgets::card(ui, |ui| backup_section(ui, client, backup));
    widgets::card(ui, |ui| updates_section(ui, s, req, updater));
    widgets::card(ui, |ui| leak_section(ui, client, leak));
}

fn appearance_section(ui: &mut egui::Ui, s: &mut UiSettings, req: &mut Requests) {
    widgets::section(ui, "Appearance");
    ui.add_space(theme::SM);
    let mut changed = false;
    ui.horizontal_wrapped(|ui| {
        ui.label("Theme:");
        for (t, label) in [
            (Theme::Dark, "Dark"),
            (Theme::Light, "Light"),
            (Theme::System, "Follow Windows"),
        ] {
            if ui.selectable_value(&mut s.theme, t, label).changed() {
                ui.ctx().set_theme(s.theme.preference());
                changed = true;
            }
        }
    });
    changed |=
        widgets::toggle_row(ui, &mut s.tray_graph, "Traffic graph in the tray icon", "").changed();
    if changed {
        if let Err(e) = s.save() {
            req.last_error = Some(format!("Saving settings: {e}"));
        }
    }
}

fn geo_section(ui: &mut egui::Ui, client: &Client, req: &mut Requests, b: &mut SettingsState) {
    // The page was just opened (it is drawn every frame while it is open).
    let fresh = b
        .last_shown
        .is_none_or(|t| t.elapsed() > Duration::from_secs(2));
    b.last_shown = Some(Instant::now());
    if fresh && b.geo_rx.is_none() && client.connected() && !client.is_preview() {
        b.geo_rx = Some(client.send(Request::GetGeoStatus));
        b.geo_updating = false;
        b.geo_msg = None;
    }
    if let Some(rx) = b.geo_rx.as_mut() {
        let done = match rx.try_recv() {
            Ok(Response::Geo(g)) => {
                if b.geo_updating {
                    b.geo_msg = Some(geo_update_line(&g.updated));
                }
                b.geo = Some(g);
                true
            }
            Ok(Response::Error(e)) => {
                req.last_error = Some(e);
                true
            }
            Ok(_) | Err(oneshot::error::TryRecvError::Closed) => true,
            Err(oneshot::error::TryRecvError::Empty) => {
                ui.ctx().request_repaint_after(Duration::from_millis(200));
                false
            }
        };
        if done {
            b.geo_rx = None;
            b.geo_updating = false;
        }
    }
    widgets::section(ui, "Geo data");
    ui.add_space(theme::SM);
    let off = local_offset_min();
    let g = b.geo.clone().unwrap_or_default();
    ui.label(format!("geoip.dat: {}", fmt_geo(g.geoip.as_ref(), off)));
    ui.label(format!("geosite.dat: {}", fmt_geo(g.geosite.as_ref(), off)));
    ui.horizontal(|ui| {
        let can = client.connected() && b.geo_rx.is_none();
        if ui
            .add_enabled_ui(can, |ui| {
                widgets::button(ui, "Update now", ButtonKind::Secondary)
            })
            .inner
            .clicked()
        {
            b.geo_rx = Some(client.send(Request::UpdateGeo));
            b.geo_updating = true;
            b.geo_msg = None;
        }
        if b.geo_updating {
            ui.spinner();
        }
    });
    if let Some(m) = &b.geo_msg {
        ui.label(m);
    }
}

fn backup_section(ui: &mut egui::Ui, client: &Client, b: &mut SettingsState) {
    if let Some((path, rx)) = b.export_pending.as_mut() {
        let result = match rx.try_recv() {
            Ok(reply) => Some(write_export(path, reply)),
            Err(oneshot::error::TryRecvError::Closed) => {
                Some(Err("Export failed: disconnected.".into()))
            }
            Err(oneshot::error::TryRecvError::Empty) => {
                ui.ctx().request_repaint_after(Duration::from_millis(200));
                None
            }
        };
        if let Some(result) = result {
            b.message = Some(match result {
                Ok(message) => (false, message),
                Err(error) => (true, error),
            });
            b.export_pending = None;
        }
    }
    if let Some(rx) = b.import_rx.as_mut() {
        let done = match rx.try_recv() {
            Ok(Response::Error(e)) => {
                b.message = Some((true, format!("Import failed: {e}")));
                true
            }
            Ok(_) => {
                b.message = Some((
                    false,
                    "Imported. A backup is kept as config.toml.bak.".into(),
                ));
                true
            }
            Err(oneshot::error::TryRecvError::Closed) => true,
            Err(oneshot::error::TryRecvError::Empty) => {
                ui.ctx().request_repaint_after(Duration::from_millis(200));
                false
            }
        };
        if done {
            b.import_rx = None;
        }
    }
    widgets::section(ui, "Backup");
    ui.add_space(theme::SM);
    widgets::toggle_row(ui, &mut b.include_passwords, "Include proxy passwords", "");
    if b.include_passwords {
        ui.colored_label(theme::palette(ui).warning, EXPORT_PASSWORD_WARNING);
    }
    ui.horizontal(|ui| {
        if ui
            .add_enabled_ui(client.connected() && b.export_pending.is_none(), |ui| {
                widgets::button(ui, "Export…", ButtonKind::Secondary)
            })
            .inner
            .clicked()
        {
            if let Some(path) = file_dialog::pick_save("q2route-config.toml") {
                b.export_pending = Some((path, client.send(export_request(b.include_passwords))));
                b.message = None;
            }
        }
        let can = client.connected() && b.import_rx.is_none() && b.confirm.is_none();
        if ui
            .add_enabled_ui(can, |ui| {
                widgets::button(ui, "Import…", ButtonKind::Secondary)
            })
            .inner
            .clicked()
        {
            if let Some(path) = file_dialog::pick_open("TOML files (*.toml)") {
                match read_import(&path) {
                    Ok(cfg) => {
                        b.confirm = Some(cfg);
                        b.message = None;
                    }
                    Err(e) => b.message = Some((true, e)),
                }
            }
        }
    });
    if b.confirm.is_some() {
        ui.add_space(theme::SM);
        ui.label(
            "Replace all groups, rules and proxies with this file? \
             A backup is kept as config.toml.bak.",
        );
        ui.horizontal(|ui| {
            if widgets::button(ui, "Yes", ButtonKind::Danger).clicked() {
                if let Some(cfg) = b.confirm.take() {
                    b.import_rx = Some(client.send(Request::ImportConfig(cfg)));
                    b.message = None;
                }
            }
            if widgets::button(ui, "No", ButtonKind::Secondary).clicked() {
                b.confirm = None;
            }
        });
    }
    if let Some((bad, m)) = &b.message {
        ui.add_space(theme::SM);
        if *bad {
            widgets::message(ui, m, MessageKind::Error);
        } else {
            ui.label(m);
        }
    }
}

fn updates_section(ui: &mut egui::Ui, s: &mut UiSettings, req: &mut Requests, u: &mut Updater) {
    widgets::section(ui, "Updates");
    ui.add_space(theme::SM);
    if widgets::toggle_row(
        ui,
        &mut s.check_updates,
        "Check for updates automatically",
        "",
    )
    .changed()
    {
        if let Err(e) = s.save() {
            req.last_error = Some(format!("Saving settings: {e}"));
        }
    }
    ui.label(format!("Version {}", update::CURRENT));
    ui.horizontal(|ui| {
        if ui
            .add_enabled_ui(!u.busy(), |ui| {
                widgets::button(ui, "Check now", ButtonKind::Secondary)
            })
            .inner
            .clicked()
        {
            u.check_now(ui.ctx());
        }
        if u.busy() {
            ui.spinner();
        }
    });
    if let Some((bad, m)) = &u.manual_msg {
        if *bad {
            widgets::message(ui, m, MessageKind::Error);
        } else {
            ui.label(m);
        }
    }
}

fn leak_section(ui: &mut egui::Ui, client: &Client, leak: &mut LeakState) {
    if let Some(v) = leak.check.as_ref().and_then(|c| c.poll()) {
        leak.verdict = Some(v);
        leak.check = None;
    }
    let running = leak.check.as_ref().is_some_and(|c| c.running());
    widgets::section(ui, "Leak check");
    ui.add_space(theme::SM);
    ui.horizontal(|ui| {
        if ui
            .add_enabled_ui(!running, |ui| {
                widgets::button(ui, "Run leak check", ButtonKind::Primary)
            })
            .inner
            .clicked()
        {
            leak.check = Some(LeakCheck::start(client));
            leak.verdict = None;
        }
        if running {
            ui.spinner();
            ui.label("Checking… (up to 30 s)");
        }
    });
    if running {
        ui.ctx().request_repaint_after(Duration::from_millis(250));
    }
    if let Some(v) = &leak.verdict {
        ui.add_space(theme::SM);
        ui.label(
            egui::RichText::new(&v.headline)
                .strong()
                .color(level_color(theme::palette(ui), v.level.clone())),
        );
        for line in &v.lines {
            ui.label(line);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn level_colors() {
        let ctx = egui::Context::default();
        let mut output = ctx.run_ui(egui::RawInput::default(), |ui| {
            egui::CentralPanel::default().show(ui, |ui| {
                let palette = theme::palette(ui);
                assert_eq!(level_color(palette, Level::NoLeak), palette.direct);
                assert_eq!(level_color(palette, Level::Leak), palette.block);
                assert_eq!(level_color(palette, Level::CantTell), palette.muted);
            });
        });
        output.textures_delta.clear();
    }

    #[test]
    fn export_request_explicitly_carries_password_choice() {
        for include_passwords in [false, true] {
            assert_eq!(
                export_request(include_passwords),
                Request::ExportConfig { include_passwords }
            );
        }
    }

    #[test]
    fn export_reply_accepts_only_service_config_text() {
        let text = "# fake backup with hunter2".to_string();
        assert_eq!(
            export_reply(Response::ConfigText(text.clone())),
            Ok((text, 0))
        );
        assert_eq!(
            export_reply(Response::Error("unavailable".into())),
            Err("Export failed: unavailable".into())
        );
        assert_eq!(
            export_reply(Response::Ok),
            Err("Export failed: unexpected service reply.".into())
        );
    }

    #[test]
    fn export_result_warns_with_response_associated_unreadable_count() {
        let path = temp_file("export-warning.toml", b"old content");
        let text = "# fake exported config\n";
        let result = write_export(
            &path,
            Response::ConfigExport {
                text: text.into(),
                unreadable_passwords: 2,
            },
        )
        .unwrap();
        assert_eq!(std::fs::read_to_string(&path).unwrap(), text);
        assert_eq!(
            result,
            format!(
                "Exported to {}\n2 proxy password(s) couldn't be read and were not exported.",
                path.display()
            )
        );
        std::fs::remove_file(path).unwrap();
    }

    #[test]
    fn export_result_without_unreadable_passwords_has_no_warning() {
        for (name, reply) in [
            (
                "legacy-export.toml",
                Response::ConfigText("# legacy".into()),
            ),
            (
                "readable-export.toml",
                Response::ConfigExport {
                    text: "# fake readable export".into(),
                    unreadable_passwords: 0,
                },
            ),
        ] {
            let path = temp_file(name, b"old content");
            assert_eq!(
                write_export(&path, reply).unwrap(),
                format!("Exported to {}", path.display())
            );
            std::fs::remove_file(path).unwrap();
        }
    }

    #[test]
    fn export_result_errors_never_claim_success_or_overwrite_destination() {
        let path = temp_file("export-error.toml", b"keep me");
        assert_eq!(
            write_export(&path, Response::Error("unavailable".into())),
            Err("Export failed: unavailable".into())
        );
        assert_eq!(std::fs::read(&path).unwrap(), b"keep me");
        std::fs::remove_file(&path).unwrap();
        std::fs::create_dir(&path).unwrap();
        let result = write_export(
            &path,
            Response::ConfigExport {
                text: "# fake export".into(),
                unreadable_passwords: 1,
            },
        )
        .unwrap_err();
        assert!(result.starts_with("Export failed:"), "{result}");
        assert!(!result.contains("were not exported"), "{result}");
        std::fs::remove_dir(path).unwrap();
    }

    #[test]
    fn plaintext_export_warning_is_preserved() {
        assert_eq!(
            EXPORT_PASSWORD_WARNING,
            "The file will contain your proxy passwords in plain text."
        );
    }

    fn temp_file(name: &str, bytes: &[u8]) -> std::path::PathBuf {
        let p = std::env::temp_dir().join(format!("q2route-m12-{}-{name}", std::process::id()));
        std::fs::write(&p, bytes).unwrap();
        p
    }

    #[test]
    fn import_too_big_refused() {
        let p = temp_file("big.toml", &vec![b'#'; 1024 * 1024 + 1]);
        let e = read_import(&p).unwrap_err();
        std::fs::remove_file(&p).ok();
        assert!(e.contains("1 MiB"), "{e}");
    }

    #[test]
    fn import_rejects_binary_and_bad_toml() {
        let p = temp_file("bin.toml", &[0xff, 0xfe, 0x00, 0x80]);
        assert!(read_import(&p).unwrap_err().starts_with("Import failed"));
        std::fs::write(&p, "this is = not [valid").unwrap();
        assert!(read_import(&p).unwrap_err().starts_with("Import failed"));
        std::fs::remove_file(&p).ok();
        assert!(read_import(&p).is_err());
    }

    #[test]
    fn import_good_file() {
        let c = Config::seed();
        let p = temp_file("ok.toml", toml::to_string_pretty(&c).unwrap().as_bytes());
        let got = read_import(&p);
        std::fs::remove_file(&p).ok();
        assert_eq!(got.unwrap(), c);
    }

    #[test]
    fn fmt_geo_formats() {
        // 2026-11-15 12:00:00 UTC.
        let noon = 20_772 * 86_400_000 + 43_200_000;
        let f = GeoFile {
            modified_ms: noon,
            size: 4_100_000,
        };
        assert_eq!(fmt_geo(Some(&f), 0), "2026-11-15 (4.1 MB)");
        assert_eq!(fmt_geo(None, 0), "missing");
        // 23:00 UTC is already the 16th at UTC+3:30.
        let late = GeoFile {
            modified_ms: noon + 11 * 3_600_000,
            size: 999,
        };
        assert_eq!(fmt_geo(Some(&late), 210), "2026-11-16 (999 B)");
        assert_eq!(fmt_geo(Some(&late), -1439), "2026-11-14 (999 B)");
        // Leap day and the epoch.
        let leap = GeoFile {
            modified_ms: 1_709_164_800_000,
            size: 0,
        };
        assert_eq!(fmt_geo(Some(&leap), 0), "2024-02-29 (0 B)");
        let zero = GeoFile {
            modified_ms: 0,
            size: 0,
        };
        assert_eq!(fmt_geo(Some(&zero), 0), "1970-01-01 (0 B)");
    }

    #[test]
    fn update_lines() {
        assert!(geo_update_line(&[]).starts_with("No newer geo files found"));
        assert_eq!(
            geo_update_line(&["geosite.dat".into(), "geoip.dat".into()]),
            "Updated: geosite.dat, geoip.dat"
        );
    }
}
