//! UI-only settings, stored in `%APPDATA%\Q2Route\ui.toml` (the M1 IPC
//! protocol has no settings mutation), and the HKCU Run autostart entry.

use std::io;
use std::path::PathBuf;

use serde::{Deserialize, Serialize};
use windows_sys::Win32::Foundation::{ERROR_FILE_NOT_FOUND, ERROR_SUCCESS};
use windows_sys::Win32::System::Registry::{
    RegDeleteKeyValueW, RegGetValueW, RegSetKeyValueW, HKEY_CURRENT_USER, REG_SZ,
    RRF_RT_REG_BINARY, RRF_RT_REG_SZ,
};

const RUN_KEY: &str = r"Software\Microsoft\Windows\CurrentVersion\Run";
const RUN_VALUE: &str = "Q2Route";

/// Colour theme; `System` follows Windows.
#[derive(Serialize, Deserialize, Clone, Copy, Debug, Default, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum Theme {
    #[default]
    Dark,
    Light,
    System,
}

impl Theme {
    pub fn preference(self) -> eframe::egui::ThemePreference {
        match self {
            Theme::Dark => eframe::egui::ThemePreference::Dark,
            Theme::Light => eframe::egui::ThemePreference::Light,
            Theme::System => eframe::egui::ThemePreference::System,
        }
    }
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
pub struct UiSettings {
    #[serde(default)]
    pub start_with_windows: bool,
    /// The window's X hides to the tray (default on; Exit from the tray quits).
    #[serde(default = "yes")]
    pub close_to_tray: bool,
    #[serde(default)]
    pub theme: Theme,
    /// Traffic bars in the tray icon.
    #[serde(default = "yes")]
    pub tray_graph: bool,
    /// Check GitHub for a newer release on start and every 24 h.
    #[serde(default = "yes")]
    pub check_updates: bool,
}

fn yes() -> bool {
    true
}

impl Default for UiSettings {
    fn default() -> Self {
        UiSettings {
            start_with_windows: false,
            close_to_tray: true,
            theme: Theme::Dark,
            tray_graph: true,
            check_updates: true,
        }
    }
}

fn path() -> Option<PathBuf> {
    std::env::var_os("APPDATA").map(|d| PathBuf::from(d).join("Q2Route").join("ui.toml"))
}

impl UiSettings {
    /// Missing or unreadable file yields the defaults.
    pub fn load() -> UiSettings {
        path()
            .and_then(|p| std::fs::read_to_string(p).ok())
            .and_then(|s| toml::from_str(&s).ok())
            .unwrap_or_default()
    }

    pub fn save(&self) -> io::Result<()> {
        let p =
            path().ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "APPDATA is not set"))?;
        if let Some(dir) = p.parent() {
            std::fs::create_dir_all(dir)?;
        }
        let body =
            toml::to_string(self).map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
        std::fs::write(p, body)
    }
}

fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(Some(0)).collect()
}

/// Task Manager's Startup apps switch: a 12-byte value whose first byte is
/// odd when the user disabled the entry there (the Run value stays).
const APPROVED_KEY: &str =
    r"Software\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved\Run";

/// What Windows will really do at sign-in, read from the registry.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AutostartState {
    /// `HKCU\...\Run\Q2Route` exists.
    pub entry: bool,
    /// Disabled in Task Manager > Startup apps.
    pub disabled_in_task_manager: bool,
}

impl AutostartState {
    pub fn read() -> AutostartState {
        let entry = reg_value(RUN_KEY, RRF_RT_REG_SZ, &mut [0u8; 2048]).is_some();
        let mut approved = [0u8; 12];
        let disabled_in_task_manager = reg_value(APPROVED_KEY, RRF_RT_REG_BINARY, &mut approved)
            .is_some_and(|n| n > 0 && approved[0] & 1 == 1);
        AutostartState {
            entry,
            disabled_in_task_manager,
        }
    }

    /// Whether the app really starts with Windows.
    pub fn on(self) -> bool {
        self.entry && !self.disabled_in_task_manager
    }
}

/// The checkbox value at launch. The registry is the truth (an old build or
/// another copy may have written it); a first run (no `ui.toml` yet, i.e. a
/// fresh install) turns autostart on.
pub fn autostart_at_launch(state: AutostartState, first_run: bool) -> bool {
    state.on() || (first_run && !state.entry)
}

/// Run once at launch: syncs the checkbox with the registry and points the
/// entry at this exe, so a stale path (an old build folder, a moved zip)
/// never starts the wrong copy. Errors are ignored: nobody to tell.
pub fn sync_autostart(s: &mut UiSettings) {
    let first_run = path().is_none_or(|p| !p.exists());
    let on = autostart_at_launch(AutostartState::read(), first_run);
    if on {
        let _ = set_autostart(true);
    }
    if s.start_with_windows != on || first_run {
        s.start_with_windows = on;
        let _ = s.save();
    }
}

/// Returns the value's size if it exists and fits `buf`.
fn reg_value(key: &str, kind: u32, buf: &mut [u8]) -> Option<u32> {
    let (key, value) = (wide(key), wide(RUN_VALUE));
    let mut size = buf.len() as u32;
    // SAFETY: NUL-terminated UTF-16 names; `buf` is writable for `size` bytes.
    let rc = unsafe {
        RegGetValueW(
            HKEY_CURRENT_USER,
            key.as_ptr(),
            value.as_ptr(),
            kind,
            std::ptr::null_mut(),
            buf.as_mut_ptr().cast(),
            &mut size,
        )
    };
    (rc == ERROR_SUCCESS).then_some(size)
}

/// Adds or removes `HKCU\...\Run\Q2Route = "<exe>" --minimized`. Turning it
/// on also clears a Task Manager "Disabled" mark, so the checkbox wins.
pub fn set_autostart(on: bool) -> io::Result<()> {
    let (key, value) = (wide(RUN_KEY), wide(RUN_VALUE));
    if on {
        let approved = wide(APPROVED_KEY);
        // SAFETY: NUL-terminated UTF-16 buffers that outlive the call. A
        // missing value is fine.
        unsafe { RegDeleteKeyValueW(HKEY_CURRENT_USER, approved.as_ptr(), value.as_ptr()) };
    }
    let rc = if on {
        let exe = std::env::current_exe()?;
        let data = wide(&format!("\"{}\" --minimized", exe.display()));
        // SAFETY: all pointers are NUL-terminated UTF-16 buffers that outlive
        // the call; the size covers `data` including its terminator.
        unsafe {
            RegSetKeyValueW(
                HKEY_CURRENT_USER,
                key.as_ptr(),
                value.as_ptr(),
                REG_SZ,
                data.as_ptr().cast(),
                (data.len() * 2) as u32,
            )
        }
    } else {
        // SAFETY: NUL-terminated UTF-16 buffers that outlive the call.
        match unsafe { RegDeleteKeyValueW(HKEY_CURRENT_USER, key.as_ptr(), value.as_ptr()) } {
            ERROR_FILE_NOT_FOUND => ERROR_SUCCESS,
            rc => rc,
        }
    };
    if rc == ERROR_SUCCESS {
        Ok(())
    } else {
        Err(io::Error::from_raw_os_error(rc as i32))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn check_updates_defaults_on_for_old_file() {
        let s: UiSettings = toml::from_str("theme = \"light\"\n").unwrap();
        assert!(s.check_updates);
        let off: UiSettings = toml::from_str("check_updates = false\n").unwrap();
        assert!(!off.check_updates);
    }

    #[test]
    fn ui_settings_defaults_for_old_file() {
        let s: UiSettings = toml::from_str(
            "start_with_windows = true
close_to_tray = true
",
        )
        .unwrap();
        assert!(s.start_with_windows && s.close_to_tray);
        assert_eq!(s.theme, Theme::Dark);
        assert!(s.tray_graph);
        assert!(s.check_updates);
        let empty: UiSettings = toml::from_str("").unwrap();
        assert_eq!(empty, UiSettings::default());
        assert!(
            empty.close_to_tray,
            "the window's X hides to the tray by default"
        );
    }

    #[test]
    fn autostart_checkbox_follows_the_registry() {
        let st = |entry, disabled| AutostartState {
            entry,
            disabled_in_task_manager: disabled,
        };
        // The bug: ui.toml said off while a (stale) Run entry started the app.
        assert!(autostart_at_launch(st(true, false), false));
        // Disabled in Task Manager: shown off, not silently re-enabled.
        assert!(!autostart_at_launch(st(true, true), false));
        assert!(!autostart_at_launch(st(true, true), true));
        // Fresh install turns it on; a later run respects a removed entry.
        assert!(autostart_at_launch(st(false, false), true));
        assert!(!autostart_at_launch(st(false, false), false));
    }

    #[test]
    fn theme_roundtrips() {
        let s = UiSettings {
            theme: Theme::System,
            tray_graph: false,
            ..Default::default()
        };
        let back: UiSettings = toml::from_str(&toml::to_string(&s).unwrap()).unwrap();
        assert_eq!(back, s);
    }
}
