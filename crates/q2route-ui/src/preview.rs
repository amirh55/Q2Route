//! Offline-only screenshot harness. Never constructs the production App.
use crate::app::{Page, Requests};
use crate::client::{Client, PreviewClient};
use crate::views::{
    app_rules::AppRulesView, connections::ConnectionsView, dashboard, dns::DnsView,
    groups::GroupsView, log::LogView, proxies::ProxiesView, settings, usage::UsageView,
};
use eframe::egui;
use q2route_core::config::{Config, Protocol};
use q2route_core::decide::Route;
use q2route_core::ipc::*;
use std::path::Path;
use std::time::Instant;

pub fn snapshot() -> StateSnapshot {
    let mut config = Config::seed();
    config.settings.data_usage = true;
    config.app_rules = vec![
        q2route_core::config::AppRule {
            app: "C:\\Preview\\browser.exe".into(),
            action: q2route_core::config::Action::Proxy(config.default_proxy.clone()),
            enabled: true,
        },
        q2route_core::config::AppRule {
            app: "C:\\Preview\\sync.exe".into(),
            action: q2route_core::config::Action::Direct,
            enabled: true,
        },
    ];
    config.settings.dns.proxy_resolver = "203.0.113.53:53".into();
    for p in &mut config.proxies {
        p.host = "203.0.113.10".into();
    }
    let groups = config
        .groups
        .iter()
        .enumerate()
        .map(|(i, g)| {
            (
                g.id.clone(),
                GroupStats {
                    up_bps: 48_000 * (i as u64 + 1),
                    down_bps: 320_000 * (i as u64 + 1),
                    active: i as u32 + 2,
                },
            )
        })
        .collect();
    let proxy_up = config
        .proxies
        .iter()
        .map(|p| (p.id.clone(), true))
        .collect();
    StateSnapshot {
        running: true,
        kill_switch_active: false,
        kill_switch_skipped_apps: vec![],
        config,
        groups,
        proxy_up,
        total_up_bps: 192_000,
        total_down_bps: 2_400_000,
        proxy_servers: vec!["relay.example.test".into()],
    }
}

pub fn connections() -> Vec<ConnInfo> {
    let s = snapshot();
    (0..12)
        .map(|i| ConnInfo {
            id: i,
            proto: Protocol::Tcp,
            pid: 4200 + (i % 3) as u32,
            exe: ["browser.exe", "editor.exe", "sync.exe"][i as usize % 3].into(),
            exe_path: "C:\\Preview\\browser.exe".into(),
            local: "203.0.113.2:50000".parse().unwrap(),
            dst: format!("203.0.113.{}:443", 20 + i).parse().unwrap(),
            domain: Some(format!("node-{i}.example.test")),
            route: if i % 3 == 0 {
                Route::Direct
            } else {
                Route::Proxy(s.config.proxies[0].id.clone())
            },
            group_id: Some(s.config.groups[0].id.clone()),
            reason: "own".into(),
            started_ms: 1_795_949_000_000,
            ended_ms: None,
            up: Some(128_000 * (i + 1)),
            down: Some(3_400_000 * (i + 1)),
        })
        .collect()
}
pub fn logs() -> Vec<LogEntry> {
    [
        "Routing started — preview data",
        "Proxy 203.0.113.10 is healthy",
        "DNS query node.example.test resolved",
        "Connection opened to 203.0.113.21:443",
        "Synthetic retry recovered",
    ]
    .iter()
    .enumerate()
    .map(|(i, msg)| LogEntry {
        seq: i as u64 + 1,
        ms: 1_795_949_000_000 + i as u64 * 1000,
        level: if i == 4 {
            LogLevel::Warn
        } else {
            LogLevel::Info
        },
        target: "q2route::preview".into(),
        msg: (*msg).into(),
    })
    .collect()
}
pub fn usage() -> UsageReport {
    let s = snapshot();
    let rows = ["browser.exe", "editor.exe", "sync.exe"]
        .iter()
        .enumerate()
        .map(|(i, app)| UsageRow {
            group: s.config.groups[i % s.config.groups.len()].id.clone(),
            app: (*app).into(),
            proxy: s.config.proxies[0].id.clone(),
            up: 24_000_000 * (i as u64 + 1),
            down: 860_000_000 * (i as u64 + 1),
        })
        .collect::<Vec<_>>();
    UsageReport {
        enabled: true,
        today: "2026-11-29".into(),
        session: rows.clone(),
        days: vec![("2026-11-29".into(), rows)],
    }
}
fn respond(r: &Request) -> Response {
    match r {
        Request::GetState => Response::State(snapshot()),
        Request::GetConnections => Response::Connections(connections()),
        Request::GetUsage => Response::Usage(usage()),
        Request::GetLog { after } => {
            Response::Log(logs().into_iter().filter(|l| l.seq > *after).collect())
        }
        Request::ListProcesses => Response::Processes(vec![ProcEntry {
            pid: 4200,
            name: "browser.exe".into(),
            path: "C:\\Preview\\browser.exe".into(),
        }]),
        Request::GetGeoStatus | Request::UpdateGeo => Response::Geo(GeoStatus::default()),
        _ => Response::Ok,
    }
}

pub struct Preview {
    pub client: Client,
    pub recorder: PreviewClient,
    requests: Requests,
    connections: ConnectionsView,
    log: LogView,
    usage: UsageView,
    proxies: ProxiesView,
    dns: DnsView,
    groups: GroupsView,
    rules: AppRulesView,
    settings: crate::settings::UiSettings,
    leak: settings::LeakState,
    backup: settings::SettingsState,
    updater: crate::update::Updater,
}
impl Default for Preview {
    fn default() -> Self {
        let (client, recorder) = Client::preview(snapshot(), respond);
        Self {
            client,
            recorder,
            requests: Requests::default(),
            connections: ConnectionsView::preview(connections()),
            log: LogView::preview(logs()),
            usage: UsageView::preview(usage()),
            proxies: ProxiesView::default(),
            dns: DnsView::default(),
            groups: GroupsView::default(),
            rules: AppRulesView::default(),
            settings: crate::settings::UiSettings {
                check_updates: false,
                ..Default::default()
            },
            leak: Default::default(),
            backup: Default::default(),
            updater: crate::update::Updater::new(Instant::now()),
        }
    }
}
impl Preview {
    pub fn show(&mut self, ui: &mut egui::Ui, page: Page) {
        self.show_state(ui, page, 0);
    }

    pub fn show_state(&mut self, ui: &mut egui::Ui, page: Page, state: u8) {
        if state == 1 {
            self.connections.preview_expand_first();
        }
        let mut snap = self.client.latest();
        if state == 2 {
            if let Some(s) = &mut snap {
                s.running = false;
                s.kill_switch_active = true;
                s.config.settings.kill_switch = true;
            }
        }
        // Disabled UI prevents settings persistence, file pickers, leak/update
        // actions, and all other click-driven external effects, even if clicked.
        ui.visuals_mut().disabled_alpha = 1.0;
        ui.disable();
        let mut current = page;
        crate::app::navigation(ui, &mut current);
        egui::CentralPanel::default_margins().show(ui, |ui| {
            if state == 2 {
                crate::app::kill_switch_banner(ui, true, true, &self.client, &mut self.requests);
            }
            if page == Page::Connections {
                self.connections
                    .show(ui, snap.as_ref(), &self.client, &mut self.requests);
                return;
            }
            if page == Page::Log {
                self.log.show(ui, &self.client);
                return;
            }
            egui::ScrollArea::vertical()
                .vertical_scroll_offset(if state == 3 { 500.0 } else { 0.0 })
                .auto_shrink(false)
                .show(ui, |ui| match page {
                    Page::Dashboard => {
                        dashboard::show(ui, snap.as_ref(), &self.client, &mut self.requests)
                    }
                    Page::Groups => {
                        self.groups
                            .show(ui, snap.as_ref(), &self.client, &mut self.requests)
                    }
                    Page::AppRules => {
                        self.rules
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
                    Page::Settings => settings::show(
                        ui,
                        &mut self.settings,
                        &mut self.requests,
                        &self.client,
                        &mut self.leak,
                        &mut self.backup,
                        &mut self.updater,
                    ),
                    _ => {}
                });
        });
    }
}

/// Minimal RGBA PNG encoder using stored DEFLATE blocks (no dependencies).
pub fn save_png(path: &Path, image: &egui::ColorImage) -> std::io::Result<()> {
    fn crc(bytes: &[u8]) -> u32 {
        let mut c = !0u32;
        for &b in bytes {
            c ^= u32::from(b);
            for _ in 0..8 {
                c = (c >> 1) ^ (0xedb88320u32.wrapping_mul(c & 1));
            }
        }
        !c
    }
    fn chunk(out: &mut Vec<u8>, name: &[u8; 4], data: &[u8]) {
        out.extend_from_slice(&(data.len() as u32).to_be_bytes());
        let start = out.len();
        out.extend_from_slice(name);
        out.extend_from_slice(data);
        let c = crc(&out[start..]);
        out.extend_from_slice(&c.to_be_bytes());
    }
    let mut raw = Vec::new();
    for row in image.pixels.chunks(image.size[0]) {
        raw.push(0);
        for p in row {
            raw.extend_from_slice(&p.to_array());
        }
    }
    let mut z = vec![0x78, 0x01];
    let n = raw.len().div_ceil(65535);
    for (i, block) in raw.chunks(65535).enumerate() {
        z.push(u8::from(i + 1 == n));
        let len = block.len() as u16;
        z.extend_from_slice(&len.to_le_bytes());
        z.extend_from_slice(&(!len).to_le_bytes());
        z.extend_from_slice(block);
    }
    let (mut a, mut b) = (1u32, 0u32);
    for v in &raw {
        a = (a + u32::from(*v)) % 65521;
        b = (b + a) % 65521;
    }
    z.extend_from_slice(&((b << 16) | a).to_be_bytes());
    let mut out = b"\x89PNG\r\n\x1a\n".to_vec();
    let mut ihdr = Vec::new();
    ihdr.extend_from_slice(&(image.size[0] as u32).to_be_bytes());
    ihdr.extend_from_slice(&(image.size[1] as u32).to_be_bytes());
    ihdr.extend_from_slice(&[8, 6, 0, 0, 0]);
    chunk(&mut out, b"IHDR", &ihdr);
    chunk(&mut out, b"IDAT", &z);
    chunk(&mut out, b"IEND", &[]);
    std::fs::write(path, out)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn fake_client_records_and_answers_without_runtime() {
        let p = Preview::default();
        assert!(p.client.is_preview());
        assert!(p.client.connected());
        let mut r = p.client.send(Request::GetConnections);
        assert_eq!(r.try_recv().unwrap(), Response::Connections(connections()));
        p.recorder.queue_response(Response::Error("canned".into()));
        assert_eq!(
            p.client.send(Request::Stop).try_recv().unwrap(),
            Response::Error("canned".into())
        );
        assert_eq!(
            p.recorder.take_requests(),
            vec![Request::GetConnections, Request::Stop]
        );
        assert!(p.client.latest().unwrap().running);
    }
}
