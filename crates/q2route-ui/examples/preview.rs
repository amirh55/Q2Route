//! SAFE: only this offline example may be run for M17 screenshots.
//! No production App/main, IPC connection, tray, mutex, settings load/save,
//! updater polling, leak probe, or process lifecycle operations are used.
use eframe::egui;
use q2route_ui::app::Page;
use q2route_ui::preview::{save_png, Preview};
use std::path::PathBuf;
use std::sync::mpsc::{self, Receiver};
use std::time::{Duration, Instant};

struct Shot {
    page: Page,
    dark: bool,
    state: u8,
    size: [u32; 2],
    name: String,
}
struct Capture {
    preview: Preview,
    shots: Vec<Shot>,
    index: usize,
    frames: u32,
    pending: Option<Receiver<Result<(), String>>>,
    output: PathBuf,
    started: Instant,
}
impl eframe::App for Capture {
    fn logic(&mut self, ctx: &egui::Context, _: &mut eframe::Frame) {
        if self.started.elapsed() > Duration::from_secs(120) {
            panic!("preview screenshot timeout");
        }
        if let Some(rx) = &self.pending {
            match rx.try_recv() {
                Ok(result) => {
                    result.expect("write preview PNG");
                    println!(
                        "saved {}",
                        self.output.join(&self.shots[self.index].name).display()
                    );
                    self.pending = None;
                    self.index += 1;
                    self.frames = 0;
                }
                Err(mpsc::TryRecvError::Empty) => {}
                Err(mpsc::TryRecvError::Disconnected) => panic!("screenshot callback disconnected"),
            }
        }
        if self.index == self.shots.len() {
            println!("M17 preview complete: {} PNGs", self.shots.len());
            ctx.send_viewport_cmd(egui::ViewportCommand::Close);
            return;
        }
        let s = &self.shots[self.index];
        if self.frames == 0 {
            q2route_ui::theme::apply(ctx, s.dark);
            // Viewport commands use the current egui scale; the zoom update
            // becomes effective on the following frame.
            let native_scale = ctx.pixels_per_point();
            ctx.set_pixels_per_point(1.0);
            ctx.send_viewport_cmd(egui::ViewportCommand::InnerSize(egui::vec2(
                s.size[0] as f32 / native_scale,
                s.size[1] as f32 / native_scale,
            )));
            self.preview = Preview::default();
        }
        self.frames += 1;
        ctx.request_repaint_after(Duration::from_millis(40));
    }
    fn ui(&mut self, ui: &mut egui::Ui, _: &mut eframe::Frame) {
        if self.index == self.shots.len() {
            return;
        }
        self.preview.show_state(
            ui,
            self.shots[self.index].page,
            self.shots[self.index].state,
        );
        if self.frames >= 6 && self.pending.is_none() {
            let path = self.output.join(&self.shots[self.index].name);
            let expected = self.shots[self.index].size.map(|v| v as usize);
            let (tx, rx) = mpsc::channel();
            let ctx = ui.ctx().clone();
            ui.ctx().request_screenshot(move |image| {
                let result = if image.size != expected {
                    Err(format!(
                        "unexpected screenshot size {:?}, wanted {:?}",
                        image.size, expected
                    ))
                } else {
                    save_png(&path, &image).map_err(|e| e.to_string())
                };
                let _ = tx.send(result);
                ctx.request_repaint();
            });
            self.pending = Some(rx);
        }
    }
}
fn main() -> eframe::Result {
    let output = PathBuf::from("dist/m17-shots");
    std::fs::create_dir_all(&output).expect("create preview screenshot output");
    let mut shots = Vec::new();
    for dark in [true, false] {
        let theme = if dark { "dark" } else { "light" };
        for (i, page) in Page::ALL.into_iter().enumerate() {
            shots.push(Shot {
                page,
                dark,
                state: 0,
                size: [1200, 800],
                name: format!(
                    "{theme}-{:02}-{}.png",
                    i + 1,
                    page.label().to_lowercase().replace([' ', '&'], "-")
                ),
            });
        }
        for (label, page) in [
            ("dashboard", Page::Dashboard),
            ("connections", Page::Connections),
        ] {
            shots.push(Shot {
                page,
                dark,
                state: 0,
                size: [520, 360],
                name: format!("{theme}-{label}-520x360.png"),
            });
        }
    }
    for (state, page, name) in [
        (1, Page::Connections, "dark-connections-expanded.png"),
        (2, Page::Dashboard, "dark-kill-switch-active.png"),
        (3, Page::Settings, "dark-settings-bottom.png"),
    ] {
        shots.push(Shot {
            page,
            dark: true,
            state,
            size: [1200, 800],
            name: name.into(),
        });
    }
    let options = eframe::NativeOptions {
        viewport: egui::ViewportBuilder::default()
            .with_title("Q2Route preview — synthetic offline data")
            .with_inner_size([1200.0, 800.0])
            .with_min_inner_size([320.0, 240.0]),
        persist_window: false,
        ..Default::default()
    };
    eframe::run_native(
        "Q2Route preview",
        options,
        Box::new(move |cc| {
            q2route_ui::theme::install_fonts(&cc.egui_ctx);
            Ok(Box::new(Capture {
                preview: Preview::default(),
                shots,
                index: 0,
                frames: 0,
                pending: None,
                output,
                started: Instant::now(),
            }))
        }),
    )
}
