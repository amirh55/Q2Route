//! Program icons for the Connections view, read from each executable through
//! the Windows shell and cached as textures (one per path, for the session).

use std::cell::RefCell;
use std::collections::HashMap;

use eframe::egui::{self, ColorImage, TextureHandle, TextureOptions, Ui};

use crate::icons::Icon;
use crate::theme;

/// Pixels read from the exe (shown at [`SHOWN`] points; sharp up to 200 %).
const PX: i32 = 32;
/// Display size in points.
pub const SHOWN: f32 = 16.0;
/// New icons extracted per frame, so a long list never stalls a frame.
const LOADS_PER_FRAME: usize = 4;

#[derive(Default)]
struct Cache {
    icons: HashMap<String, Option<TextureHandle>>,
    frame: u64,
    loads: usize,
}

thread_local! {
    static CACHE: RefCell<Cache> = RefCell::new(Cache::default());
}

/// Shows the icon of `exe_path` (or a neutral app glyph while loading, or
/// when the program has none / the path is unknown).
pub fn show(ui: &mut Ui, exe_path: &str) {
    let (rect, _) = ui.allocate_exact_size(egui::vec2(SHOWN, SHOWN), egui::Sense::hover());
    let texture = CACHE.with_borrow_mut(|c| {
        let frame = ui.ctx().cumulative_pass_nr();
        if c.frame != frame {
            c.frame = frame;
            c.loads = 0;
        }
        if exe_path.is_empty() {
            return None;
        }
        if let Some(t) = c.icons.get(exe_path) {
            return t.clone();
        }
        if c.loads >= LOADS_PER_FRAME {
            ui.ctx().request_repaint();
            return None;
        }
        c.loads += 1;
        let t = extract(exe_path)
            .map(|img| ui.ctx().load_texture(exe_path, img, TextureOptions::LINEAR));
        c.icons.insert(exe_path.to_string(), t.clone());
        t
    });
    match texture {
        Some(t) => {
            egui::Image::new((t.id(), rect.size())).paint_at(ui, rect);
        }
        None => Icon::AppRules.paint(ui.painter(), rect, theme::palette(ui).muted),
    }
}

/// Straight RGBA from a 32-bpp BGRA draw and its mask draw (`DI_MASK`:
/// black = opaque). Icons with an alpha channel keep it; old icons without
/// one (all alpha 0) take their transparency from the mask.
fn to_rgba(bgra: &[u8], mask: &[u8]) -> Vec<u8> {
    let has_alpha = bgra.as_chunks::<4>().0.iter().any(|p| p[3] != 0);
    bgra.as_chunks::<4>()
        .0
        .iter()
        .zip(mask.as_chunks::<4>().0.iter())
        .flat_map(|(p, m)| {
            let a = if has_alpha {
                p[3]
            } else if m[0] == 0 {
                255
            } else {
                0
            };
            [p[2], p[1], p[0], a]
        })
        .collect()
}

fn extract(path: &str) -> Option<ColorImage> {
    use windows_sys::Win32::Graphics::Gdi::{
        CreateCompatibleDC, CreateDIBSection, DeleteDC, DeleteObject, SelectObject, BITMAPINFO,
        BITMAPINFOHEADER, BI_RGB, DIB_RGB_COLORS,
    };
    use windows_sys::Win32::UI::Shell::SHDefExtractIconW;
    use windows_sys::Win32::UI::WindowsAndMessaging::{
        DestroyIcon, DrawIconEx, DI_MASK, DI_NORMAL, HICON,
    };

    let wide: Vec<u16> = path.encode_utf16().chain(Some(0)).collect();
    let mut icon: HICON = std::ptr::null_mut();
    // SAFETY: NUL-terminated path; one out-pointer for the large icon.
    let hr = unsafe {
        SHDefExtractIconW(
            wide.as_ptr(),
            0,
            0,
            &mut icon,
            std::ptr::null_mut(),
            PX as u32,
        )
    };
    if hr != 0 || icon.is_null() {
        return None;
    }
    let draw = |flags| -> Option<Vec<u8>> {
        let info = BITMAPINFO {
            bmiHeader: BITMAPINFOHEADER {
                biSize: std::mem::size_of::<BITMAPINFOHEADER>() as u32,
                biWidth: PX,
                biHeight: -PX, // top-down
                biPlanes: 1,
                biBitCount: 32,
                biCompression: BI_RGB,
                ..Default::default()
            },
            ..Default::default()
        };
        let mut bits: *mut core::ffi::c_void = std::ptr::null_mut();
        // SAFETY: a memory DC and a DIB section we own and free below; the
        // DIB is zero-filled (transparent black) and PX*PX*4 bytes long.
        unsafe {
            let dc = CreateCompatibleDC(std::ptr::null_mut());
            let bmp = CreateDIBSection(
                dc,
                &info,
                DIB_RGB_COLORS,
                &mut bits,
                std::ptr::null_mut(),
                0,
            );
            if dc.is_null() || bmp.is_null() || bits.is_null() {
                DeleteObject(bmp);
                DeleteDC(dc);
                return None;
            }
            let old = SelectObject(dc, bmp);
            let ok = DrawIconEx(dc, 0, 0, icon, PX, PX, 0, std::ptr::null_mut(), flags) != 0;
            let out = ok.then(|| {
                std::slice::from_raw_parts(bits as *const u8, (PX * PX * 4) as usize).to_vec()
            });
            SelectObject(dc, old);
            DeleteObject(bmp);
            DeleteDC(dc);
            out
        }
    };
    let pixels = draw(DI_NORMAL);
    let mask = draw(DI_MASK);
    // SAFETY: the icon came from SHDefExtractIconW and is ours to destroy.
    unsafe { DestroyIcon(icon) };
    let rgba = to_rgba(&pixels?, &mask?);
    Some(ColorImage::from_rgba_unmultiplied(
        [PX as usize, PX as usize],
        &rgba,
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn alpha_icons_keep_alpha_and_old_icons_use_the_mask() {
        // BGRA with alpha: channels swapped, alpha kept.
        assert_eq!(to_rgba(&[1, 2, 3, 200], &[0, 0, 0, 0]), vec![3, 2, 1, 200]);
        // No alpha anywhere: black mask = opaque, white = transparent.
        assert_eq!(
            to_rgba(&[1, 2, 3, 0, 9, 9, 9, 0], &[0, 0, 0, 0, 255, 255, 255, 0]),
            vec![3, 2, 1, 255, 9, 9, 9, 0]
        );
    }

    #[test]
    fn reads_the_icon_of_a_windows_program() {
        let windir = std::env::var("WINDIR").unwrap_or_else(|_| r"C:\Windows".into());
        let img = extract(&format!(r"{windir}\explorer.exe")).expect("explorer.exe has an icon");
        assert_eq!(img.size, [PX as usize, PX as usize]);
        assert!(img.pixels.iter().any(|p| p.a() > 0), "icon is not blank");
        assert!(extract(r"C:\definitely\missing\nothing.exe").is_none());
    }
}
