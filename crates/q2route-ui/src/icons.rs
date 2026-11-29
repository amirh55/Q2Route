//! Named vector icons. Every icon is painted explicitly, never a missing-font glyph.
//! Font icon assets remain pending the approved external asset download.
use crate::app::Page;
use eframe::egui::{self, Color32, Response, Stroke, Ui};

#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash)]
pub enum Icon {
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
impl Icon {
    pub fn for_page(page: Page) -> Self {
        match page {
            Page::Dashboard => Self::Dashboard,
            Page::Connections => Self::Connections,
            Page::Groups => Self::Groups,
            Page::AppRules => Self::AppRules,
            Page::Proxies => Self::Proxies,
            Page::Dns => Self::Dns,
            Page::DataUsage => Self::DataUsage,
            Page::Log => Self::Log,
            Page::Settings => Self::Settings,
        }
    }
    /// Allocate a fixed-size icon; accessible names belong to the adjacent navigation button.
    pub fn show(self, ui: &mut Ui, color: Color32) -> Response {
        let (rect, response) = ui.allocate_exact_size(egui::vec2(18.0, 18.0), egui::Sense::hover());
        let painter = ui.painter();
        let point = |x, y| rect.min + egui::vec2(x, y);
        let stroke = Stroke::new(1.5, color);
        let line = |a: (f32, f32), b: (f32, f32)| {
            painter.line_segment([point(a.0, a.1), point(b.0, b.1)], stroke);
        };
        let box_at = |x, y, w, h| {
            painter.rect_stroke(
                egui::Rect::from_min_size(point(x, y), egui::vec2(w, h)),
                1.0,
                stroke,
                egui::StrokeKind::Inside,
            );
        };
        match self {
            Self::Dashboard => {
                for (x, y) in [(2.0, 2.0), (10.0, 2.0), (2.0, 10.0), (10.0, 10.0)] {
                    box_at(x, y, 6.0, 6.0);
                }
            }
            Self::Connections => {
                line((2.0, 6.0), (16.0, 6.0));
                line((12.0, 2.0), (16.0, 6.0));
                line((12.0, 10.0), (16.0, 6.0));
                line((2.0, 12.0), (16.0, 12.0));
                line((2.0, 12.0), (6.0, 8.0));
                line((2.0, 12.0), (6.0, 16.0));
            }
            Self::Groups => {
                box_at(2.0, 2.0, 6.0, 5.0);
                box_at(10.0, 11.0, 6.0, 5.0);
                line((5.0, 7.0), (5.0, 13.0));
                line((5.0, 13.0), (10.0, 13.0));
            }
            Self::AppRules => {
                box_at(2.0, 2.0, 14.0, 14.0);
                line((2.0, 6.0), (16.0, 6.0));
                line((6.0, 11.0), (8.0, 13.0));
                line((8.0, 13.0), (13.0, 8.0));
            }
            Self::Proxies => {
                box_at(3.0, 2.0, 12.0, 6.0);
                box_at(3.0, 10.0, 12.0, 6.0);
                line((6.0, 5.0), (8.0, 5.0));
                line((6.0, 13.0), (8.0, 13.0));
            }
            Self::Dns => {
                painter.circle_stroke(rect.center(), 7.0, stroke);
                line((2.0, 9.0), (16.0, 9.0));
                painter.add(egui::Shape::ellipse_stroke(
                    rect.center(),
                    egui::vec2(3.0, 7.0),
                    stroke,
                ));
            }
            Self::DataUsage => {
                line((2.0, 16.0), (16.0, 16.0));
                for (x, h) in [(4.0, 5.0), (8.0, 9.0), (12.0, 13.0)] {
                    box_at(x, 16.0 - h, 2.0, h);
                }
            }
            Self::Log => {
                box_at(3.0, 2.0, 12.0, 14.0);
                for y in [5.0, 9.0, 13.0] {
                    line((6.0, y), (12.0, y));
                }
            }
            Self::Settings => {
                for (y, x) in [(4.0, 6.0), (9.0, 12.0), (14.0, 6.0)] {
                    line((2.0, y), (16.0, y));
                    painter.circle_filled(point(x, y), 2.5, color);
                }
            }
        }
        response
    }
}
