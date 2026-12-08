//! Navigation icons, painted as vectors (crisp at any DPI scale). The style
//! rules live in `ICONS.md` at the repository root: an 18-unit canvas, live
//! area 2.5..15.5, 1.5-unit lines with round ends, rounded corners.
use crate::app::Page;
use eframe::egui::{self, Color32, Pos2, Response, Stroke, Ui};

/// Display size in points; one canvas unit is one point at this size.
pub const SIZE: f32 = 18.0;
const WEIGHT: f32 = 1.5;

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
    pub const ALL: [Icon; 9] = [
        Icon::Dashboard,
        Icon::Connections,
        Icon::Groups,
        Icon::AppRules,
        Icon::Proxies,
        Icon::Dns,
        Icon::DataUsage,
        Icon::Log,
        Icon::Settings,
    ];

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

    /// Allocates and paints the icon; its accessible name belongs to the
    /// adjacent label.
    pub fn show(self, ui: &mut Ui, color: Color32) -> Response {
        let (rect, response) = ui.allocate_exact_size(egui::vec2(SIZE, SIZE), egui::Sense::hover());
        self.paint(ui.painter(), rect, color);
        response
    }

    /// Paints the icon into `rect` (scaled from the 18-unit canvas).
    pub fn paint(self, painter: &egui::Painter, rect: egui::Rect, color: Color32) {
        let pen = Pen {
            painter,
            origin: rect.min,
            scale: rect.width() / SIZE,
            color,
        };
        match self {
            // A gauge: half dial with its base, and a needle.
            Self::Dashboard => {
                let mut dial = arc((9.0, 12.5), 7.0, 180.0, 360.0);
                dial.push((2.0, 12.5));
                pen.path(&dial, true);
                pen.path(&[(9.0, 12.5), (12.0, 8.5)], false);
            }
            // Two opposite arrows.
            Self::Connections => {
                pen.path(&[(3.0, 6.0), (14.5, 6.0)], false);
                pen.path(&[(11.5, 3.0), (14.5, 6.0), (11.5, 9.0)], false);
                pen.path(&[(15.0, 12.0), (3.5, 12.0)], false);
                pen.path(&[(6.5, 9.0), (3.5, 12.0), (6.5, 15.0)], false);
            }
            // Stacked layers.
            Self::Groups => {
                pen.path(&[(9.0, 2.5), (15.5, 6.0), (9.0, 9.5), (2.5, 6.0)], true);
                pen.path(&[(2.5, 9.0), (9.0, 12.5), (15.5, 9.0)], false);
                pen.path(&[(2.5, 12.0), (9.0, 15.5), (15.5, 12.0)], false);
            }
            // An app window with a check.
            Self::AppRules => {
                pen.round_rect((2.5, 3.0), (15.5, 15.0), 2.0);
                pen.path(&[(2.5, 6.5), (15.5, 6.5)], false);
                pen.path(&[(6.0, 10.75), (8.0, 12.75), (12.0, 8.75)], false);
            }
            // Two stacked servers.
            Self::Proxies => {
                pen.round_rect((2.5, 2.5), (15.5, 7.5), 1.5);
                pen.round_rect((2.5, 10.5), (15.5, 15.5), 1.5);
                pen.dot((5.75, 5.0), 1.25);
                pen.dot((5.75, 13.0), 1.25);
            }
            // A globe.
            Self::Dns => {
                pen.path(&arc((9.0, 9.0), 6.5, 0.0, 360.0), true);
                pen.path(&ellipse((9.0, 9.0), 2.75, 6.5), true);
                pen.path(&[(2.5, 9.0), (15.5, 9.0)], false);
            }
            // A bar chart.
            Self::DataUsage => {
                // Plain bars: outlined ones fill in at 18 px.
                pen.path(&[(4.0, 15.0), (4.0, 10.0)], false);
                pen.path(&[(9.0, 15.0), (9.0, 3.0)], false);
                pen.path(&[(14.0, 15.0), (14.0, 7.0)], false);
            }
            // A page of text.
            Self::Log => {
                pen.round_rect((3.5, 2.5), (14.5, 15.5), 2.0);
                pen.path(&[(6.5, 6.5), (11.5, 6.5)], false);
                pen.path(&[(6.5, 9.5), (11.5, 9.5)], false);
                pen.path(&[(6.5, 12.5), (9.5, 12.5)], false);
            }
            // A gear.
            Self::Settings => {
                pen.path(&gear(), true);
                pen.path(&arc((9.0, 9.0), 2.25, 0.0, 360.0), true);
            }
        }
    }
}

struct Pen<'a> {
    painter: &'a egui::Painter,
    origin: Pos2,
    scale: f32,
    color: Color32,
}

impl Pen<'_> {
    fn at(&self, (x, y): (f32, f32)) -> Pos2 {
        self.origin + egui::vec2(x, y) * self.scale
    }

    fn stroke(&self) -> Stroke {
        Stroke::new(WEIGHT * self.scale, self.color)
    }

    /// A polyline; open ends get round caps (egui strokes end flat).
    fn path(&self, pts: &[(f32, f32)], closed: bool) {
        let points: Vec<Pos2> = pts.iter().map(|&p| self.at(p)).collect();
        let shape = if closed {
            egui::Shape::closed_line(points.clone(), self.stroke())
        } else {
            egui::Shape::line(points.clone(), self.stroke())
        };
        self.painter.add(shape);
        let cap = WEIGHT * self.scale / 2.0;
        let ends: &[Pos2] = if closed {
            &points
        } else {
            &[points[0], points[points.len() - 1]]
        };
        // Round joins and caps: a disc of the line's width at each vertex.
        for p in ends {
            self.painter.circle_filled(*p, cap, self.color);
        }
    }

    fn round_rect(&self, min: (f32, f32), max: (f32, f32), r: f32) {
        self.painter.rect_stroke(
            egui::Rect::from_min_max(self.at(min), self.at(max)),
            r * self.scale,
            self.stroke(),
            egui::StrokeKind::Middle,
        );
    }

    fn dot(&self, c: (f32, f32), r: f32) {
        self.painter
            .circle_filled(self.at(c), r * self.scale, self.color);
    }
}

/// Points along a circular arc, angles in degrees (0 = +x, clockwise on
/// screen since y points down).
fn arc(c: (f32, f32), r: f32, from: f32, to: f32) -> Vec<(f32, f32)> {
    let steps = (((to - from).abs() / 10.0).ceil() as usize).max(2);
    (0..=steps)
        .map(|i| {
            let a = (from + (to - from) * i as f32 / steps as f32).to_radians();
            (c.0 + r * a.cos(), c.1 + r * a.sin())
        })
        .collect()
}

fn ellipse(c: (f32, f32), rx: f32, ry: f32) -> Vec<(f32, f32)> {
    (0..36)
        .map(|i| {
            let a = (i as f32 * 10.0).to_radians();
            (c.0 + rx * a.cos(), c.1 + ry * a.sin())
        })
        .collect()
}

/// Six-tooth gear outline around (9, 9).
fn gear() -> Vec<(f32, f32)> {
    const TEETH: usize = 6;
    let (outer, inner, half) = (7.0f32, 5.2f32, 0.4f32);
    let mut pts = Vec::with_capacity(TEETH * 4);
    for i in 0..TEETH {
        let a = std::f32::consts::TAU * i as f32 / TEETH as f32;
        for (da, r) in [
            (-half * 0.95, inner),
            (-half * 0.55, outer),
            (half * 0.55, outer),
            (half * 0.95, inner),
        ] {
            pts.push((9.0 + r * (a + da).cos(), 9.0 + r * (a + da).sin()));
        }
    }
    pts
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn generated_shapes_stay_on_the_canvas() {
        for p in gear()
            .into_iter()
            .chain(arc((9.0, 9.0), 6.5, 0.0, 360.0))
            .chain(ellipse((9.0, 9.0), 2.75, 6.5))
        {
            assert!(
                (1.5..=16.5).contains(&p.0) && (1.5..=16.5).contains(&p.1),
                "{p:?}"
            );
        }
    }

    #[test]
    fn every_page_has_an_icon() {
        for page in Page::ALL {
            assert!(Icon::ALL.contains(&Icon::for_page(page)));
        }
    }
}
