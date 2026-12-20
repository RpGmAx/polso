//! Rates over time: download filled, upload as a line.

use eframe::egui::{Align2, Color32, Mesh, Pos2, Rect, Sense, Shape, Stroke, Ui, pos2, vec2};
use polso::model::Unit;
use polso::model::stats::{Point, Span};

use super::widgets::{self, Look};

/// The top of the scale: 1, 2 or 5 times a power of ten, in the unit shown.
fn ceiling(max_bytes: f64, unit: Unit) -> f64 {
    let factor = if unit == Unit::Bits { 8.0 } else { 1.0 };
    let shown = (max_bytes * factor * 1.1).max(1_000.0);
    let power = 10f64.powf(shown.log10().floor());
    let step = [1.0, 2.0, 5.0, 10.0].into_iter().map(|m| m * power).find(|v| *v >= shown).unwrap_or(10.0 * power);
    step / factor
}

pub fn graph(ui: &mut Ui, look: Look, points: &[Point], span: Span, now_ms: u64, height: f32) {
    let (rect, _) = ui.allocate_exact_size(vec2(ui.available_width(), height), Sense::hover());
    let p = look.p;
    let painter = ui.painter_at(rect.expand(1.0));
    let plot = Rect::from_min_max(rect.min + vec2(0.0, 16.0), rect.max - vec2(0.0, 16.0));
    let top = ceiling(points.iter().map(|p| p.rx.max(p.tx)).fold(0.0, f64::max), look.unit);
    for share in [0.0, 0.5, 1.0] {
        let y = plot.bottom() - plot.height() * share;
        painter.line_segment([pos2(plot.left(), y), pos2(plot.right(), y)], Stroke::new(1.0, p.hairline));
    }
    let small = widgets::small_font(ui);
    painter.text(plot.left_top() - vec2(0.0, 2.0), Align2::LEFT_BOTTOM, look.rate(top), small.clone(), p.muted);
    let ago = format!("−{}", widgets::span_label(span));
    painter.text(plot.left_bottom() + vec2(0.0, 2.0), Align2::LEFT_TOP, ago, small, p.muted);

    let width_ms = (span.seconds() * 1_000) as f64;
    let from = now_ms as f64 - width_ms;
    let at = |point: &Point, value: f64| {
        let x = plot.left() + ((point.at_ms as f64 - from) / width_ms) as f32 * plot.width();
        let y = plot.bottom() - (value / top).min(1.0) as f32 * plot.height();
        pos2(x.clamp(plot.left(), plot.right()), y)
    };
    let shown: Vec<&Point> = points.iter().filter(|p| p.at_ms as f64 >= from).collect();
    if shown.len() < 2 {
        return;
    }
    let down: Vec<Pos2> = shown.iter().map(|p| at(p, p.rx)).collect();
    let up: Vec<Pos2> = shown.iter().map(|p| at(p, p.tx)).collect();
    painter.add(area(&down, plot.bottom(), look.down().gamma_multiply(0.3)));
    painter.add(Shape::line(down, Stroke::new(1.5, look.down())));
    painter.add(Shape::line(up, Stroke::new(1.5, look.up())));
}

/// Between the line and the base, as trapezoids: egui fills only convex shapes.
fn area(line: &[Pos2], base: f32, color: Color32) -> Shape {
    let mut mesh = Mesh::default();
    for pair in line.windows(2) {
        let i = mesh.vertices.len() as u32;
        for at in [pair[0], pos2(pair[0].x, base), pair[1], pos2(pair[1].x, base)] {
            mesh.colored_vertex(at, color);
        }
        mesh.add_triangle(i, i + 1, i + 2);
        mesh.add_triangle(i + 1, i + 3, i + 2);
    }
    Shape::mesh(mesh)
}

/// The last minute of a program, small, in a list row.
pub fn sparkline(ui: &Ui, rect: Rect, look: Look, points: &[Point]) {
    let top = points.iter().map(|p| p.rx.max(p.tx)).fold(0.0, f64::max);
    if points.len() < 2 || top <= 0.0 {
        let y = rect.bottom() - 1.0;
        ui.painter().line_segment([pos2(rect.left(), y), pos2(rect.right(), y)], Stroke::new(1.0, look.p.hairline));
        return;
    }
    let step = rect.width() / (polso::model::stats::SPARKLINE - 1) as f32;
    let offset = (polso::model::stats::SPARKLINE - points.len()) as f32 * step;
    let at = |i: usize, value: f64| pos2(rect.left() + offset + i as f32 * step, rect.bottom() - (value / top) as f32 * rect.height());
    let down: Vec<Pos2> = points.iter().enumerate().map(|(i, p)| at(i, p.rx)).collect();
    let up: Vec<Pos2> = points.iter().enumerate().map(|(i, p)| at(i, p.tx)).collect();
    let painter = ui.painter();
    painter.add(area(&down, rect.bottom(), look.down().gamma_multiply(0.3)));
    painter.add(Shape::line(down, Stroke::new(1.2, look.down())));
    painter.add(Shape::line(up, Stroke::new(1.0, look.up())));
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_scale_ends_on_a_round_figure() {
        assert_eq!(ceiling(0.0, Unit::Bytes), 1_000.0);
        assert_eq!(ceiling(29_900_000.0, Unit::Bytes), 50_000_000.0);
        assert_eq!(ceiling(1_700_000.0, Unit::Bytes), 2_000_000.0);
        assert_eq!(ceiling(10_000_000.0, Unit::Bits), 100_000_000.0 / 8.0);
    }
}
