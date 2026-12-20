use std::time::{Duration, Instant};

use eframe::egui::{
    self, Align2, Color32, CornerRadius, FontId, Frame, Margin, Rect, Response, RichText, Sense, Stroke, Ui, pos2, vec2,
};
use eframe::egui::text::{LayoutJob, TextWrapping};
use polso::model::stats::{Point, Span};
use polso::model::{Language, Unit, format};
use polso::text::T;

use super::theme::{self, Palette};

pub const GAP: f32 = 10.0;

/// What every part of the window needs to draw itself.
#[derive(Clone, Copy)]
pub struct Look {
    pub p: &'static Palette,
    pub language: Language,
    pub unit: Unit,
}

impl Look {
    pub fn t(self, text: T) -> &'static str {
        text.get(self.language)
    }

    pub fn rate(self, bytes_per_s: f64) -> String {
        format::rate(bytes_per_s, self.unit, self.language)
    }

    pub fn size(self, bytes: u64) -> String {
        format::size(bytes, self.language)
    }

    pub fn down(self) -> Color32 {
        self.p.cyan
    }

    pub fn up(self) -> Color32 {
        self.p.amber
    }
}

pub fn look(ctx: &egui::Context, language: Language, unit: Unit) -> Look {
    Look { p: theme::palette(ctx), language, unit }
}

/// `edge` tells the state: the hairline, or a colour when something deserves the eye.
pub fn card<R>(ui: &mut Ui, look: Look, edge: Color32, body: impl FnOnce(&mut Ui) -> R) -> R {
    let width = if edge == look.p.hairline { 1.0 } else { 1.5 };
    let frame = Frame::new()
        .fill(look.p.lane)
        .stroke(Stroke::new(width, edge))
        .corner_radius(CornerRadius::same(10))
        .inner_margin(Margin::symmetric(14, 12));
    let shown = frame.show(ui, |ui| {
        ui.set_width(ui.available_width());
        body(ui)
    });
    ui.add_space(GAP);
    shown.inner
}

/// One line of text in `rect`, cut with « … » when it does not fit.
pub fn text_in(ui: &Ui, rect: Rect, text: &str, font: FontId, color: Color32, align: Align2) {
    let mut job = LayoutJob::simple_singleline(text.to_owned(), font, color);
    job.wrap = TextWrapping { max_width: rect.width(), max_rows: 1, break_anywhere: true, overflow_character: Some('…') };
    let galley = ui.painter().layout_job(job);
    let at = align.align_size_within_rect(galley.size(), rect).min;
    ui.painter().galley(at, galley, color);
}

pub fn body_font(ui: &Ui) -> FontId {
    egui::TextStyle::Body.resolve(ui.style())
}

pub fn small_font(ui: &Ui) -> FontId {
    egui::TextStyle::Small.resolve(ui.style())
}

pub fn medium_font(size: f32) -> FontId {
    FontId::new(size, theme::medium())
}

/// A rate, or a dash where it is not known.
pub fn shown_rate(look: Look, rate: Option<f64>) -> String {
    rate.map_or_else(|| "—".to_owned(), |r| look.rate(r))
}

/// « ↓ 29,9 Mo/s   ↑ 327 ko/s », or dashes when the rates are not known.
pub fn rates(ui: &mut Ui, look: Look, rate: Option<Point>, size: f32) {
    let font = medium_font(size);
    ui.label(RichText::new(format!("↓ {}", shown_rate(look, rate.map(|r| r.rx)))).font(font.clone()).color(look.down()));
    ui.add_space(8.0);
    ui.label(RichText::new(format!("↑ {}", shown_rate(look, rate.map(|r| r.tx)))).font(font).color(look.up()));
}

pub fn span_label(span: Span) -> &'static str {
    match span {
        Span::Minute => "1 min",
        Span::TenMinutes => "10 min",
        Span::Hour => "1 h",
    }
}

/// To be laid out right to left.
pub fn span_picker(ui: &mut Ui, look: Look, span: &mut Span) {
    for choice in [Span::Hour, Span::TenMinutes, Span::Minute] {
        let chosen = *span == choice;
        let color = if chosen { look.p.text } else { look.p.muted };
        let text = RichText::new(span_label(choice)).small().color(color);
        let button = egui::Button::new(text).selected(chosen).min_size(vec2(0.0, 22.0));
        if ui.add(button).clicked() {
            *span = choice;
        }
    }
}

/// A button of the strip on the left, with its name beside it where there is room.
pub fn strip_button(ui: &mut Ui, label: &str, named: bool, paint: impl FnOnce(&Ui, Rect, Color32)) -> Response {
    let color = theme::ON_STRIP;
    let font = egui::TextStyle::Button.resolve(ui.style());
    let name = named.then(|| ui.painter().layout_no_wrap(label.to_owned(), font, color));
    let width = name.as_ref().map_or(0.0, |name| name.size().x + 8.0);
    let (rect, response) = ui.allocate_exact_size(vec2(30.0 + width, 30.0), Sense::click());
    response.widget_info(|| egui::WidgetInfo::labeled(egui::Role::Button, true, label.to_owned()));
    if response.hovered() || response.has_focus() {
        ui.painter().rect_filled(rect, CornerRadius::same(6), color.gamma_multiply(0.18));
    }
    let icon = Rect::from_min_size(rect.min, vec2(30.0, 30.0)).shrink(8.0);
    paint(ui, icon, color);
    let response = response.on_hover_cursor(egui::CursorIcon::PointingHand);
    match name {
        Some(name) => {
            let at = pos2(icon.right() + 6.0, rect.center().y - name.size().y / 2.0);
            ui.painter().galley(at, name, color);
            response
        }
        None => response.on_hover_text(label),
    }
}

/// Moves the window. To be laid before the buttons it holds.
pub fn grip(ui: &mut Ui, rect: Rect, name: &str) {
    // Sensitive to clicks as well: a grip for drags only would move the window as soon as a
    // button on it is pressed, and Linux desktops then keep the release to themselves.
    let grip = ui.interact(rect, egui::Id::unique(name), Sense::click_and_drag());
    if grip.drag_started() {
        ui.ctx().send_viewport_cmd(egui::ViewportCommand::StartDrag);
    }
}

/// Two sliders: settings.
pub fn paint_settings(ui: &Ui, rect: Rect, color: Color32) {
    let stroke = Stroke::new(1.6, color);
    let painter = ui.painter();
    for (y, knob) in [(0.2, 0.7), (0.8, 0.3)] {
        let y = rect.top() + rect.height() * y;
        let x = rect.left() + rect.width() * knob;
        painter.line_segment([pos2(rect.left(), y), pos2(x - 2.4, y)], stroke);
        painter.line_segment([pos2(x + 2.4, y), pos2(rect.right(), y)], stroke);
        painter.circle_stroke(pos2(x, y), 2.4, stroke);
    }
}

pub fn caption(ui: &mut Ui, look: Look, text: impl Into<String>) {
    let text = RichText::new(text).small().color(look.p.muted);
    ui.add(egui::Label::new(text).wrap());
}

pub fn title(ui: &mut Ui, look: Look, text: &str) {
    let text = RichText::new(text).font(medium_font(15.0)).color(look.p.text);
    ui.add(egui::Label::new(text).selectable(false));
}

pub fn name(ui: &mut Ui, look: Look, text: &str) {
    let text = RichText::new(text).heading().color(look.p.text);
    ui.add(egui::Label::new(text).selectable(false).truncate());
}

pub fn problem(ui: &mut Ui, look: Look, text: &str) {
    let text = RichText::new(text).small().color(look.p.red);
    ui.add(egui::Label::new(text).wrap());
}

pub fn filled(text: &str, fill: Color32, on: Color32) -> egui::Button<'static> {
    egui::Button::new(RichText::new(text).color(on)).fill(fill).stroke(Stroke::NONE).min_size(vec2(88.0, 32.0))
}

#[derive(Clone, Copy)]
pub enum Way {
    Left,
    Right,
    Down,
}

pub fn chevron(ui: &Ui, rect: Rect, color: Color32, way: Way) {
    let c = rect.center();
    let points = [(-4.0, -2.0), (0.0, 2.0), (4.0, -2.0)].map(|(along, across)| match way {
        Way::Down => pos2(c.x + along, c.y + across),
        Way::Left => pos2(c.x - across, c.y + along),
        Way::Right => pos2(c.x + across, c.y + along),
    });
    ui.painter().line(points.to_vec(), Stroke::new(1.6, color));
}

/// A button without a frame around its drawing.
pub fn icon_button(
    ui: &mut Ui,
    look: Look,
    label: &str,
    hover: Color32,
    paint: impl FnOnce(&Ui, Rect, Color32),
) -> Response {
    let (rect, response) = ui.allocate_exact_size(vec2(26.0, 26.0), Sense::click());
    response.widget_info(|| egui::WidgetInfo::labeled(egui::Role::Button, true, label.to_owned()));
    let lit = response.hovered() || response.has_focus();
    paint(ui, rect.shrink(6.0), if lit { hover } else { look.p.muted });
    response.on_hover_cursor(egui::CursorIcon::PointingHand).on_hover_text(label)
}

/// The usual mark of « minimize ».
pub fn dash(ui: &Ui, rect: Rect, color: Color32) {
    let r = rect.shrink(2.0);
    let y = r.center().y;
    ui.painter().line_segment([pos2(r.left(), y), pos2(r.right(), y)], Stroke::new(1.4, color));
}

pub fn cross(ui: &Ui, rect: Rect, color: Color32) {
    let stroke = Stroke::new(1.4, color);
    let r = rect.shrink(2.0);
    ui.painter().line_segment([r.left_top(), r.right_bottom()], stroke);
    ui.painter().line_segment([r.right_top(), r.left_bottom()], stroke);
}

/// Two sheets: copy.
pub fn paint_copy(ui: &Ui, rect: Rect, color: Color32) {
    let stroke = Stroke::new(1.3, color);
    let r = rect.shrink(1.0);
    let back = Rect::from_min_size(r.min, r.size() * 0.72);
    let front = Rect::from_min_size(r.max - r.size() * 0.72, r.size() * 0.72);
    ui.painter().rect_stroke(back, CornerRadius::same(2), stroke, egui::StrokeKind::Inside);
    ui.painter().rect_filled(front, CornerRadius::same(2), ui.visuals().panel_fill);
    ui.painter().rect_stroke(front, CornerRadius::same(2), stroke, egui::StrokeKind::Inside);
}

/// Copies `text` and says so for a moment.
pub fn copy_icon(ui: &mut Ui, look: Look, text: impl FnOnce() -> String) -> Response {
    const SHOWN: Duration = Duration::from_millis(1600);
    let id = ui.next_auto_id().with("copied");
    let copied = ui.data(|d| d.get_temp::<Instant>(id)).is_some_and(|at| at.elapsed() < SHOWN);
    let label = look.t(if copied { T::Copied } else { T::CopyNameAddress });
    let color = if copied { look.p.sage } else { look.p.text };
    let response = icon_button(ui, look, label, color, paint_copy);
    if response.clicked() {
        ui.ctx().copy_text(text());
        ui.data_mut(|d| d.insert_temp(id, Instant::now()));
        ui.ctx().request_repaint_after(SHOWN);
    }
    response
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_unknown_rate_is_a_dash() {
        let look = Look { p: &theme::DARK, language: Language::English, unit: Unit::Bytes };
        assert_eq!(shown_rate(look, None), "—");
        assert_eq!(shown_rate(look, Some(0.0)), look.rate(0.0));
    }
}
