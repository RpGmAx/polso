use eframe::egui::{self, Align, Align2, CornerRadius, Layout, Rect, Response, Sense, Ui, pos2, vec2};
use polso::model::names::Shown;
use polso::model::stats::ProgramView;
use polso::text::{self, T};

use super::widgets::{self, Look};
use super::{App, Screen, Sort, graph, now_ms};

const ROW: f32 = 30.0;
const DOWN: f32 = 92.0;
const UP: f32 = 92.0;
const TOTAL: f32 = 76.0;
const SPARK: f32 = 64.0;

/// The columns of a row, from its rect.
struct Columns {
    name: Rect,
    spark: Rect,
    down: Rect,
    up: Rect,
    total: Rect,
}

impl Columns {
    fn of(row: Rect) -> Self {
        let cut = |right: f32, width: f32| Rect::from_min_max(pos2(right - width, row.top()), pos2(right, row.bottom()));
        let total = cut(row.right() - 6.0, TOTAL);
        let up = cut(total.left(), UP);
        let down = cut(up.left(), DOWN);
        let spark = cut(down.left() - 12.0, SPARK).shrink2(vec2(0.0, 7.0));
        let name = Rect::from_min_max(row.min, pos2(spark.left() - 10.0, row.bottom()));
        Self { name, spark, down, up, total }
    }
}

pub fn show(app: &mut App, ui: &mut Ui, look: Look) {
    app.banner(ui, look);
    global_card(app, ui, look);
    list_card(app, ui, look);
}

fn global_card(app: &mut App, ui: &mut Ui, look: Look) {
    let span = app.store.config.span;
    let points = app.global(span);
    let mut chosen = span;
    widgets::card(ui, look, look.p.hairline, |ui| {
        ui.horizontal(|ui| {
            widgets::rates(ui, look, Some(points.last().copied().unwrap_or_default()), 18.0);
            ui.with_layout(Layout::right_to_left(Align::Center), |ui| widgets::span_picker(ui, look, &mut chosen));
        })
        .response
        .on_hover_text(look.t(T::NetworkHint));
        ui.add_space(6.0);
        graph::graph(ui, look, &points, span, now_ms(), 140.0);
    });
    if chosen != span {
        app.store.change(|config| config.span = chosen);
    }
}

/// By name, or by the name of a server it talks to.
fn matches(app: &App, view: &ProgramView, query: &str) -> bool {
    if view.id.label.to_lowercase().contains(query) {
        return true;
    }
    app.stats.remotes(&view.id.key).into_iter().any(|(flow, addr)| match app.book.name_for(&view.id.key, flow, addr) {
        Shown::Asked(name) | Shown::Guessed(name) => name.contains(query),
        Shown::Address => addr.to_string().contains(query),
    })
}

fn sort(views: &mut [ProgramView], by: Sort) {
    let key = |v: &ProgramView| match by {
        Sort::Rate => v.rate.rx + v.rate.tx,
        Sort::Down => v.rate.rx,
        Sort::Up => v.rate.tx,
        Sort::Total => (v.total_rx + v.total_tx) as f64,
    };
    views.sort_by(|a, b| {
        let totals = |v: &ProgramView| v.total_rx + v.total_tx;
        key(b).total_cmp(&key(a)).then(totals(b).cmp(&totals(a))).then(a.id.label.cmp(&b.id.label))
    });
}

fn list_card(app: &mut App, ui: &mut Ui, look: Look) {
    let known = app.rates_known();
    let query = app.list.search.trim().to_lowercase();
    let mut views = app.stats.programs();
    if !query.is_empty() {
        views.retain(|v| matches(app, v, &query));
    }
    sort(&mut views, app.list.sort);
    // Without rates, nothing is known to be idle.
    let (idle, active): (Vec<ProgramView>, Vec<ProgramView>) = views.into_iter().partition(|v| known && v.idle);
    let mut open = None;
    let untracked = app.stats.untracked();
    widgets::card(ui, look, look.p.hairline, |ui| {
        header_row(ui, look, app);
        ui.add_space(4.0);
        if active.is_empty() && idle.is_empty() {
            ui.add_space(6.0);
            let empty = if query.is_empty() { T::NothingYet } else { T::NoMatch };
            widgets::caption(ui, look, look.t(empty));
        }
        for view in &active {
            if row(ui, look, view, known).clicked() {
                open = Some(view.id.key.clone());
            }
        }
        if !idle.is_empty() {
            let unfolded = app.list.show_idle || !query.is_empty();
            if fold_row(ui, look, idle.len(), unfolded).clicked() {
                app.list.show_idle = !app.list.show_idle;
            }
            if unfolded {
                for view in &idle {
                    if row(ui, look, view, known).clicked() {
                        open = Some(view.id.key.clone());
                    }
                }
            }
        }
        if untracked > 0 {
            ui.add_space(6.0);
            widgets::problem(ui, look, &text::untracked(&look.size(untracked), look.language));
        }
    });
    if let Some(key) = open {
        app.screen = Screen::Detail(key);
    }
}

fn header_row(ui: &mut Ui, look: Look, app: &mut App) {
    let (rect, _) = ui.allocate_exact_size(vec2(ui.available_width(), 32.0), Sense::hover());
    let columns = Columns::of(rect);
    let search = Rect::from_min_max(rect.min, pos2(columns.spark.right(), rect.bottom())).shrink2(vec2(0.0, 2.0));
    let edit = egui::TextEdit::singleline(&mut app.list.search).hint_text(look.t(T::Search));
    ui.put(search, edit);
    let font = widgets::small_font(ui);
    for (rect, sort, label) in [
        (columns.down, Sort::Down, format!("↓ {}", look.t(T::Down))),
        (columns.up, Sort::Up, format!("↑ {}", look.t(T::Up))),
        (columns.total, Sort::Total, look.t(T::Total).to_owned()),
    ] {
        let response = ui.interact(rect, ui.scope_id().with(("sort", label.as_str())), Sense::click());
        let chosen = app.list.sort == sort;
        let color = if chosen || response.hovered() { look.p.text } else { look.p.muted };
        let label = if chosen { format!("{label} ▾") } else { label };
        widgets::text_in(ui, rect, &label, font.clone(), color, Align2::RIGHT_CENTER);
        if response.on_hover_cursor(egui::CursorIcon::PointingHand).clicked() {
            app.list.sort = if chosen { Sort::Rate } else { sort };
        }
    }
}

fn row(ui: &mut Ui, look: Look, view: &ProgramView, known: bool) -> Response {
    let p = look.p;
    let (rect, response) = ui.allocate_exact_size(vec2(ui.available_width(), ROW), Sense::click());
    if response.hovered() {
        ui.painter().rect_filled(rect, CornerRadius::same(6), p.raised);
    }
    let columns = Columns::of(rect);
    let active = known && !view.idle;
    let dot = pos2(columns.name.left() + 9.0, rect.center().y);
    ui.painter().circle_filled(dot, 4.0, if active { p.sage } else { p.hairline });
    let name = columns.name.with_min_x(columns.name.left() + 22.0);
    let body = widgets::body_font(ui);
    let color = if active || !known { p.text } else { p.muted };
    widgets::text_in(ui, name, &view.id.label, body.clone(), color, Align2::LEFT_CENTER);
    if known {
        graph::sparkline(ui, columns.spark, look, &view.sparkline);
    }
    let rate = |value: f64| widgets::shown_rate(look, known.then_some(value));
    widgets::text_in(ui, columns.down, &rate(view.rate.rx), body.clone(), look.down(), Align2::RIGHT_CENTER);
    widgets::text_in(ui, columns.up, &rate(view.rate.tx), body.clone(), look.up(), Align2::RIGHT_CENTER);
    let total = if known { look.size(view.total_rx + view.total_tx) } else { "—".to_owned() };
    widgets::text_in(ui, columns.total, &total, body, p.muted, Align2::RIGHT_CENTER);
    response.on_hover_cursor(egui::CursorIcon::PointingHand)
}

fn fold_row(ui: &mut Ui, look: Look, count: usize, unfolded: bool) -> Response {
    let (rect, response) = ui.allocate_exact_size(vec2(ui.available_width(), ROW), Sense::click());
    if response.hovered() {
        ui.painter().rect_filled(rect, CornerRadius::same(6), look.p.raised);
    }
    let text = text::idle_programs(count, look.language);
    let inner = rect.shrink2(vec2(22.0, 0.0));
    widgets::text_in(ui, inner, &text, widgets::small_font(ui), look.p.muted, Align2::LEFT_CENTER);
    let mark = Rect::from_center_size(pos2(rect.right() - 16.0, rect.center().y), vec2(12.0, 12.0));
    let way = if unfolded { widgets::Way::Down } else { widgets::Way::Right };
    widgets::chevron(ui, mark, look.p.muted, way);
    response.on_hover_cursor(egui::CursorIcon::PointingHand)
}
