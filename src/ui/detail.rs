use std::collections::{BTreeSet, HashMap};
use std::net::IpAddr;

use eframe::egui::{self, Align, Align2, CornerRadius, Layout, Rect, Response, Sense, Ui, pos2, vec2};
use polso::model::names::Shown;
use polso::model::proto::Proto;
use polso::model::stats::{Connection, Point, ProgramDetail};
use polso::text::{self, T};

use super::widgets::{self, Look, Way};
use super::{App, Screen, graph, now_ms};

const ROW: f32 = 28.0;
const RATE: f32 = 92.0;
const TOTAL: f32 = 76.0;
const COPY: f32 = 30.0;
const ROWS_MAX: usize = 200;

/// The connections of a program to one server.
struct Server {
    shown: String,
    guessed: bool,
    addr: IpAddr,
    rate: Point,
    total: u64,
    open: bool,
    connections: Vec<Connection>,
}

/// Connections grouped by the name shown for their server, busiest first.
fn group(connections: &[Connection], mut shown: impl FnMut(&Connection) -> (String, bool)) -> Vec<Server> {
    let mut servers: Vec<Server> = Vec::new();
    let mut at: HashMap<String, usize> = HashMap::new();
    for connection in connections {
        let (name, guessed) = shown(connection);
        let index = *at.entry(name.clone()).or_insert_with(|| {
            let rate = Point::default();
            servers.push(Server { shown: name, guessed, addr: connection.remote.ip(), rate, total: 0, open: false, connections: Vec::new() });
            servers.len() - 1
        });
        let server = &mut servers[index];
        server.rate.rx += connection.rate.rx;
        server.rate.tx += connection.rate.tx;
        server.total += connection.total_rx + connection.total_tx;
        server.open |= connection.closed_at.is_none();
        server.connections.push(connection.clone());
    }
    let busy = |s: &Server| s.rate.rx + s.rate.tx;
    servers.sort_by(|a, b| b.open.cmp(&a.open).then(busy(b).total_cmp(&busy(a))).then(b.total.cmp(&a.total)));
    servers
}

fn servers(app: &mut App, detail: &ProgramDetail) -> Vec<Server> {
    let key = &detail.id.key;
    group(&detail.connections, |connection| {
        let addr = connection.remote.ip();
        match app.book.name_for(key, connection.id, addr) {
            Shown::Asked(name) => (name, false),
            Shown::Guessed(name) => (name, true),
            Shown::Address => (addr.to_string(), false),
        }
    })
}

pub fn show(app: &mut App, ui: &mut Ui, look: Look, key: &str) {
    let Some(detail) = app.stats.program(key) else {
        app.screen = Screen::Home;
        return;
    };
    let known = app.rates_known();
    app.banner(ui, look);
    if known {
        graph_card(app, ui, look, &detail);
    }
    servers_card(app, ui, look, &detail, known);
    if !detail.listening.is_empty() {
        let ports: BTreeSet<(&str, u16)> = detail.listening.iter().map(|l| (proto(l.proto), l.port)).collect();
        let ports: Vec<String> = ports.into_iter().map(|(proto, port)| format!("{proto} {port}")).collect();
        widgets::card(ui, look, look.p.hairline, |ui| {
            widgets::title(ui, look, look.t(T::Listening));
            ui.add_space(4.0);
            ui.label(egui::RichText::new(ports.join(" · ")).monospace().color(look.p.text));
        });
    }
    if !detail.processes.is_empty() {
        widgets::card(ui, look, look.p.hairline, |ui| {
            widgets::title(ui, look, &format!("{} · {}", look.t(T::Processes), detail.processes.len()));
            ui.add_space(4.0);
            for process in detail.processes.iter().take(50) {
                let line = format!("{:>7}  {:<10} {}", process.pid, process.user, process.cmdline.join(" "));
                let text = egui::RichText::new(line).monospace().size(12.0).color(look.p.muted);
                ui.add(egui::Label::new(text).truncate());
            }
        });
    }
}

fn graph_card(app: &mut App, ui: &mut Ui, look: Look, detail: &ProgramDetail) {
    let span = app.store.config.span;
    let mut chosen = span;
    widgets::card(ui, look, look.p.hairline, |ui| {
        ui.horizontal(|ui| {
            let now = detail.history.last().copied().filter(|p| now_ms().saturating_sub(p.at_ms) < 3_000);
            widgets::rates(ui, look, Some(now.unwrap_or_default()), 16.0);
            ui.add_space(12.0);
            widgets::caption(ui, look, format!("{} {}", look.t(T::Total), look.size(detail.total_rx + detail.total_tx)));
            ui.with_layout(Layout::right_to_left(Align::Center), |ui| widgets::span_picker(ui, look, &mut chosen));
        });
        ui.add_space(6.0);
        graph::graph(ui, look, &detail.history, span, now_ms(), 120.0);
    });
    if chosen != span {
        app.store.change(|config| config.span = chosen);
    }
}

fn proto(proto: Proto) -> &'static str {
    match proto {
        Proto::Tcp => "TCP",
        Proto::Udp => "UDP",
    }
}

fn servers_card(app: &mut App, ui: &mut Ui, look: Look, detail: &ProgramDetail, known: bool) {
    let servers = servers(app, detail);
    widgets::card(ui, look, look.p.hairline, |ui| {
        let (rect, _) = ui.allocate_exact_size(vec2(ui.available_width(), 24.0), Sense::hover());
        let [name, down, up, total, _] = columns(rect);
        widgets::text_in(ui, name, look.t(T::Servers), widgets::medium_font(15.0), look.p.text, Align2::LEFT_CENTER);
        let small = widgets::small_font(ui);
        for (rect, label) in [(down, format!("↓ {}", look.t(T::Down))), (up, format!("↑ {}", look.t(T::Up))), (total, look.t(T::Total).into())] {
            widgets::text_in(ui, rect, &label, small.clone(), look.p.muted, Align2::RIGHT_CENTER);
        }
        ui.add_space(4.0);
        if servers.is_empty() {
            widgets::caption(ui, look, look.t(T::NoServer));
        }
        for server in servers.iter().take(ROWS_MAX) {
            if app.store.config.reverse && server.shown == server.addr.to_string() {
                app.reverse.request(server.addr);
            }
            let unfolded = app.unfolded.contains(&server.shown);
            if server_row(ui, look, server, unfolded, known).clicked() {
                if unfolded {
                    app.unfolded.remove(&server.shown);
                } else {
                    app.unfolded.insert(server.shown.clone());
                }
            }
            if unfolded {
                for connection in server.connections.iter().take(ROWS_MAX) {
                    connection_row(ui, look, connection, known);
                }
                if server.connections.len() > ROWS_MAX {
                    widgets::caption(ui, look, text::more(server.connections.len() - ROWS_MAX, look.language));
                }
            }
        }
        // Drawing every row of a torrent client's peers would freeze the window.
        if servers.len() > ROWS_MAX {
            widgets::caption(ui, look, text::more(servers.len() - ROWS_MAX, look.language));
        }
    });
}

/// Name, down, up, total, copy.
fn columns(row: Rect) -> [Rect; 5] {
    let cut = |right: f32, width: f32| Rect::from_min_max(pos2(right - width, row.top()), pos2(right, row.bottom()));
    let copy = cut(row.right(), COPY);
    let total = cut(copy.left() - 4.0, TOTAL);
    let up = cut(total.left(), RATE);
    let down = cut(up.left(), RATE);
    let name = Rect::from_min_max(row.min, pos2(down.left() - 10.0, row.bottom()));
    [name, down, up, total, copy]
}

fn server_row(ui: &mut Ui, look: Look, server: &Server, unfolded: bool, known: bool) -> Response {
    let p = look.p;
    let (rect, response) = ui.allocate_exact_size(vec2(ui.available_width(), ROW), Sense::click());
    if response.hovered() {
        ui.painter().rect_filled(rect, CornerRadius::same(6), p.raised);
    }
    let [name, down, up, total, copy] = columns(rect);
    let mark = Rect::from_center_size(pos2(name.left() + 9.0, rect.center().y), vec2(12.0, 12.0));
    widgets::chevron(ui, mark, p.muted, if unfolded { Way::Down } else { Way::Right });
    let color = match (server.open, server.guessed) {
        (false, _) => p.muted,
        (true, true) => p.muted,
        (true, false) => p.text,
    };
    let body = widgets::body_font(ui);
    widgets::text_in(ui, name.with_min_x(name.left() + 22.0), &server.shown, body.clone(), color, Align2::LEFT_CENTER);
    if server.open {
        let rate = |value: f64| widgets::shown_rate(look, known.then_some(value));
        widgets::text_in(ui, down, &rate(server.rate.rx), body.clone(), look.down(), Align2::RIGHT_CENTER);
        widgets::text_in(ui, up, &rate(server.rate.tx), body.clone(), look.up(), Align2::RIGHT_CENTER);
    }
    let size = if known { look.size(server.total) } else { "—".to_owned() };
    widgets::text_in(ui, total, &size, body, p.muted, Align2::RIGHT_CENTER);
    let copied = || match server.shown == server.addr.to_string() {
        true => server.shown.clone(),
        false => format!("{} ({})", server.shown, server.addr),
    };
    let mut button = ui.new_child(egui::UiBuilder::new().max_rect(copy).layout(Layout::right_to_left(Align::Center)));
    widgets::copy_icon(&mut button, look, copied);
    response.context_menu(|ui| {
        if ui.button(look.t(T::CopyNameAddress)).clicked() {
            ui.ctx().copy_text(copied());
            ui.close();
        }
    });
    let response = if server.guessed { response.on_hover_text(look.t(T::Guessed)) } else { response };
    response.on_hover_cursor(egui::CursorIcon::PointingHand)
}

/// « 12:03:41 », in the PC's time zone.
fn clock(at_ms: u64) -> String {
    use chrono::TimeZone;
    chrono::Local.timestamp_millis_opt(at_ms as i64).single().map_or_else(String::new, |t| t.format("%H:%M:%S").to_string())
}

fn connection_row(ui: &mut Ui, look: Look, connection: &Connection, known: bool) {
    let p = look.p;
    let (rect, _) = ui.allocate_exact_size(vec2(ui.available_width(), 22.0), Sense::hover());
    let [name, down, up, total, _] = columns(rect);
    let closed = connection.closed_at.is_some();
    let color = if closed { p.muted.gamma_multiply(0.7) } else { p.muted };
    let state = match connection.closed_at {
        Some(at) => text::closed_at(&clock(at), look.language),
        None => look.t(T::Open).to_owned(),
    };
    let line = format!("{}  :{} → {}   {state}", proto(connection.proto), connection.local.port(), connection.remote);
    let mono = egui::FontId::monospace(12.0);
    widgets::text_in(ui, name.with_min_x(name.left() + 34.0), &line, mono, color, Align2::LEFT_CENTER);
    let small = widgets::small_font(ui);
    if known && !closed {
        widgets::text_in(ui, down, &look.rate(connection.rate.rx), small.clone(), color, Align2::RIGHT_CENTER);
        widgets::text_in(ui, up, &look.rate(connection.rate.tx), small.clone(), color, Align2::RIGHT_CENTER);
    }
    if known {
        let size = look.size(connection.total_rx + connection.total_tx);
        widgets::text_in(ui, total, &size, small, color, Align2::RIGHT_CENTER);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn connection(id: u64, remote: &str, rx: f64) -> Connection {
        Connection {
            id,
            pid: 1,
            proto: Proto::Tcp,
            local: "10.0.0.2:40000".parse().unwrap(),
            remote: remote.parse().unwrap(),
            rate: Point { at_ms: 0, tx: 0.0, rx },
            total_tx: 0,
            total_rx: 10,
            closed_at: None,
        }
    }

    #[test]
    fn clock_reads_local_time() {
        use chrono::TimeZone;
        let at = chrono::Local.with_ymd_and_hms(2026, 12, 20, 9, 5, 7).unwrap();
        assert_eq!(clock(at.timestamp_millis() as u64), "09:05:07");
    }

    #[test]
    fn connections_to_one_name_make_one_server() {
        let connections = [connection(1, "1.1.1.1:443", 5.0), connection(2, "2.2.2.2:443", 50.0), connection(3, "1.1.1.2:443", 5.0)];
        let servers = group(&connections, |c| (if c.remote.ip().to_string().starts_with("1.1.1.") { "one.one".into() } else { c.remote.ip().to_string() }, false));
        let shown: Vec<(&str, usize)> = servers.iter().map(|s| (s.shown.as_str(), s.connections.len())).collect();
        assert_eq!(shown, vec![("2.2.2.2", 1), ("one.one", 2)]);
        assert_eq!(servers[1].total, 20);
    }

    #[test]
    fn fifty_thousand_peers_group_in_well_under_a_second() {
        let connections: Vec<Connection> =
            (0..50_000u64).map(|i| connection(i, &format!("10.{}.{}.{}:6881", i >> 16, (i >> 8) & 255, i & 255), 1.0)).collect();
        let start = std::time::Instant::now();
        let servers = group(&connections, |c| (c.remote.ip().to_string(), false));
        assert_eq!(servers.len(), 50_000);
        assert!(start.elapsed() < std::time::Duration::from_millis(500), "{:?}", start.elapsed());
    }
}
