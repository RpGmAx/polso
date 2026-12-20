mod demo;
#[cfg(target_os = "linux")]
mod desktop;
mod detail;
#[cfg(windows)]
mod elevate;
mod graph;
mod home;
mod theme;
mod widgets;

use std::collections::{HashSet, VecDeque};
use std::path::PathBuf;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use anyhow::anyhow;
use eframe::egui::{
    self, Align, CornerRadius, CursorIcon, Frame, Layout, Margin, Popup, Rect, RichText, Sense, Stroke, Ui, pos2, vec2,
};
use polso::config::{self, Config};
use polso::model::names::Book;
use polso::model::proto::{ProbeMessage, Report};
use polso::model::stats::{HISTORY, Point, Span, Stats};
use polso::model::{Language, Unit, interfaces};
use polso::probe::{self, Mode, Source, SourceEvent};
use polso::reverse::Reverse;
use polso::text::T;

use theme::{ON_STRIP, STRIP};
use widgets::{Look, Way};

/// Of the window itself, which has no frame of its own.
const CORNER: u8 = 12;

/// A plain window, framed by the system: the second chance of a window whose first picture failed.
pub const PLAIN: &str = "--plain";

pub fn is_plain() -> bool {
    static PLAINLY: std::sync::LazyLock<bool> = std::sync::LazyLock::new(|| std::env::args().any(|a| a == PLAIN));
    *PLAINLY
}

fn corner() -> u8 {
    if is_plain() { 0 } else { CORNER }
}

/// Whether the window has been drawn at least once.
pub static DRAWN: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);
const EDGE: f32 = 6.0;

#[derive(Clone, PartialEq, Eq)]
enum Screen {
    Home,
    Detail(String),
}

/// Why the rates are not there.
#[derive(Clone, Debug, PartialEq, Eq)]
enum Missing {
    /// The password is asked only when the owner wants everything counted.
    NotAsked,
    Waiting,
    Refused,
    NoPkexec,
    AlreadyCounting,
    Stopped(String),
}

struct Store {
    dir: Option<PathBuf>,
    config: Config,
    error: Option<String>,
}

impl Store {
    fn new(dir: Option<PathBuf>) -> Self {
        match dir.as_deref().map(Config::load).transpose() {
            Ok(config) => Self { dir, config: config.unwrap_or_default(), error: None },
            // Not taken for empty: saving would overwrite what could not be read.
            Err(e) => Self { dir: None, config: Config::default(), error: Some(format!("{e:#}")) },
        }
    }

    fn change(&mut self, change: impl FnOnce(&mut Config)) {
        change(&mut self.config);
        if let Some(dir) = &self.dir {
            self.error = self.config.save(dir).err().map(|e| format!("{e:#}"));
        }
    }
}

/// What the network cards carried, one point per second.
#[derive(Default)]
struct Cards {
    last: Option<(Instant, u64, u64)>,
    history: VecDeque<Point>,
}

impl Cards {
    fn sample(&mut self) {
        if self.last.is_some_and(|(at, _, _)| at.elapsed() < Duration::from_millis(990)) {
            return;
        }
        let (rx, tx) = interfaces::read();
        let now = Instant::now();
        if let Some((at, last_rx, last_tx)) = self.last
            && rx >= last_rx
            && tx >= last_tx
        {
            let seconds = now.duration_since(at).as_secs_f64();
            if self.history.len() == HISTORY {
                self.history.pop_front();
            }
            let point = Point { at_ms: now_ms(), rx: (rx - last_rx) as f64 / seconds, tx: (tx - last_tx) as f64 / seconds };
            self.history.push_back(point);
        }
        self.last = Some((now, rx, tx));
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Default)]
enum Sort {
    #[default]
    Rate,
    Down,
    Up,
    Total,
}

#[derive(Default)]
struct List {
    search: String,
    sort: Sort,
    show_idle: bool,
}

pub struct App {
    icon: egui::TextureHandle,
    store: Store,
    demo: bool,
    source: Source,
    /// The source is the probe, with rates.
    elevated: bool,
    /// A probe started, not reporting yet.
    asking: Option<Source>,
    /// Windows' answer to « run as administrator », asked by Allow.
    #[cfg(windows)]
    restarting: Option<std::sync::mpsc::Receiver<Result<bool, String>>>,
    missing: Option<Missing>,
    stats: Stats,
    book: Book,
    reverse: Reverse,
    cards: Cards,
    screen: Screen,
    list: List,
    unfolded: HashSet<String>,
}

pub fn now_ms() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default().as_millis() as u64
}

pub fn run() -> anyhow::Result<()> {
    // Before the window: on Wayland its icon comes from there.
    #[cfg(target_os = "linux")]
    if let Some(appimage) = polso::appimage::path() {
        desktop::add_to_menu(appimage);
    }
    let icon = egui::IconData { rgba: include_bytes!("../../assets/icons/polso-128.rgba").to_vec(), width: 128, height: 128 };
    let image = egui::ColorImage::from_rgba_unmultiplied([128, 128], &icon.rgba);
    let options = eframe::NativeOptions {
        viewport: egui::ViewportBuilder::default()
            .with_title("Polso")
            .with_app_id("polso")
            .with_inner_size([860.0, 660.0])
            .with_min_inner_size([640.0, 440.0])
            .with_decorations(is_plain())
            .with_transparent(!is_plain())
            .with_icon(icon),
        #[cfg(windows)]
        wgpu_options: direct3d(is_plain()),
        ..Default::default()
    };
    let demo = std::env::var_os("POLSO_DEMO").is_some();
    #[cfg(target_os = "linux")]
    // SAFETY: plain system call.
    let root = unsafe { libc::geteuid() } == 0;
    #[cfg(windows)]
    let root = elevate::is_admin();
    #[cfg_attr(not(windows), expect(unused_mut))]
    let mut missing = at_launch(demo, root);
    // Asked before any window: the one started as administrator then opens alone.
    #[cfg(windows)]
    if missing == Some(Missing::NotAsked) {
        match after_asking(elevate::restart(arguments())) {
            Launch::Quit => return Ok(()),
            Launch::Window(why) => missing = why,
        }
    }
    eframe::run_native(
        "Polso",
        options,
        Box::new(move |cc| {
            theme::install(&cc.egui_ctx);
            #[cfg(windows)]
            if let Some(window) = cc.winit_window().filter(|_| !is_plain()) {
                // The shadow comes with a frame of the system, seen through the corners.
                winit::platform::windows::WindowExtWindows::set_undecorated_shadow(&**window, false);
            }
            let store = Store::new(config::dir());
            let mut app = App {
                icon: cc.egui_ctx.load_texture("icon", image, egui::TextureOptions::LINEAR),
                demo,
                source: probe::start(if demo { Mode::Demo } else { Mode::Unprivileged }),
                elevated: false,
                asking: (missing == Some(Missing::Waiting)).then(|| probe::start(Mode::Elevated)),
                #[cfg(windows)]
                restarting: None,
                missing,
                stats: Stats::new(),
                book: Book::default(),
                reverse: Reverse::new(),
                cards: Cards::default(),
                screen: Screen::Home,
                list: List::default(),
                unfolded: HashSet::new(),
                store,
            };
            app.stats.set_loopback(app.store.config.loopback);
            app.book.set_reverse(app.store.config.reverse);
            Ok(Box::new(demo::prepare(app, &cc.egui_ctx)))
        }),
    )
    .map_err(|e| anyhow!("{e}"))
}

/// Windows fills a new window with white, below what Varco draws and as large as the window is
/// then. Black written by GDI has no opacity.
#[cfg(windows)]
fn clear_backdrop(window: &winit::window::Window) {
    use windows_sys::Win32::Graphics::Gdi::{BLACKNESS, GetDC, PatBlt, ReleaseDC};
    use winit::raw_window_handle::{HasWindowHandle, RawWindowHandle};
    let Ok(RawWindowHandle::Win32(handle)) = window.window_handle().map(|h| h.as_raw()) else {
        return;
    };
    let hwnd = handle.hwnd.get() as windows_sys::Win32::Foundation::HWND;
    let size = window.inner_size();
    unsafe {
        let dc = GetDC(hwnd);
        if !dc.is_null() {
            PatBlt(dc, 0, 0, size.width as i32, size.height as i32, BLACKNESS);
            ReleaseDC(hwnd, dc);
        }
    }
}

/// Direct3D 12 comes with a processor-only renderer, for PCs without a graphics card.
#[cfg(windows)]
fn direct3d(plain: bool) -> eframe::egui_wgpu::WgpuConfiguration {
    use eframe::egui_wgpu::{WgpuConfiguration, WgpuSetup, WgpuSetupCreateNew};
    use std::sync::Arc;
    let mut setup = WgpuSetupCreateNew::without_display_handle();
    setup.instance_descriptor.backends = wgpu::Backends::DX12;
    setup.instance_descriptor.flags = wgpu::InstanceFlags::empty();
    if !plain {
        // The only way to see through the corners.
        setup
            .instance_descriptor
            .backend_options
            .dx12
            .presentation_system = wgpu::Dx12SwapchainKind::DxgiFromVisual;
    }
    setup.native_adapter_selector = Some(Arc::new(|adapters, surface| {
        let rank = |adapter: &&wgpu::Adapter| match adapter.get_info().device_type {
            wgpu::DeviceType::IntegratedGpu => 0,
            wgpu::DeviceType::DiscreteGpu => 1,
            wgpu::DeviceType::VirtualGpu | wgpu::DeviceType::Other => 2,
            wgpu::DeviceType::Cpu => 3,
        };
        adapters
            .iter()
            .filter(|adapter| surface.is_none_or(|s| adapter.is_surface_supported(s)))
            .min_by_key(rank)
            .cloned()
            .ok_or_else(|| "Direct3D 12 is not available on this PC".to_owned())
    }));
    WgpuConfiguration {
        wgpu_setup: WgpuSetup::CreateNew(setup),
        ..Default::default()
    }
}

#[derive(Debug, PartialEq)]
#[cfg_attr(not(any(windows, test)), expect(dead_code))]
enum Launch {
    Quit,
    Window(Option<Missing>),
}

#[cfg_attr(not(any(windows, test)), expect(dead_code))]
fn after_asking(asked: Result<bool, String>) -> Launch {
    match asked {
        Ok(true) => Launch::Quit,
        Ok(false) => Launch::Window(Some(Missing::Refused)),
        Err(why) => Launch::Window(Some(Missing::Stopped(why))),
    }
}

/// The new Polso keeps the plain window, if this one was opened plainly.
#[cfg(windows)]
fn arguments() -> &'static str {
    if is_plain() { PLAIN } else { "" }
}

fn offers_allow(missing: &Missing) -> bool {
    !matches!(missing, Missing::NoPkexec | Missing::AlreadyCounting)
}

/// Root needs no password: the probe starts at once.
fn at_launch(demo: bool, root: bool) -> Option<Missing> {
    match (demo, root) {
        (true, _) => None,
        (false, true) => Some(Missing::Waiting),
        (false, false) => Some(Missing::NotAsked),
    }
}

impl App {
    /// Without rights, Linux still has the TCP counters; Windows has no rates at all.
    fn rates_known(&self) -> bool {
        self.demo || self.elevated || cfg!(target_os = "linux")
    }

    fn take(&mut self, report: &Report) {
        self.stats.apply(report);
        for seen in &report.names {
            let program = self.stats.program_key(seen.pid);
            self.book.learn(seen, &program);
        }
    }

    fn fresh_stats(&mut self) {
        self.stats = Stats::new();
        self.stats.set_loopback(self.store.config.loopback);
    }

    fn without_rights(&mut self, missing: Missing) {
        self.source = probe::start(Mode::Unprivileged);
        self.elevated = false;
        self.missing = Some(missing);
        self.fresh_stats();
    }

    fn drain(&mut self) {
        let events: Vec<SourceEvent> = self.source.events.try_iter().collect();
        for event in events {
            match event {
                SourceEvent::Message(ProbeMessage::Report(report)) => self.take(&report),
                SourceEvent::Message(ProbeMessage::Failed(why)) | SourceEvent::Ended(why) if self.elevated => {
                    self.without_rights(Missing::Stopped(why));
                }
                _ => {}
            }
        }
        let events: Vec<SourceEvent> = self.asking.as_ref().map(|s| s.events.try_iter().collect()).unwrap_or_default();
        for event in events {
            match event {
                SourceEvent::Message(ProbeMessage::Report(report)) => {
                    if let Some(probe) = self.asking.take() {
                        self.source = probe;
                        self.elevated = true;
                        self.missing = None;
                        self.fresh_stats();
                    }
                    self.take(&report);
                }
                SourceEvent::Message(ProbeMessage::Failed(why)) | SourceEvent::Ended(why) => {
                    if self.elevated {
                        self.without_rights(Missing::Stopped(why));
                    } else {
                        self.asking = None;
                        self.missing = Some(Missing::Stopped(why));
                    }
                }
                SourceEvent::Refused => {
                    self.asking = None;
                    self.missing = Some(Missing::Refused);
                }
                SourceEvent::NoPkexec => {
                    self.asking = None;
                    self.missing = Some(Missing::NoPkexec);
                }
                SourceEvent::AlreadyCounting => {
                    self.asking = None;
                    self.missing = Some(Missing::AlreadyCounting);
                }
            }
        }
        for (addr, name) in self.reverse.answers() {
            self.book.learn_reverse(addr, name);
        }
        if !self.demo {
            self.cards.sample();
        }
    }

    /// The figure of the network cards; in the demo, the programs plus their headers.
    fn global(&self, span: Span) -> Vec<Point> {
        if self.demo {
            let headers = |p: Point| Point { rx: p.rx * 1.03, tx: p.tx * 1.03, ..p };
            return self.stats.global(span).into_iter().map(headers).collect();
        }
        let from = now_ms().saturating_sub(span.seconds() * 1_000);
        self.cards.history.iter().filter(|p| p.at_ms > from).copied().collect()
    }

    fn allow(&mut self) {
        // Already administrator, after the count stopped: start it again here.
        #[cfg(windows)]
        if !elevate::is_admin() {
            self.restart();
            return;
        }
        self.asking = Some(probe::start(Mode::Elevated));
        self.missing = Some(Missing::Waiting);
    }

    #[cfg(windows)]
    fn restart(&mut self) {
        let (answer, restarting) = std::sync::mpsc::channel();
        std::thread::spawn(move || answer.send(elevate::restart(arguments())));
        self.restarting = Some(restarting);
        self.missing = Some(Missing::Waiting);
    }

    #[cfg(windows)]
    fn answered(&mut self, ctx: &egui::Context) {
        let Some(answer) = self.restarting.as_ref().and_then(|r| r.try_recv().ok()) else { return };
        self.restarting = None;
        match after_asking(answer) {
            Launch::Quit => ctx.send_viewport_cmd(egui::ViewportCommand::Close),
            Launch::Window(missing) => self.missing = missing,
        }
    }

    fn banner(&mut self, ui: &mut Ui, look: Look) {
        let Some(missing) = self.missing.clone() else { return };
        let p = look.p;
        if missing == Missing::Waiting {
            let waiting = if cfg!(windows) { T::Starting } else { T::Waiting };
            widgets::card(ui, look, p.hairline, |ui| widgets::caption(ui, look, look.t(waiting)));
            return;
        }
        let reason = match &missing {
            Missing::NotAsked | Missing::Waiting => None,
            Missing::Refused => Some(look.t(if cfg!(windows) { T::RefusedAdmin } else { T::Refused }).to_owned()),
            Missing::NoPkexec => Some(look.t(T::NoPkexec).to_owned()),
            Missing::AlreadyCounting => Some(look.t(T::AlreadyCounting).to_owned()),
            Missing::Stopped(why) => Some(format!("{} {why}", look.t(T::Stopped))),
        };
        let allow = widgets::card(ui, look, p.amber, |ui| {
            const BUTTON: f32 = 110.0;
            let shown = offers_allow(&missing);
            let full = ui.max_rect();
            let text_width = if shown { full.width() - BUTTON - 12.0 } else { full.width() };
            let text = ui
                .allocate_ui_with_layout(vec2(text_width, 0.0), Layout::top_down(Align::Min), |ui| {
                    widgets::title(ui, look, look.t(T::Partial));
                    if let Some(reason) = reason {
                        widgets::problem(ui, look, &reason);
                    }
                    if missing != Missing::AlreadyCounting {
                        widgets::caption(ui, look, look.t(if cfg!(windows) { T::PartialWhyWindows } else { T::PartialWhy }));
                    }
                })
                .response
                .rect;
            if !shown {
                return false;
            }
            // Beside the text, whatever its height.
            let place = Rect::from_min_max(pos2(full.right() - BUTTON, text.top()), pos2(full.right(), text.bottom()));
            let mut beside = ui.new_child(egui::UiBuilder::new().max_rect(place).layout(Layout::right_to_left(Align::Center)));
            beside.add(widgets::filled(look.t(T::Allow), p.amber, p.on_amber)).on_hover_text(look.t(if cfg!(windows) { T::ProbeWhatWindows } else { T::ProbeWhat })).clicked()
        });
        if allow {
            self.allow();
        }
    }

    /// The strip on the left: the name on the main screen, the way back on the detail.
    fn strip(&mut self, ui: &mut Ui, look: Look) {
        let home = self.screen == Screen::Home;
        let strip = ui.max_rect();
        widgets::grip(ui, strip, "strip");
        let round = CornerRadius { nw: corner(), sw: corner(), ..CornerRadius::ZERO };
        ui.painter().rect_filled(strip, round, STRIP);
        ui.vertical_centered(|ui| {
            if home {
                ui.add_space(24.0);
                ui.add(egui::Image::new((self.icon.id(), vec2(76.0, 76.0))));
                ui.add_space(6.0);
                let name = RichText::new("Polso").heading().color(ON_STRIP);
                ui.add(egui::Label::new(name).selectable(false));
            } else {
                ui.add_space(10.0);
                let paint = |ui: &Ui, rect, color| widgets::chevron(ui, rect, color, Way::Left);
                if widgets::strip_button(ui, look.t(T::Back), false, paint).clicked() {
                    self.screen = Screen::Home;
                }
            }
        });
        ui.with_layout(Layout::bottom_up(Align::Center), |ui| {
            ui.add_space(10.0);
            let options = widgets::strip_button(ui, look.t(T::Options), home, widgets::paint_settings);
            let mut popup = Popup::menu(&options).align(egui::RectAlign::RIGHT_END).gap(8.0);
            if ui.ctx().data(|d| d.get_temp::<bool>(egui::Id::unique("demo-options"))).unwrap_or(false) {
                popup = popup.open(true);
            }
            popup.show(|ui| self.options(ui, look));
        });
    }

    fn header(&mut self, ui: &mut Ui, look: Look) {
        widgets::grip(ui, ui.max_rect().expand(10.0), "header");
        ui.horizontal(|ui| {
            ui.set_min_height(26.0);
            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                let p = look.p;
                if widgets::icon_button(ui, look, look.t(T::Close), p.red, widgets::cross).clicked() {
                    ui.ctx().send_viewport_cmd(egui::ViewportCommand::Close);
                }
                if widgets::icon_button(ui, look, look.t(T::Minimize), p.text, widgets::dash).clicked() {
                    ui.ctx().send_viewport_cmd(egui::ViewportCommand::Minimized(true));
                }
                if self.demo {
                    ui.add_space(8.0);
                    widgets::caption(ui, look, look.t(T::Demo));
                }
                let title = match &self.screen {
                    Screen::Home => look.t(T::Network).to_owned(),
                    Screen::Detail(key) => self.stats.program(key).map(|d| d.id.label).unwrap_or_default(),
                };
                ui.with_layout(Layout::left_to_right(Align::Center), |ui| widgets::name(ui, look, &title));
            });
        });
    }

    fn options(&mut self, ui: &mut Ui, look: Look) {
        ui.set_min_width(240.0);
        widgets::caption(ui, look, look.t(T::LanguageLabel));
        for (language, name) in [(Language::English, "English"), (Language::French, "Français")] {
            let chosen = look.language == language;
            if ui.radio(chosen, name).clicked() && !chosen {
                self.store.change(|config| config.language = Some(language));
            }
        }
        ui.separator();
        widgets::caption(ui, look, look.t(T::Units));
        for (unit, name) in [(Unit::Bytes, T::Bytes), (Unit::Bits, T::Bits)] {
            let chosen = look.unit == unit;
            if ui.radio(chosen, look.t(name)).clicked() && !chosen {
                self.store.change(|config| config.unit = unit);
            }
        }
        ui.separator();
        let mut loopback = self.store.config.loopback;
        if ui.checkbox(&mut loopback, look.t(T::Loopback)).changed() {
            self.store.change(|config| config.loopback = loopback);
            self.stats.set_loopback(loopback);
        }
        let mut reverse = self.store.config.reverse;
        if ui.checkbox(&mut reverse, look.t(T::Reverse)).changed() {
            self.store.change(|config| config.reverse = reverse);
            self.book.set_reverse(reverse);
        }
        ui.separator();
        widgets::caption(ui, look, format!("Polso · {} {}", look.t(T::Version), env!("CARGO_PKG_VERSION")));
    }

    /// Frameless, so the edges are drawn by hand.
    fn resize_edges(&self, ui: &mut Ui) {
        use egui::viewport::ResizeDirection as To;
        let window = ui.ctx().viewport_rect();
        let corner = f32::from(corner());
        let edges = [
            (Rect::from_min_max(pos2(window.right() - EDGE, window.top() + corner), pos2(window.right(), window.bottom() - corner)), To::East, CursorIcon::ResizeHorizontal, "east"),
            (Rect::from_min_max(pos2(window.left() + corner, window.bottom() - EDGE), pos2(window.right() - corner, window.bottom())), To::South, CursorIcon::ResizeVertical, "south"),
            (Rect::from_min_max(window.right_bottom() - vec2(corner, corner), window.right_bottom()), To::SouthEast, CursorIcon::ResizeNwSe, "south-east"),
        ];
        for (rect, to, cursor, name) in edges {
            let edge = ui.interact(rect, egui::Id::unique(("resize", name)), Sense::drag());
            if edge.hovered() || edge.dragged() {
                ui.ctx().set_cursor_icon(cursor);
            }
            if edge.drag_started() {
                ui.ctx().send_viewport_cmd(egui::ViewportCommand::BeginResize(to));
            }
        }
    }
}

impl eframe::App for App {
    fn ui(&mut self, ui: &mut Ui, _frame: &mut eframe::Frame) {
        let ctx = ui.ctx().clone();
        #[cfg(windows)]
        if let Some(window) = _frame.winit_window().filter(|_| !is_plain()) {
            clear_backdrop(window);
            // At least once after the window is on screen.
            if ctx.cumulative_frame_nr() < 10 {
                ctx.request_repaint();
            }
        }
        self.drain();
        #[cfg(windows)]
        self.answered(&ctx);
        ctx.request_repaint_after(Duration::from_millis(500));
        let config = &self.store.config;
        let look = widgets::look(&ctx, config.language(), config.unit);

        let window = ctx.viewport_rect();
        let maximized = ctx.input(|i| i.viewport().maximized.unwrap_or(false));
        let round = CornerRadius::same(if maximized { 0 } else { corner() });
        let home = self.screen == Screen::Home;
        let strip = if home { 144.0 } else { 46.0 };
        // Not below the strip, and in one go with its outline: edges smoothed twice look jagged.
        let right = window.with_min_x(window.left() + strip);
        let line = if is_plain() { Stroke::NONE } else { Stroke::new(1.0, look.p.hairline) };
        ui.painter().with_clip_rect(right).rect(window, round, look.p.base, line, egui::StrokeKind::Inside);
        egui::Panel::left(if home { "wide strip" } else { "strip" })
            .resizable(false)
            .show_separator_line(false)
            .exact_size(strip)
            .frame(Frame::new())
            .show(ui, |ui| self.strip(ui, look));
        egui::Panel::top("header")
            .show_separator_line(false)
            .frame(Frame::new().inner_margin(Margin { left: 14, right: 14, top: 10, bottom: 10 }))
            .show(ui, |ui| self.header(ui, look));
        let frame = Frame::new().inner_margin(Margin { left: 14, right: 14, top: 0, bottom: 8 });
        egui::CentralPanel::default_margins().frame(frame).show(ui, |ui| {
            egui::ScrollArea::vertical().auto_shrink([false, false]).show(ui, |ui| {
                ui.spacing_mut().item_spacing.y = 0.0;
                match self.screen.clone() {
                    Screen::Home => home::show(self, ui, look),
                    Screen::Detail(key) => detail::show(self, ui, look, &key),
                }
                if let Some(error) = &self.store.error {
                    widgets::card(ui, look, look.p.red, |ui| widgets::problem(ui, look, error));
                }
            });
        });
        if !maximized {
            self.resize_edges(ui);
        }
        demo::snapshot(&ctx);
        DRAWN.store(true, std::sync::atomic::Ordering::Relaxed);
    }

    fn clear_color(&self, _visuals: &egui::Visuals) -> [f32; 4] {
        [0.0; 4]
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_password_is_asked_only_of_those_who_need_it() {
        assert_eq!(at_launch(false, false), Some(Missing::NotAsked));
        assert_eq!(at_launch(false, true), Some(Missing::Waiting), "root starts the probe at once");
        assert_eq!(at_launch(true, true), None);
    }

    #[test]
    fn allow_is_offered_only_when_it_can_help() {
        assert!(offers_allow(&Missing::Refused) && offers_allow(&Missing::Stopped("x".into())));
        assert!(!offers_allow(&Missing::NoPkexec));
        assert!(!offers_allow(&Missing::AlreadyCounting), "another window counts: asking again changes nothing");
    }

    #[test]
    fn allow_restarts_only_when_windows_said_yes() {
        assert_eq!(after_asking(Ok(true)), Launch::Quit, "the Polso started as administrator takes over");
        assert_eq!(after_asking(Ok(false)), Launch::Window(Some(Missing::Refused)));
        assert_eq!(after_asking(Err("no shell".into())), Launch::Window(Some(Missing::Stopped("no shell".into()))));
    }
}
