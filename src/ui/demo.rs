//! For screenshots: `POLSO_THEME` (light, dark), `POLSO_LANG` (fr), `POLSO_SCREEN` (detail,
//! options, banner) set the window up; `POLSO_SNAPSHOT=out.pam` saves it and exits, after
//! `POLSO_SNAPSHOT_AFTER` seconds.

use std::sync::OnceLock;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use eframe::egui;
use polso::model::Language;

use super::{App, Missing, Screen};

pub fn prepare(mut app: App, ctx: &egui::Context) -> App {
    if let Ok(theme) = std::env::var("POLSO_THEME") {
        ctx.set_theme(if theme == "light" { egui::Theme::Light } else { egui::Theme::Dark });
    }
    if !app.demo {
        return app;
    }
    app.store.dir = None;
    app.store.config = Default::default();
    let french = std::env::var("POLSO_LANG").as_deref() == Ok("fr");
    app.store.config.language = Some(if french { Language::French } else { Language::English });
    match std::env::var("POLSO_SCREEN").as_deref() {
        Ok("detail") => {
            app.drain_for(Duration::from_millis(300));
            if let Some(steam) = app.stats.programs().into_iter().find(|v| v.id.label.eq_ignore_ascii_case("steam")) {
                app.unfolded.insert("cache5-fra1.steamcontent.com".into());
                app.unfolded.insert("api.steampowered.com".into());
                app.screen = Screen::Detail(steam.id.key);
            };
        }
        Ok("banner") => app.missing = Some(Missing::NotAsked),
        Ok("options") => {
            ctx.data_mut(|d| d.insert_temp(egui::Id::unique("demo-options"), true));
        }
        _ => {}
    }
    app
}

impl App {
    /// Takes the demo's back-dated reports before the first picture.
    fn drain_for(&mut self, time: Duration) {
        let until = Instant::now() + time;
        while Instant::now() < until {
            self.drain();
            std::thread::sleep(Duration::from_millis(20));
        }
    }
}

/// Once the window has settled.
pub fn snapshot(ctx: &egui::Context) {
    static STARTED: OnceLock<Instant> = OnceLock::new();
    static SENT: AtomicBool = AtomicBool::new(false);
    let Ok(path) = std::env::var("POLSO_SNAPSHOT") else { return };
    let started = *STARTED.get_or_init(Instant::now);
    ctx.request_repaint_after(Duration::from_millis(50));
    let after = std::env::var("POLSO_SNAPSHOT_AFTER").ok().and_then(|s| s.parse().ok()).unwrap_or(1.5);
    if started.elapsed() < Duration::from_secs_f64(after) || SENT.swap(true, Ordering::SeqCst) {
        return;
    }
    ctx.send_viewport_cmd(egui::ViewportCommand::Screenshot(egui::ScreenshotCallback::new(move |image| {
        let [w, h] = image.resolution();
        let mut bytes = format!("P7\nWIDTH {w}\nHEIGHT {h}\nDEPTH 4\nMAXVAL 255\nTUPLTYPE RGB_ALPHA\nENDHDR\n").into_bytes();
        for pixel in image.pixels() {
            bytes.extend_from_slice(&pixel.to_srgba_unmultiplied());
        }
        let _ = std::fs::write(&path, bytes);
        std::process::exit(0);
    })));
}
