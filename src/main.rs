#[cfg(windows)]
mod measure_windows;
#[cfg(target_os = "linux")]
mod ui;

fn main() -> anyhow::Result<()> {
    #[cfg(windows)]
    return measure();
    #[cfg(target_os = "linux")]
    {
        polso::appimage::leave_environment();
        if std::env::args().nth(1).as_deref() == Some(polso::probe::ARGUMENT) {
            return polso::probe::run_privileged();
        }
        ui::run()
    }
}

/// Until the window exists, the Windows build is the measurement trial.
#[cfg(windows)]
fn measure() -> anyhow::Result<()> {
    let url = std::env::args().nth(2).unwrap_or_else(|| measure_windows::DEFAULT_URL.into());
    println!("Polso measurement: about a minute, please wait…");
    let report = measure_windows::run(&url);
    let file = std::env::current_exe()?.with_file_name("polso-measure.txt");
    std::fs::write(&file, &report)?;
    measure_windows::show(&format!("{report}\n\nSaved to {}", file.display()));
    Ok(())
}
