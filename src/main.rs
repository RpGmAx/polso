#![cfg_attr(windows, windows_subsystem = "windows")]

mod ui;

fn main() {
    #[cfg(target_os = "linux")]
    {
        polso::appimage::leave_environment();
        if std::env::args().nth(1).as_deref() == Some(polso::probe::ARGUMENT) {
            if let Err(e) = polso::probe::run_privileged() {
                eprintln!("polso: {e:#}");
                std::process::exit(1);
            }
            return;
        }
    }
    #[cfg(windows)]
    {
        only_system_libraries();
        // Without a console, a panic would close the window without a word.
        let default = std::panic::take_hook();
        let window = std::thread::current().id();
        std::panic::set_hook(Box::new(move |panic| {
            default(panic);
            if std::thread::current().id() == window && !opened_plainly() {
                report(&panic.to_string());
            }
        }));
    }
    if let Err(e) = ui::run() {
        #[cfg(windows)]
        if opened_plainly() {
            return;
        }
        report(&format!("{e:#}"));
        std::process::exit(1);
    }
}

/// A window that failed before its first picture gets a second chance with an ordinary frame.
/// Returns whether another Polso took over.
#[cfg(windows)]
fn opened_plainly() -> bool {
    if ui::is_plain() || ui::DRAWN.load(std::sync::atomic::Ordering::Relaxed) {
        return false;
    }
    let Ok(program) = std::env::current_exe() else {
        return false;
    };
    std::process::Command::new(program).args(std::env::args_os().skip(1)).arg(ui::PLAIN).spawn().is_ok()
}

/// A file planted next to the .exe, in Downloads for instance, must not be loaded.
#[cfg(windows)]
fn only_system_libraries() {
    use windows_sys::Win32::System::LibraryLoader::{LOAD_LIBRARY_SEARCH_SYSTEM32, SetDefaultDllDirectories};
    // SAFETY: takes a flag, and nothing has been loaded by name yet.
    unsafe { SetDefaultDllDirectories(LOAD_LIBRARY_SEARCH_SYSTEM32) };
}

#[cfg(not(windows))]
fn report(error: &str) {
    eprintln!("polso: {error}");
}

/// There is no console to print to.
#[cfg(windows)]
fn report(error: &str) {
    use windows_sys::Win32::UI::WindowsAndMessaging::{MB_ICONERROR, MessageBoxW};
    let wide = |s: &str| s.encode_utf16().chain([0]).collect::<Vec<u16>>();
    // SAFETY: both texts are NUL-terminated and outlive the call.
    unsafe { MessageBoxW(std::ptr::null_mut(), wide(error).as_ptr(), wide("Polso").as_ptr(), MB_ICONERROR) };
}
