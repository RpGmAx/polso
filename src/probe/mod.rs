//! Where the window's figures come from: the root probe, what any user may see, or a demo.

pub mod demo;
pub mod tally;
#[cfg(target_os = "linux")]
pub mod capture;
#[cfg(target_os = "linux")]
pub mod collect;
#[cfg(target_os = "linux")]
pub mod ebpf;
#[cfg(target_os = "linux")]
pub mod procinfo;
#[cfg(target_os = "linux")]
pub mod sockets;
#[cfg(target_os = "linux")]
pub mod tcpdiag;
#[cfg(target_os = "linux")]
mod unprivileged;
#[cfg(windows)]
mod windows;

use std::sync::mpsc::Receiver;

use crate::model::proto::ProbeMessage;

/// The argument that makes this program the probe.
pub const ARGUMENT: &str = "--probe";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Mode {
    Elevated,
    Unprivileged,
    Demo,
}

#[derive(Debug)]
pub enum SourceEvent {
    Message(ProbeMessage),
    /// The person did not give the password.
    Refused,
    /// No graphical way to ask for the password.
    NoPkexec,
    /// Windows: another Polso holds the one event session of the machine.
    AlreadyCounting,
    /// The probe stopped; why, as far as known.
    Ended(String),
}

/// Dropping it stops the probe.
pub struct Source {
    pub events: Receiver<SourceEvent>,
    _keep: Option<Box<dyn Send>>,
}

pub fn start(mode: Mode) -> Source {
    match mode {
        Mode::Demo => Source { events: demo::start(), _keep: None },
        #[cfg(target_os = "linux")]
        Mode::Unprivileged => Source { events: unprivileged::start(), _keep: None },
        #[cfg(target_os = "linux")]
        Mode::Elevated => elevated(),
        #[cfg(windows)]
        Mode::Unprivileged => Source { events: windows::start_unprivileged(), _keep: None },
        #[cfg(windows)]
        Mode::Elevated => windows::start_elevated(),
        #[cfg(not(any(target_os = "linux", windows)))]
        _ => {
            let (sender, events) = std::sync::mpsc::channel();
            let _ = sender.send(SourceEvent::Ended("not available on this system yet".into()));
            Source { events, _keep: None }
        }
    }
}

#[cfg(target_os = "linux")]
fn elevated() -> Source {
    use std::io::{BufRead, BufReader, Read};
    use std::process::{Command, Stdio};

    let (sender, events) = std::sync::mpsc::channel();
    // Root cannot enter the folder an AppImage is mounted on: run the AppImage file itself.
    let program = crate::appimage::path().map(ToOwned::to_owned).or_else(|| std::env::current_exe().ok());
    let spawned = program.ok_or_else(|| std::io::Error::other("no program path")).and_then(|program| {
        // SAFETY: plain system call.
        let mut command = match unsafe { libc::geteuid() } {
            0 => Command::new(program),
            _ => {
                let mut pkexec = Command::new("pkexec");
                pkexec.arg("--disable-internal-agent").arg(program);
                pkexec
            }
        };
        command
            .arg(ARGUMENT)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
    });
    let mut child = match spawned {
        Ok(child) => child,
        Err(e) => {
            let event = match e.kind() {
                std::io::ErrorKind::NotFound => SourceEvent::NoPkexec,
                _ => SourceEvent::Ended(e.to_string()),
            };
            let _ = sender.send(event);
            return Source { events, _keep: None };
        }
    };
    let stdin = child.stdin.take();
    let stdout = child.stdout.take().expect("piped");
    let mut stderr = child.stderr.take().expect("piped");
    std::thread::spawn(move || {
        let mut failed = false;
        for line in BufReader::new(stdout).lines() {
            let Ok(line) = line else { break };
            let Ok(message) = serde_json::from_str::<ProbeMessage>(&line) else { continue };
            failed |= matches!(message, ProbeMessage::Failed(_));
            if sender.send(SourceEvent::Message(message)).is_err() {
                return;
            }
        }
        let mut errors = String::new();
        let _ = stderr.read_to_string(&mut errors);
        if let Some(event) = ending(failed, child.wait().ok().and_then(|s| s.code()), &errors) {
            let _ = sender.send(event);
        }
    });
    Source { events, _keep: stdin.map(|s| Box::new(s) as Box<dyn Send>) }
}

/// The `--probe` entry point, as root: one JSON line per second on stdout until stdin closes.
#[cfg(target_os = "linux")]
pub fn run_privileged() -> anyhow::Result<()> {
    use std::io::{Read, Write};
    use std::time::{Duration, SystemTime, UNIX_EPOCH};

    // SAFETY: plain system call; ends the probe if the window dies without closing the pipe.
    unsafe { libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGTERM) };
    std::thread::spawn(|| {
        let mut sink = [0u8; 64];
        while std::io::stdin().read(&mut sink).is_ok_and(|n| n > 0) {}
        std::process::exit(0);
    });
    let mut out = std::io::stdout().lock();
    let mut send = |message: &ProbeMessage| -> anyhow::Result<()> {
        writeln!(out, "{}", serde_json::to_string(message)?)?;
        Ok(out.flush()?)
    };
    let counter = match ebpf::Counter::load() {
        Ok(counter) => counter,
        Err(e) => {
            send(&ProbeMessage::Failed(format!("{e:#}")))?;
            std::process::exit(1);
        }
    };
    let mut collector = collect::Collector::new(counter)?;
    loop {
        let now = SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default();
        send(&ProbeMessage::Report(collector.tick(now.as_millis() as u64)))?;
        std::thread::sleep(Duration::from_millis(1_000 - u64::from(now.subsec_millis())));
    }
}

/// What the window hears once the probe's output ends.
#[cfg(target_os = "linux")]
fn ending(failed: bool, code: Option<i32>, errors: &str) -> Option<SourceEvent> {
    if failed {
        return None;
    }
    Some(match (code, errors.trim()) {
        // pkexec: 126 when the dialog was dismissed, 127 when not authorized or no dialog could open.
        (Some(127), text) if text.contains("authentication agent") => SourceEvent::Ended(text.to_owned()),
        (Some(126 | 127), _) => SourceEvent::Refused,
        (_, text) if !text.is_empty() => SourceEvent::Ended(text.to_owned()),
        (Some(code), _) => SourceEvent::Ended(format!("the probe stopped (code {code})")),
        (None, _) => SourceEvent::Ended("the probe was stopped".to_owned()),
    })
}

#[cfg(all(test, target_os = "linux"))]
mod tests {
    use super::*;

    #[test]
    fn a_failure_already_told_is_not_told_again() {
        assert!(ending(true, Some(1), "").is_none());
    }

    #[test]
    fn the_end_says_why_in_words() {
        assert!(matches!(ending(false, Some(126), ""), Some(SourceEvent::Refused)));
        let text = |event| match event {
            Some(SourceEvent::Ended(why)) => why,
            _ => panic!("not an ending"),
        };
        assert_eq!(text(ending(false, Some(3), " libbpf: no BTF \n")), "libbpf: no BTF");
        assert_eq!(text(ending(false, Some(3), "")), "the probe stopped (code 3)");
        assert_eq!(text(ending(false, None, "")), "the probe was stopped");
        let no_agent = "Error executing command as another user: No authentication agent found.\n";
        assert_eq!(text(ending(false, Some(127), no_agent)), no_agent.trim(), "no dialog was shown");
        let denied = "Error executing command as another user: Not authorized\n\nThis incident has been reported.\n";
        assert!(matches!(ending(false, Some(127), denied), Some(SourceEvent::Refused)));
    }
}
