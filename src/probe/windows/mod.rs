//! Windows: ETW events when running as administrator, the connection tables otherwise.

mod etw;
mod procs;
mod tables;

use std::collections::{BTreeSet, HashMap, HashSet};
use std::sync::mpsc::{Receiver, Sender, channel};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use ferrisetw::trace::UserTrace;
use windows_sys::Win32::Foundation::{CloseHandle, ERROR_ALREADY_EXISTS, GetLastError, HANDLE};
use windows_sys::Win32::System::Threading::CreateMutexW;

use super::tally::{flow_id, plain};
use super::{Source, SourceEvent};
use crate::model::proto::{FlowDelta, ProbeMessage, Proto, Report};

const MUTEX: &str = r"Global\PolsoProbe";
const LISTENING_EVERY: u64 = 5;
const TABLE_EVERY: u64 = 30;

/// Held while this process counts: one ETW session per machine.
struct Owned(HANDLE);

// SAFETY: a mutex handle may be closed from any thread.
unsafe impl Send for Owned {}

impl Drop for Owned {
    fn drop(&mut self) {
        // SAFETY: a handle this program opened and closes once.
        unsafe { CloseHandle(self.0) };
    }
}

/// Dropped with the source: the session stops, then the mutex is let go.
struct Running {
    _trace: UserTrace,
    _mutex: Owned,
}

#[derive(Default)]
struct Slot {
    running: Option<Running>,
    dropped: bool,
}

fn lock(slot: &Mutex<Slot>) -> std::sync::MutexGuard<'_, Slot> {
    slot.lock().unwrap_or_else(PoisonError::into_inner)
}

/// Kept by the source. The session starts on the probe's thread, so as not to hold up the window:
/// dropped before it has started, the source leaves that thread to stop it.
struct Keep(Arc<Mutex<Slot>>);

impl Drop for Keep {
    fn drop(&mut self) {
        let running = {
            let mut slot = lock(&self.0);
            slot.dropped = true;
            slot.running.take()
        };
        drop(running);
    }
}

fn now_ms() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default().as_millis() as u64
}

/// Sleeps to the next whole second, so that reports keep their pace.
fn next_second() {
    let into = SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default().subsec_millis();
    std::thread::sleep(Duration::from_millis(1_000 - u64::from(into)));
}

/// The mutex, then the session; if either cannot be had, the window is told why.
fn begin(seen: &Arc<Mutex<etw::Seen>>, sender: &Sender<SourceEvent>) -> Option<Running> {
    let name: Vec<u16> = MUTEX.encode_utf16().chain([0]).collect();
    // SAFETY: a null-terminated name; the handle is closed by `Owned`.
    let mutex = unsafe { CreateMutexW(std::ptr::null(), 0, name.as_ptr()) };
    // SAFETY: read right after the call it describes.
    let already = unsafe { GetLastError() } == ERROR_ALREADY_EXISTS;
    let failed = |why| {
        let _ = sender.send(SourceEvent::Message(ProbeMessage::Failed(why)));
    };
    if mutex.is_null() {
        failed(format!("could not create {MUTEX}: {}", std::io::Error::last_os_error()));
        return None;
    }
    let mutex = Owned(mutex);
    if already {
        // Closed before telling: a probe started next must not find the mutex still held by this one.
        drop(mutex);
        let _ = sender.send(SourceEvent::AlreadyCounting);
        return None;
    }
    match etw::start(seen) {
        Ok(trace) => Some(Running { _trace: trace, _mutex: mutex }),
        Err(why) => {
            failed(why);
            None
        }
    }
}

pub fn start_elevated() -> Source {
    let (sender, events) = channel();
    let slot = Arc::new(Mutex::new(Slot::default()));
    let keep = Keep(Arc::clone(&slot));
    std::thread::spawn(move || {
        let seen = Arc::new(Mutex::new(etw::Seen::default()));
        let Some(running) = begin(&seen, &sender) else { return };
        {
            let mut slot = lock(&slot);
            if slot.dropped {
                drop(slot);
                drop(running);
                return;
            }
            slot.running = Some(running);
        }
        let mut describer = procs::Describer::default();
        for tick in 1u64.. {
            next_second();
            if !etw::running() {
                let why = "Windows stopped the network event session".to_owned();
                let _ = sender.send(SourceEvent::Message(ProbeMessage::Failed(why)));
                return;
            }
            let open = (tick % TABLE_EVERY == 0).then(tables::connections);
            let (mut report, pending, known) = {
                let mut seen = etw::lock(&seen);
                if let Some(open) = &open {
                    let open: Vec<_> = open.iter().map(|&(_, local, remote)| (local, remote)).collect();
                    seen.tally.close_missing(&open);
                }
                let (flows, closed) = seen.tally.take();
                let names = std::mem::take(&mut seen.names);
                let report = Report { at_ms: now_ms(), flows, closed, names, ..Report::default() };
                (report, std::mem::take(&mut seen.pending), seen.known.clone())
            };
            if tick % LISTENING_EVERY == 1 {
                report.listening = Some(tables::listening());
            }
            // Programs that only listen send no event, and would stay nameless.
            let seen_now = report.flows.iter().map(|f| f.pid).chain(report.listening.iter().flatten().map(|l| l.pid));
            let mut todo: BTreeSet<u32> = pending.into_iter().collect();
            todo.extend(seen_now.filter(|pid| stale(&known, *pid)).collect::<Vec<_>>());
            for pid in todo {
                let started = etw::lock(&seen).launched.get(&pid).cloned();
                let info = describer.describe(pid, started.as_ref());
                etw::lock(&seen).known.insert(pid, info.as_ref().map_or(0, |i| i.start_time));
                report.processes.extend(info);
            }
            if sender.send(SourceEvent::Message(ProbeMessage::Report(report))).is_err() {
                return;
            }
        }
    });
    Source { events, _keep: Some(Box::new(keep)) }
}

/// Not described yet, or its pid now belongs to a newer process. A process gone keeps its description.
fn stale(known: &HashMap<u32, u64>, pid: u32) -> bool {
    match known.get(&pid) {
        None => true,
        Some(&start) => procs::start_time(pid).is_some_and(|now| now != start),
    }
}

pub fn start_unprivileged() -> Receiver<SourceEvent> {
    let (sender, events) = channel();
    std::thread::spawn(move || {
        let mut describer = procs::Describer::default();
        let mut known: HashMap<u32, u64> = HashMap::new();
        let mut open: HashSet<u64> = HashSet::new();
        for tick in 0u64.. {
            let mut report = Report { at_ms: now_ms(), ..Report::default() };
            let mut now_open = HashSet::new();
            for (pid, local, remote) in tables::connections() {
                let id = flow_id(pid, Proto::Tcp, local, remote);
                now_open.insert(id);
                report.flows.push(FlowDelta { id, pid, proto: Proto::Tcp, local: plain(local), remote: plain(remote), tx: 0, rx: 0 });
            }
            report.closed = open.difference(&now_open).copied().collect();
            open = now_open;
            if tick % LISTENING_EVERY == 0 {
                report.listening = Some(tables::listening());
            }
            let pids: HashSet<u32> = report.flows.iter().map(|f| f.pid).chain(report.listening.iter().flatten().map(|l| l.pid)).collect();
            for pid in pids {
                if !stale(&known, pid) {
                    continue;
                }
                let info = describer.describe(pid, None);
                known.insert(pid, info.as_ref().map_or(0, |i| i.start_time));
                report.processes.extend(info);
            }
            if sender.send(SourceEvent::Message(ProbeMessage::Report(report))).is_err() {
                return;
            }
            next_second();
        }
    });
    events
}
