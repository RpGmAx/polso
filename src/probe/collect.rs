//! Turns the kernel's counters into one `Report` per tick.

use std::collections::{HashMap, HashSet};
use std::hash::{Hash, Hasher};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use anyhow::Result;

use super::capture::{Capture, Found};
use super::ebpf::{Counter, Event, FlowEntry, FlowKey};
use super::{procinfo, sockets};
use crate::model::proto::{FlowDelta, Listen, NameSeen, NameSource, ProcessInfo, Proto, Report};

const LISTENING_EVERY: u64 = 5;
/// Packets whose socket is not known yet are tried again this many ticks.
const FOUND_KEPT: u8 = 3;
const PEER_IDLE_TICKS: u64 = 30;

#[derive(Default)]
struct Shared {
    closed: HashSet<u64>,
    /// Read from `/proc` as soon as the process used the network, before it can be gone.
    talkers: HashMap<u32, ProcessInfo>,
}

pub struct Collector {
    counter: Counter,
    capture: Result<Capture, String>,
    unmatched: Vec<(Found, u8)>,
    shared: Arc<Mutex<Shared>>,
    stop: Arc<AtomicBool>,
    /// Last counts of each entry, and the tick they last moved.
    previous: HashMap<FlowKey, (u64, u64, u64)>,
    peer_idle: u64,
    /// pid → start time of the process last described to the window.
    described: HashMap<u32, u64>,
    untracked: u64,
    listening: Option<Vec<Listen>>,
    ticks: u64,
}

impl Collector {
    pub fn new(mut counter: Counter) -> Result<Self> {
        let mut events = counter.take_events().ok_or_else(|| anyhow::anyhow!("events already taken"))?;
        let shared = Arc::new(Mutex::new(Shared::default()));
        let stop = Arc::new(AtomicBool::new(false));
        {
            let (shared, stop) = (Arc::clone(&shared), Arc::clone(&stop));
            std::thread::spawn(move || {
                while !stop.load(Ordering::Relaxed) {
                    for event in events.drain() {
                        match event {
                            Event::Closed(cookie) => {
                                shared.lock().unwrap().closed.insert(cookie);
                            }
                            Event::Talker { tgid, start_ns } => {
                                let info = procinfo::read(tgid)
                                    .filter(|p| p.start_time == procinfo::ticks(start_ns))
                                    .unwrap_or_else(|| ProcessInfo { pid: tgid, start_time: procinfo::ticks(start_ns), ..Default::default() });
                                shared.lock().unwrap().talkers.insert(tgid, info);
                            }
                        }
                    }
                    std::thread::sleep(Duration::from_millis(20));
                }
            });
        }
        // Without names the figures still hold: carry on.
        let capture = counter.capture().map_err(|e| format!("{e:#}"));
        Ok(Self {
            counter,
            capture,
            unmatched: Vec::new(),
            shared,
            stop,
            previous: HashMap::new(),
            peer_idle: PEER_IDLE_TICKS,
            described: HashMap::new(),
            untracked: 0,
            listening: None,
            ticks: 0,
        })
    }

    pub fn tick(&mut self, at_ms: u64) -> Report {
        // Closings first: a socket let go has no more bytes to come, so its last count is final.
        let (closed, talkers) = {
            let mut shared = self.shared.lock().unwrap();
            (std::mem::take(&mut shared.closed), std::mem::take(&mut shared.talkers))
        };
        let mut report = Report { at_ms, ..Report::default() };
        let snapshot = self.counter.snapshot().unwrap_or_default();
        let mut comms: HashMap<u32, String> = HashMap::new();
        for entry in &snapshot {
            let (tx0, rx0, moved0) = self.previous.get(&entry.key).copied().unwrap_or((0, 0, self.ticks));
            // A count lower than before is a new entry for the same key.
            let tx = if entry.tx >= tx0 { entry.tx - tx0 } else { entry.tx };
            let rx = if entry.rx >= rx0 { entry.rx - rx0 } else { entry.rx };
            let moved = if tx + rx > 0 { self.ticks } else { moved0 };
            self.previous.insert(entry.key, (entry.tx, entry.rx, moved));
            if tx + rx > 0 {
                report.flows.push(FlowDelta {
                    id: id(&entry.key),
                    pid: entry.tgid,
                    proto: if entry.proto == 6 { Proto::Tcp } else { Proto::Udp },
                    local: entry.local,
                    remote: entry.remote,
                    tx,
                    rx,
                });
                comms.entry(entry.tgid).or_insert_with(|| entry.comm.clone());
            }
            // An unconnected socket's peers would stay in the table until the socket closes.
            let idle_peer = entry.key.peer_port != 0 && self.ticks - moved >= self.peer_idle;
            if closed.contains(&entry.key.cookie) || idle_peer {
                report.closed.push(id(&entry.key));
                self.previous.remove(&entry.key);
                self.counter.forget(&entry.key);
            }
        }

        for info in talkers.into_values() {
            self.describe(info, &mut report.processes);
        }
        for (pid, comm) in comms {
            if !self.described.contains_key(&pid) {
                let info = procinfo::read(pid).unwrap_or_else(|| procinfo::from_comm(pid, &comm, 0));
                self.describe(info, &mut report.processes);
            }
        }
        // A process known only by the start time of its event: the kernel's short name.
        for info in &mut report.processes {
            if info.cmdline.is_empty()
                && let Some(entry) = snapshot.iter().find(|e| e.tgid == info.pid) {
                    info.cmdline.push(entry.comm.clone());
                }
        }

        report.names = self.names(&snapshot);

        let untracked = self.counter.untracked();
        report.untracked_bytes = untracked.saturating_sub(self.untracked);
        self.untracked = untracked;

        if self.ticks.is_multiple_of(LISTENING_EVERY) {
            let now = sockets::listening(&sockets::table(), &sockets::owners());
            if self.listening.as_ref() != Some(&now) {
                for pid in now.iter().map(|l| l.pid).collect::<HashSet<_>>() {
                    if !self.described.contains_key(&pid)
                        && let Some(info) = procinfo::read(pid) {
                            self.describe(info, &mut report.processes);
                        }
                }
                report.listening = Some(now.clone());
                self.listening = Some(now);
            }
        }
        self.ticks += 1;
        report
    }

    pub fn forget_idle_peers_after(&mut self, ticks: u64) {
        self.peer_idle = ticks;
    }

    /// Why server names cannot be read, if they cannot.
    pub fn names_problem(&self) -> Option<&str> {
        self.capture.as_ref().err().map(String::as_str)
    }

    /// Matches the packets read since the last tick to the sockets that sent or received them.
    fn names(&mut self, snapshot: &[FlowEntry]) -> Vec<NameSeen> {
        let mut found: Vec<(Found, u8)> = std::mem::take(&mut self.unmatched);
        if let Ok(capture) = &self.capture {
            found.extend(capture.drain().into_iter().map(|f| (f, 0)));
        }
        let mut by_port: HashMap<(u8, u16), Vec<&FlowEntry>> = HashMap::new();
        for entry in snapshot {
            by_port.entry((entry.proto, entry.local.port())).or_default().push(entry);
        }
        let mut names = Vec::new();
        for (item, age) in found {
            let matched = owner(&item, &by_port);
            match (&item, matched) {
                (Found::Dns { answers, .. }, Some(e)) => {
                    let pid = e.tgid;
                    names.extend(answers.iter().map(|(addr, name)| NameSeen { pid, addr: *addr, name: name.clone(), source: NameSource::Dns, flow: None }));
                }
                (Found::Tls { remote, name, .. }, Some(e)) => {
                    names.push(NameSeen { pid: e.tgid, addr: remote.ip(), name: name.clone(), source: NameSource::Tls, flow: Some(id(&e.key)) });
                }
                _ => {}
            }
            if matched.is_none() && age < FOUND_KEPT {
                self.unmatched.push((item, age + 1));
            }
        }
        names
    }

    /// Adds the process, and those of its parents the window has not been told about.
    fn describe(&mut self, info: ProcessInfo, out: &mut Vec<ProcessInfo>) {
        let mut next = Some(info);
        while let Some(info) = next.take() {
            if self.described.get(&info.pid) == Some(&info.start_time) && info.start_time != 0 {
                break;
            }
            self.described.insert(info.pid, info.start_time);
            if info.ppid > 1 && !self.described.contains_key(&info.ppid) {
                next = procinfo::read(info.ppid);
            }
            out.push(info);
        }
    }
}

/// The socket a name was read for: a DNS answer only names the socket that asked that server.
fn owner<'a>(item: &Found, by_port: &HashMap<(u8, u16), Vec<&'a FlowEntry>>) -> Option<&'a FlowEntry> {
    let (proto, local, remote) = match item {
        Found::Dns { local, server, tcp, .. } => (if *tcp { 6 } else { 17 }, local, server),
        Found::Tls { local, remote, .. } => (6, local, remote),
    };
    by_port.get(&(proto, local.port()))?.iter().copied().find(|e| e.remote == *remote)
}

impl Drop for Collector {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
    }
}

fn id(key: &FlowKey) -> u64 {
    let mut hasher = std::hash::DefaultHasher::new();
    key.hash(&mut hasher);
    hasher.finish()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::probe::ebpf::FlowKey;

    fn entry(cookie: u64, proto: u8, local: &str, remote: &str) -> FlowEntry {
        let mut key = FlowKey::default();
        key.cookie = cookie;
        FlowEntry { key, tgid: 1, proto, local: local.parse().unwrap(), remote: remote.parse().unwrap(), tx: 1, rx: 1, comm: String::new() }
    }

    #[test]
    fn a_dns_answer_names_only_the_socket_that_asked_that_server() {
        let flows = [entry(1, 6, "0.0.0.0:22", "203.0.113.9:51000"), entry(2, 17, "192.168.1.5:40000", "1.1.1.1:53")];
        let mut by_port: HashMap<(u8, u16), Vec<&FlowEntry>> = HashMap::new();
        for flow in &flows {
            by_port.entry((flow.proto, flow.local.port())).or_default().push(flow);
        }
        let dns = |local: &str, server: &str, tcp| Found::Dns { local: local.parse().unwrap(), server: server.parse().unwrap(), tcp, answers: vec![] };
        assert_eq!(owner(&dns("192.168.1.5:40000", "1.1.1.1:53", false), &by_port).map(|e| e.key.cookie), Some(2));
        assert!(owner(&dns("192.168.1.5:40000", "6.6.6.6:53", false), &by_port).is_none(), "another server");
        assert!(owner(&dns("192.168.1.5:22", "203.0.113.9:53", true), &by_port).is_none(), "a guessed port");
        assert!(owner(&dns("192.168.1.5:40000", "1.1.1.1:53", true), &by_port).is_none(), "another protocol");
    }
}
