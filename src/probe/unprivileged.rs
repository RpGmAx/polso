//! Without rights: the user's own processes, their listening ports, and the bytes of their TCP
//! connections from the kernel's own counters. UDP and other users' processes stay unknown.

use std::collections::{HashMap, HashSet};
use std::sync::mpsc::{Receiver, channel};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use super::sockets::{self, Socket};
use super::tcpdiag::{self, Deltas};
use super::{SourceEvent, procinfo};
use crate::model::proto::{FlowDelta, ProbeMessage, ProcessInfo, Proto, Report};

const EVERY: Duration = Duration::from_secs(1);
const LISTENING_EVERY: u64 = 5;

pub fn start() -> Receiver<SourceEvent> {
    let (sender, events) = channel();
    std::thread::spawn(move || {
        // SAFETY: plain system call.
        let euid = unsafe { libc::geteuid() };
        let mut deltas = Deltas::default();
        let mut owners: HashMap<u64, u32> = HashMap::new();
        // Processes of this user that are not dumpable hide their sockets: looking again would find nothing.
        let mut hidden: HashSet<u64> = HashSet::new();
        let mut described: HashMap<u32, u64> = HashMap::new();
        for tick in 0u64.. {
            let at_ms = SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default().as_millis() as u64;
            let mut report = Report { at_ms, ..Report::default() };
            let mut looked = false;
            // A failed look is skipped: the next one counts what it missed.
            if let Ok(mut counters) = tcpdiag::dump() {
                // Closed by its program, a socket loses its inode but stays listed until TIME_WAIT ends.
                counters.retain(|c| c.inode != 0 && ours(c.uid, euid));
                if counters.iter().any(|c| !owners.contains_key(&c.inode) && !hidden.contains(&c.inode)) {
                    owners = sockets::owners();
                    hidden = counters.iter().map(|c| c.inode).filter(|i| !owners.contains_key(i)).collect();
                    looked = true;
                }
                let (moved, gone) = deltas.update(&counters);
                for (c, delta) in counters.iter().zip(moved) {
                    let Some(&pid) = owners.get(&c.inode) else { continue };
                    report.flows.push(FlowDelta { id: c.cookie, pid, proto: Proto::Tcp, local: c.local, remote: c.remote, tx: delta.sent, rx: delta.received });
                }
                report.closed = gone;
            }
            if tick % LISTENING_EVERY == 0 {
                let table = sockets::table();
                if !looked && listener_unknown(&table, &owners, euid) {
                    owners = sockets::owners();
                }
                report.listening = Some(sockets::listening(&table, &owners));
            }
            let pids: HashSet<u32> = report.flows.iter().map(|f| f.pid).chain(report.listening.iter().flatten().map(|l| l.pid)).collect();
            for pid in pids {
                describe(pid, &mut described, procinfo::start_time, procinfo::read, &mut report.processes);
            }
            if sender.send(SourceEvent::Message(ProbeMessage::Report(report))).is_err() {
                return;
            }
            std::thread::sleep(EVERY);
        }
    });
    events
}

/// Only root may look into other users' processes: their sockets would be searched for in vain.
fn ours(uid: u32, euid: u32) -> bool {
    euid == 0 || uid == euid
}

fn listener_unknown(table: &[Socket], owners: &HashMap<u64, u32>, euid: u32) -> bool {
    table.iter().any(|s| sockets::is_listening(s) && ours(s.uid, euid) && !owners.contains_key(&s.inode))
}

/// Adds the process and its parents not told yet; a pid already told costs one read of its start time.
fn describe(
    pid: u32,
    described: &mut HashMap<u32, u64>,
    start_time: impl Fn(u32) -> Option<u64>,
    read: impl Fn(u32) -> Option<ProcessInfo>,
    out: &mut Vec<ProcessInfo>,
) {
    let mut next = Some(pid);
    while let Some(pid) = next.take() {
        if start_time(pid).is_none_or(|start| described.get(&pid) == Some(&start)) {
            break;
        }
        let Some(info) = read(pid) else { break };
        described.insert(info.pid, info.start_time);
        if info.ppid > 1 {
            next = Some(info.ppid);
        }
        out.push(info);
    }
}

#[cfg(test)]
mod tests {
    use std::cell::RefCell;
    use std::net::SocketAddr;

    use super::*;

    fn process(pid: u32, ppid: u32, start_time: u64) -> ProcessInfo {
        ProcessInfo { pid, ppid, start_time, ..Default::default() }
    }

    #[test]
    fn a_process_already_described_is_not_read_again() {
        let table = [process(30, 20, 300), process(20, 1, 200)];
        let reads = RefCell::new(Vec::new());
        let start_time = |pid| table.iter().find(|p| p.pid == pid).map(|p| p.start_time);
        let read = |pid| {
            reads.borrow_mut().push(pid);
            table.iter().find(|p| p.pid == pid).cloned()
        };
        let mut described = HashMap::new();
        let mut out = Vec::new();
        describe(30, &mut described, start_time, read, &mut out);
        assert_eq!(out.iter().map(|p| p.pid).collect::<Vec<_>>(), [30, 20], "the parents come along");
        reads.borrow_mut().clear();
        out.clear();
        describe(30, &mut described, start_time, read, &mut out);
        assert!(out.is_empty() && reads.borrow().is_empty(), "read {:?}", reads.borrow());
    }

    #[test]
    fn a_reused_pid_is_described_again() {
        let mut described = HashMap::from([(30, 300)]);
        let mut out = Vec::new();
        describe(30, &mut described, |_| Some(301), |pid| Some(process(pid, 1, 301)), &mut out);
        assert_eq!(out.len(), 1);
        assert_eq!(described[&30], 301);
    }

    #[test]
    fn only_listeners_of_this_user_call_for_a_new_look() {
        let at: SocketAddr = "127.0.0.1:80".parse().unwrap();
        let listener = |uid, inode| Socket { proto: Proto::Tcp, local: at, remote: "0.0.0.0:0".parse().unwrap(), state: 0x0A, uid, inode };
        let owners = HashMap::from([(1, 500)]);
        assert!(!listener_unknown(&[listener(1000, 1)], &owners, 1000));
        assert!(listener_unknown(&[listener(1000, 2)], &owners, 1000));
        assert!(!listener_unknown(&[listener(0, 2)], &owners, 1000), "another user's: never found");
        assert!(listener_unknown(&[listener(0, 2)], &owners, 0), "root finds every one");
        let connected = Socket { state: 0x01, remote: at, ..listener(1000, 2) };
        assert!(!listener_unknown(&[connected], &owners, 1000));
    }
}
