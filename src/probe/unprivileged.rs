//! Without rights: the user's own processes, their listening ports, and the bytes of their TCP
//! connections from the kernel's own counters. UDP and other users' processes stay unknown.

use std::collections::{HashMap, HashSet};
use std::sync::mpsc::{Receiver, channel};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use super::tcpdiag::{self, Deltas};
use super::{SourceEvent, procinfo, sockets};
use crate::model::proto::{FlowDelta, ProbeMessage, Proto, Report};

const EVERY: Duration = Duration::from_secs(1);
const LISTENING_EVERY: u64 = 5;

pub fn start() -> Receiver<SourceEvent> {
    let (sender, events) = channel();
    std::thread::spawn(move || {
        let mut deltas = Deltas::default();
        let mut owners: HashMap<u64, u32> = HashMap::new();
        // Sockets of other users: looking for them again each second would find nothing.
        let mut foreign: HashSet<u64> = HashSet::new();
        let mut described: HashMap<u32, u64> = HashMap::new();
        for tick in 0u64.. {
            let at_ms = SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default().as_millis() as u64;
            let mut report = Report { at_ms, ..Report::default() };
            // A failed look is skipped: the next one counts what it missed.
            if let Ok(mut counters) = tcpdiag::dump() {
                // Closed by its program, a socket loses its inode but stays listed until TIME_WAIT ends.
                counters.retain(|c| c.inode != 0);
                if counters.iter().any(|c| !owners.contains_key(&c.inode) && !foreign.contains(&c.inode)) {
                    owners = sockets::owners();
                    foreign = counters.iter().map(|c| c.inode).filter(|i| !owners.contains_key(i)).collect();
                }
                let (moved, gone) = deltas.update(&counters);
                for (c, delta) in counters.iter().zip(moved) {
                    let Some(&pid) = owners.get(&c.inode) else { continue };
                    report.flows.push(FlowDelta { id: c.cookie, pid, proto: Proto::Tcp, local: c.local, remote: c.remote, tx: delta.sent, rx: delta.received });
                }
                report.closed = gone;
            }
            if tick % LISTENING_EVERY == 0 {
                report.listening = Some(sockets::listening(&sockets::table(), &sockets::owners()));
            }
            let pids: HashSet<u32> = report.flows.iter().map(|f| f.pid).chain(report.listening.iter().flatten().map(|l| l.pid)).collect();
            for pid in pids {
                let mut next = procinfo::read(pid);
                while let Some(info) = next.take() {
                    if described.get(&info.pid) == Some(&info.start_time) {
                        break;
                    }
                    described.insert(info.pid, info.start_time);
                    if info.ppid > 1 {
                        next = procinfo::read(info.ppid);
                    }
                    report.processes.push(info);
                }
            }
            if sender.send(SourceEvent::Message(ProbeMessage::Report(report))).is_err() {
                return;
            }
            std::thread::sleep(EVERY);
        }
    });
    events
}
