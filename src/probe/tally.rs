//! Bytes per connection from send and receive events, as the Windows probe receives them.

use std::collections::{HashMap, HashSet};
use std::hash::{Hash, Hasher};
use std::net::SocketAddr;

use crate::model::proto::{FlowDelta, Proto, normalise};

/// A UDP peer quiet this many ticks is closed, so that peers of a busy socket do not pile up.
pub const PEER_IDLE_TICKS: u64 = 30;

#[derive(Clone, Debug, PartialEq)]
pub struct NetEvent {
    pub pid: u32,
    pub proto: Proto,
    pub sent: bool,
    pub size: u64,
    pub local: SocketAddr,
    pub remote: SocketAddr,
}

struct Entry {
    delta: FlowDelta,
    quiet: u64,
    closing: bool,
}

#[derive(Default)]
pub struct Tally {
    flows: HashMap<u64, Entry>,
}

pub fn plain(address: SocketAddr) -> SocketAddr {
    SocketAddr::new(normalise(address.ip()), address.port())
}

pub fn flow_id(pid: u32, proto: Proto, local: SocketAddr, remote: SocketAddr) -> u64 {
    let mut hasher = std::hash::DefaultHasher::new();
    (pid, proto as u8, plain(local), plain(remote)).hash(&mut hasher);
    hasher.finish()
}

impl Tally {
    pub fn add(&mut self, event: &NetEvent) {
        let (local, remote) = (plain(event.local), plain(event.remote));
        let id = flow_id(event.pid, event.proto, local, remote);
        let entry = self.flows.entry(id).or_insert_with(|| Entry {
            delta: FlowDelta { id, pid: event.pid, proto: event.proto, local, remote, tx: 0, rx: 0 },
            quiet: 0,
            closing: false,
        });
        if event.sent {
            entry.delta.tx += event.size;
        } else {
            entry.delta.rx += event.size;
        }
    }

    /// The process named by a disconnect event is not always the owner: the addresses are.
    pub fn disconnected(&mut self, local: SocketAddr, remote: SocketAddr) {
        let (local, remote) = (plain(local), plain(remote));
        for entry in self.flows.values_mut() {
            if entry.delta.proto == Proto::Tcp && entry.delta.local == local && entry.delta.remote == remote {
                entry.closing = true;
            }
        }
    }

    /// Closes the TCP flows no longer in `open`, the system's table: a connection reset or closed
    /// before the probe started sends no disconnect event.
    pub fn close_missing(&mut self, open: &[(SocketAddr, SocketAddr)]) {
        let open: HashSet<(SocketAddr, SocketAddr)> = open.iter().map(|&(l, r)| (plain(l), plain(r))).collect();
        for entry in self.flows.values_mut() {
            if entry.delta.proto == Proto::Tcp && !open.contains(&(entry.delta.local, entry.delta.remote)) {
                entry.closing = true;
            }
        }
    }

    /// What moved since the last call, and the flows closed since.
    pub fn take(&mut self) -> (Vec<FlowDelta>, Vec<u64>) {
        let mut moved = Vec::new();
        let mut closed = Vec::new();
        self.flows.retain(|id, entry| {
            if entry.delta.tx + entry.delta.rx > 0 {
                moved.push(entry.delta.clone());
                (entry.delta.tx, entry.delta.rx, entry.quiet) = (0, 0, 0);
            } else {
                entry.quiet += 1;
            }
            let idle_peer = entry.delta.proto == Proto::Udp && entry.quiet >= PEER_IDLE_TICKS;
            if entry.closing || idle_peer {
                closed.push(*id);
                return false;
            }
            true
        });
        (moved, closed)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::proto::Proto;

    fn event(sent: bool, size: u64, remote: &str) -> NetEvent {
        NetEvent { pid: 7, proto: Proto::Tcp, sent, size, local: "10.0.0.2:50000".parse().unwrap(), remote: remote.parse().unwrap() }
    }

    #[test]
    fn bytes_add_up_per_connection_and_process() {
        let mut tally = Tally::default();
        tally.add(&event(true, 100, "1.2.3.4:443"));
        tally.add(&event(true, 50, "1.2.3.4:443"));
        tally.add(&event(false, 9_000, "1.2.3.4:443"));
        let (flows, closed) = tally.take();
        assert_eq!(flows.len(), 1);
        assert_eq!((flows[0].pid, flows[0].tx, flows[0].rx, flows[0].remote.port()), (7, 150, 9_000, 443));
        assert!(closed.is_empty());
        assert!(tally.take().0.is_empty(), "nothing moved since");
    }

    #[test]
    fn a_disconnect_closes_the_flow() {
        let mut tally = Tally::default();
        let e = event(true, 10, "1.2.3.4:443");
        tally.add(&e);
        tally.disconnected(e.local, e.remote);
        let (flows, closed) = tally.take();
        assert_eq!((flows.len(), closed), (1, vec![flows[0].id]), "its last bytes, then closed");
        assert_eq!(tally.take(), (vec![], vec![]), "forgotten");
    }

    #[test]
    fn silent_udp_peers_are_closed_after_thirty_ticks() {
        let mut tally = Tally::default();
        tally.add(&NetEvent { proto: Proto::Udp, ..event(true, 10, "8.8.8.8:53") });
        let id = tally.take().0[0].id;
        for tick in 1..PEER_IDLE_TICKS {
            assert!(tally.take().1.is_empty(), "closed after {tick} quiet ticks");
        }
        assert_eq!(tally.take().1, vec![id]);
    }

    #[test]
    fn a_quiet_tcp_connection_stays_open() {
        let mut tally = Tally::default();
        tally.add(&event(true, 10, "1.2.3.4:443"));
        for _ in 0..=PEER_IDLE_TICKS {
            assert!(tally.take().1.is_empty());
        }
    }

    #[test]
    fn a_tcp_connection_gone_from_the_table_is_closed() {
        let mut tally = Tally::default();
        let e = event(true, 10, "1.2.3.4:443");
        tally.add(&e);
        tally.add(&NetEvent { proto: Proto::Udp, ..event(true, 10, "8.8.8.8:53") });
        let id = tally.take().0.into_iter().find(|f| f.proto == Proto::Tcp).unwrap().id;
        tally.close_missing(&[(e.local, "[::ffff:1.2.3.4]:443".parse().unwrap())]);
        assert!(tally.take().1.is_empty(), "still in the table");
        tally.close_missing(&[]);
        assert_eq!(tally.take().1, vec![id], "UDP has no table to be missing from");
    }

    #[test]
    fn mapped_addresses_make_one_flow() {
        let mut tally = Tally::default();
        tally.add(&event(true, 10, "1.2.3.4:443"));
        tally.add(&event(true, 10, "[::ffff:1.2.3.4]:443"));
        let (flows, _) = tally.take();
        assert_eq!((flows.len(), flows[0].tx), (1, 20));
        assert_eq!(flows[0].remote, "1.2.3.4:443".parse().unwrap());
    }
}
