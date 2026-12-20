//! The kernel's own byte counters of every TCP connection (`ss -ti`), open to any user.

use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};

use crate::model::proto::normalise;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TcpCounters {
    pub cookie: u64,
    pub local: SocketAddr,
    pub remote: SocketAddr,
    pub uid: u32,
    pub inode: u64,
    /// Sent and acknowledged, so without retransmissions.
    pub sent: u64,
    pub received: u64,
}

/// Every TCP connection of the system, listening sockets left out.
pub fn dump() -> std::io::Result<Vec<TcpCounters>> {
    // SAFETY: plain system call; the descriptor is owned right after.
    let raw = unsafe { libc::socket(libc::AF_NETLINK, libc::SOCK_RAW | libc::SOCK_CLOEXEC, libc::NETLINK_SOCK_DIAG) };
    if raw < 0 {
        return Err(std::io::Error::last_os_error());
    }
    // SAFETY: a fresh descriptor nobody else owns.
    let socket = unsafe { OwnedFd::from_raw_fd(raw) };
    let mut all = Vec::new();
    for family in [libc::AF_INET, libc::AF_INET6] {
        send(&socket, request(family as u8))?;
        receive(&socket, &mut all)?;
    }
    Ok(all)
}

const SOCK_DIAG_BY_FAMILY: u16 = 20;
const INET_DIAG_INFO: u16 = 2;
const TCP_LISTEN: u32 = 10;
/// Offsets in `struct tcp_info`.
const BYTES_ACKED: usize = 120;
const BYTES_RECEIVED: usize = 128;

/// A netlink header, then `inet_diag_req_v2` asking for `tcp_info` of every state but listening.
fn request(family: u8) -> Vec<u8> {
    let mut m = Vec::with_capacity(72);
    m.extend(72u32.to_ne_bytes());
    m.extend(SOCK_DIAG_BY_FAMILY.to_ne_bytes());
    m.extend(((libc::NLM_F_REQUEST | libc::NLM_F_DUMP) as u16).to_ne_bytes());
    m.extend([0u8; 8]);
    m.extend([family, libc::IPPROTO_TCP as u8, 1 << (INET_DIAG_INFO - 1), 0]);
    m.extend((!(1u32 << TCP_LISTEN)).to_ne_bytes());
    m.extend([0u8; 48]);
    m
}

fn send(socket: &OwnedFd, message: Vec<u8>) -> std::io::Result<()> {
    // SAFETY: zeroed sockaddr_nl addresses the kernel; the buffer outlives the call.
    let sent = unsafe {
        let mut kernel: libc::sockaddr_nl = std::mem::zeroed();
        kernel.nl_family = libc::AF_NETLINK as u16;
        libc::sendto(
            socket.as_raw_fd(),
            message.as_ptr().cast(),
            message.len(),
            0,
            (&raw const kernel).cast(),
            size_of::<libc::sockaddr_nl>() as u32,
        )
    };
    if sent < 0 { Err(std::io::Error::last_os_error()) } else { Ok(()) }
}

fn receive(socket: &OwnedFd, into: &mut Vec<TcpCounters>) -> std::io::Result<()> {
    let mut buffer = vec![0u8; 64 * 1024];
    loop {
        // SAFETY: the buffer outlives the call.
        let length = unsafe { libc::recv(socket.as_raw_fd(), buffer.as_mut_ptr().cast(), buffer.len(), 0) };
        if length < 0 {
            return Err(std::io::Error::last_os_error());
        }
        if read_messages(&buffer[..length as usize], into)? {
            return Ok(());
        }
    }
}

fn u16_ne(b: &[u8], at: usize) -> Option<u16> {
    Some(u16::from_ne_bytes(b.get(at..at + 2)?.try_into().ok()?))
}

fn u32_ne(b: &[u8], at: usize) -> Option<u32> {
    Some(u32::from_ne_bytes(b.get(at..at + 4)?.try_into().ok()?))
}

fn u64_ne(b: &[u8], at: usize) -> Option<u64> {
    Some(u64::from_ne_bytes(b.get(at..at + 8)?.try_into().ok()?))
}

/// Returns whether the dump is over.
fn read_messages(mut b: &[u8], into: &mut Vec<TcpCounters>) -> std::io::Result<bool> {
    while b.len() >= 16 {
        let length = u32_ne(b, 0).unwrap_or(0) as usize;
        if length < 16 || length > b.len() {
            return Ok(true);
        }
        match u16_ne(b, 4).unwrap_or(0) as i32 {
            libc::NLMSG_DONE => return Ok(true),
            libc::NLMSG_ERROR => {
                let code = u32_ne(b, 16).unwrap_or(0) as i32;
                return if code == 0 { Ok(true) } else { Err(std::io::Error::from_raw_os_error(-code)) };
            }
            _ => into.extend(read_socket(&b[16..length])),
        }
        b = b.get(((length + 3) & !3).min(b.len())..).unwrap_or(&[]);
        if b.is_empty() {
            break;
        }
    }
    Ok(false)
}

/// `inet_diag_msg`, then attributes.
fn read_socket(m: &[u8]) -> Option<TcpCounters> {
    let family = *m.first()?;
    let port = |at: usize| Some(u16::from_be_bytes(m.get(at..at + 2)?.try_into().ok()?));
    let address = |at: usize| -> Option<IpAddr> {
        match family as i32 {
            libc::AF_INET => Some(IpAddr::from(<[u8; 4]>::try_from(m.get(at..at + 4)?).ok()?)),
            _ => Some(IpAddr::from(<[u8; 16]>::try_from(m.get(at..at + 16)?).ok()?)),
        }
    };
    let local = SocketAddr::new(normalise(address(8)?), port(4)?);
    let remote = SocketAddr::new(normalise(address(24)?), port(6)?);
    let cookie = u64::from(u32_ne(m, 44)?) | u64::from(u32_ne(m, 48)?) << 32;
    let uid = u32_ne(m, 64)?;
    let inode = u64::from(u32_ne(m, 68)?);
    let mut counters = TcpCounters { cookie, local, remote, uid, inode, sent: 0, received: 0 };
    let mut at = 72;
    while let (Some(length), Some(kind)) = (u16_ne(m, at), u16_ne(m, at + 2)) {
        let length = usize::from(length);
        if length < 4 {
            break;
        }
        if kind == INET_DIAG_INFO {
            let info = m.get(at + 4..at + length)?;
            // The SYN counts as one acknowledged byte.
            counters.sent = u64_ne(info, BYTES_ACKED).unwrap_or(0).saturating_sub(1);
            counters.received = u64_ne(info, BYTES_RECEIVED).unwrap_or(0);
        }
        at += (length + 3) & !3;
    }
    Some(counters)
}

/// What each connection sent and received since the last look.
#[derive(Default)]
pub struct Deltas {
    /// Last counts, and whether the last look missed the connection.
    last: HashMap<u64, (u64, u64, bool)>,
    started: bool,
}

pub struct Delta {
    pub cookie: u64,
    pub sent: u64,
    pub received: u64,
}

impl Deltas {
    /// Returns one delta per entry of `now`, in order, and the cookies of the connections gone since.
    pub fn update(&mut self, now: &[TcpCounters]) -> (Vec<Delta>, Vec<u64>) {
        let mut seen: HashMap<u64, (u64, u64, bool)> = HashMap::with_capacity(now.len());
        let mut deltas = Vec::with_capacity(now.len());
        for c in now {
            let (sent, received) = match (seen.contains_key(&c.cookie), self.last.get(&c.cookie), self.started) {
                (true, _, _) | (false, None, false) => (0, 0),
                (false, Some(&(sent, received, _)), _) => (c.sent.saturating_sub(sent), c.received.saturating_sub(received)),
                (false, None, true) => (c.sent, c.received),
            };
            deltas.push(Delta { cookie: c.cookie, sent, received });
            seen.entry(c.cookie).or_insert((c.sent, c.received, false));
        }
        // A dump can skip a socket while the kernel's table changes: gone only once missed twice.
        let mut gone = Vec::new();
        for (&cookie, &(sent, received, missed)) in &self.last {
            if seen.contains_key(&cookie) {
                continue;
            }
            if missed {
                gone.push(cookie);
            } else {
                seen.insert(cookie, (sent, received, true));
            }
        }
        self.last = seen;
        self.started = true;
        (deltas, gone)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn counters(cookie: u64, sent: u64, received: u64) -> TcpCounters {
        let at = "127.0.0.1:1".parse().unwrap();
        TcpCounters { cookie, local: at, remote: at, uid: 1000, inode: 1, sent, received }
    }

    #[test]
    fn reads_the_owner_and_inode_of_a_socket() {
        let mut m = vec![0u8; 72];
        m[0] = libc::AF_INET as u8;
        m[64..68].copy_from_slice(&1234u32.to_ne_bytes());
        m[68..72].copy_from_slice(&5678u32.to_ne_bytes());
        let c = read_socket(&m).unwrap();
        assert_eq!((c.uid, c.inode), (1234, 5678));
    }

    #[test]
    fn deltas_start_from_the_first_look() {
        let mut deltas = Deltas::default();
        let (first, gone) = deltas.update(&[counters(1, 5_000, 9_000)]);
        assert_eq!((first[0].sent, first[0].received, gone.len()), (0, 0, 0), "what came before is not a rate");
        let (next, _) = deltas.update(&[counters(1, 5_100, 9_300), counters(2, 40, 70)]);
        let of = |cookie| next.iter().find(|d| d.cookie == cookie).map(|d| (d.sent, d.received));
        assert_eq!(of(1), Some((100, 300)));
        assert_eq!(of(2), Some((40, 70)), "opened since the last look: all of it is new");
        deltas.update(&[counters(2, 40, 70)]);
        let (_, gone) = deltas.update(&[counters(2, 40, 70)]);
        assert_eq!(gone, vec![1]);
    }

    #[test]
    fn a_socket_missing_from_one_look_is_not_counted_twice() {
        let mut deltas = Deltas::default();
        deltas.update(&[counters(1, 5_000, 9_000)]);
        let (_, gone) = deltas.update(&[]);
        assert!(gone.is_empty(), "a dump can skip a socket while the kernel's table changes");
        let (back, _) = deltas.update(&[counters(1, 5_100, 9_300)]);
        assert_eq!((back[0].sent, back[0].received), (100, 300));
    }

    #[test]
    fn a_socket_listed_twice_in_one_look_counts_once() {
        let mut deltas = Deltas::default();
        deltas.update(&[counters(1, 0, 0)]);
        let (moved, _) = deltas.update(&[counters(1, 100, 0), counters(1, 100, 0)]);
        assert_eq!(moved.len(), 2, "one delta per entry, in order");
        assert_eq!(moved.iter().map(|d| d.sent).sum::<u64>(), 100);
    }
    use std::io::{Read, Write};
    use std::net::{TcpListener, TcpStream};

    #[test]
    fn counts_both_ends_of_a_connection() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let mut client = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        let (mut server, _) = listener.accept().unwrap();
        client.write_all(&[7u8; 123_456]).unwrap();
        let mut got = vec![0u8; 123_456];
        server.read_exact(&mut got).unwrap();
        std::thread::sleep(std::time::Duration::from_millis(50));
        let all = dump().unwrap();
        let end = |local: SocketAddr| all.iter().find(|c| c.local == local).cloned().expect("listed");
        let (sending, receiving) = (end(client.local_addr().unwrap()), end(server.local_addr().unwrap()));
        assert_eq!((sending.sent, sending.received), (123_456, 0));
        assert_eq!((receiving.sent, receiving.received), (0, 123_456));
        assert_eq!(sending.remote, server.local_addr().unwrap());
        assert_ne!(sending.cookie, receiving.cookie);
        assert!(sending.inode > 0);
        // SAFETY: plain system call.
        assert_eq!(sending.uid, unsafe { libc::geteuid() });
    }

    #[test]
    fn ipv6_connections_are_listed() {
        let Ok(listener) = TcpListener::bind("[::1]:0") else { return };
        let client = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        let _server = listener.accept().unwrap();
        assert!(dump().unwrap().iter().any(|c| c.local == client.local_addr().unwrap()));
    }
}
