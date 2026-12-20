//! The system's socket tables (`/proc/net`), and which process holds each socket.

use std::collections::HashMap;
use std::fs;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

use crate::model::proto::{Listen, Proto};

const TCP_ESTABLISHED: u8 = 0x01;
const TCP_LISTEN: u8 = 0x0A;
const UDP_UNCONNECTED: u8 = 0x07;

#[derive(Clone, Debug, PartialEq)]
pub struct Socket {
    pub proto: Proto,
    pub local: SocketAddr,
    pub remote: SocketAddr,
    pub state: u8,
    pub uid: u32,
    pub inode: u64,
}

pub fn table() -> Vec<Socket> {
    [("tcp", Proto::Tcp), ("tcp6", Proto::Tcp), ("udp", Proto::Udp), ("udp6", Proto::Udp)]
        .iter()
        .flat_map(|(file, proto)| {
            let text = fs::read_to_string(format!("/proc/net/{file}")).unwrap_or_default();
            text.lines().skip(1).filter_map(|line| parse_line(line, *proto)).collect::<Vec<_>>()
        })
        .collect()
}

/// Socket inode → pid, for the processes this user may look into.
pub fn owners() -> HashMap<u64, u32> {
    let mut owners = HashMap::new();
    let Ok(processes) = fs::read_dir("/proc") else {
        return owners;
    };
    for process in processes.flatten() {
        let Some(pid) = process.file_name().to_str().and_then(|n| n.parse::<u32>().ok()) else {
            continue;
        };
        let Ok(fds) = fs::read_dir(process.path().join("fd")) else {
            continue;
        };
        for fd in fds.flatten() {
            let Ok(target) = fs::read_link(fd.path()) else {
                continue;
            };
            let target = target.to_string_lossy();
            if let Some(inode) = target.strip_prefix("socket:[").and_then(|t| t.strip_suffix(']')).and_then(|t| t.parse().ok()) {
                owners.entry(inode).or_insert(pid);
            }
        }
    }
    owners
}

pub fn listening(sockets: &[Socket], owners: &HashMap<u64, u32>) -> Vec<Listen> {
    let mut found: Vec<Listen> = sockets
        .iter()
        .filter(|s| is_listening(s))
        .filter_map(|s| Some(Listen { pid: *owners.get(&s.inode)?, proto: s.proto, port: s.local.port() }))
        .collect();
    found.sort_by_key(|l| (l.pid, l.port, l.proto == Proto::Udp));
    found.dedup();
    found
}

pub fn is_listening(s: &Socket) -> bool {
    match s.proto {
        Proto::Tcp => s.state == TCP_LISTEN,
        Proto::Udp => s.state == UDP_UNCONNECTED && s.remote.port() == 0,
    }
}

/// Established TCP connections, with the process holding each.
pub fn connections<'a>(sockets: &'a [Socket], owners: &HashMap<u64, u32>) -> Vec<(u32, &'a Socket)> {
    sockets
        .iter()
        .filter(|s| s.proto == Proto::Tcp && s.state == TCP_ESTABLISHED)
        .filter_map(|s| Some((*owners.get(&s.inode)?, s)))
        .collect()
}

fn parse_line(line: &str, proto: Proto) -> Option<Socket> {
    let fields: Vec<&str> = line.split_whitespace().collect();
    Some(Socket {
        proto,
        local: parse_address(fields.get(1)?)?,
        remote: parse_address(fields.get(2)?)?,
        state: u8::from_str_radix(fields.get(3)?, 16).ok()?,
        uid: fields.get(7)?.parse().ok()?,
        inode: fields.get(9)?.parse().ok()?,
    })
}

/// `0100007F:1F90` or 32 hex digits for IPv6: 32-bit words in the host's byte order.
fn parse_address(text: &str) -> Option<SocketAddr> {
    let (address, port) = text.split_once(':')?;
    let port = u16::from_str_radix(port, 16).ok()?;
    let words: Vec<u32> = (0..address.len() / 8)
        .map(|i| u32::from_str_radix(&address[i * 8..i * 8 + 8], 16).map(u32::from_be))
        .collect::<Result<_, _>>()
        .ok()?;
    let ip = match words.as_slice() {
        [v4] => IpAddr::V4(Ipv4Addr::from(v4.to_be_bytes())),
        [a, b, c, d] => {
            let mut bytes = [0u8; 16];
            for (i, word) in [a, b, c, d].iter().enumerate() {
                bytes[i * 4..i * 4 + 4].copy_from_slice(&word.to_be_bytes());
            }
            crate::model::proto::normalise(IpAddr::V6(Ipv6Addr::from(bytes)))
        }
        _ => return None,
    };
    Some(SocketAddr::new(ip, port))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_both_address_forms() {
        assert_eq!(parse_address("0100007F:1F90"), Some("127.0.0.1:8080".parse().unwrap()));
        assert_eq!(parse_address("00000000000000000000000001000000:0016"), Some("[::1]:22".parse().unwrap()));
        assert_eq!(parse_address("0000000000000000FFFF00000100007F:0050"), Some("127.0.0.1:80".parse().unwrap()));
        assert_eq!(parse_address("zz:1"), None);
    }

    #[test]
    fn reads_the_owner_of_a_socket() {
        let line = "   0: 0100007F:1F90 00000000:0000 0A 00000000:00000000 00:00000000 00000000  1000        0 34567 1 0000000000000000 100 0 0 10 0";
        let socket = parse_line(line, Proto::Tcp).unwrap();
        assert_eq!((socket.state, socket.uid, socket.inode), (TCP_LISTEN, 1000, 34567));
    }

    #[test]
    fn finds_a_listener_of_this_process() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let found = listening(&table(), &owners());
        assert!(found.contains(&Listen { pid: std::process::id(), proto: Proto::Tcp, port }));
    }
}
