//! Reads the packets the kernel filter keeps (DNS, TLS openings) and the names in them.

use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::os::fd::{AsFd, AsRawFd, FromRawFd, OwnedFd};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

use anyhow::{Result, bail};

use crate::model::names::{parse_client_hello, parse_dns};

#[derive(Clone, Debug, PartialEq)]
pub enum Found {
    /// A DNS answer from `server`, received on the socket at `local`.
    Dns { local: SocketAddr, server: SocketAddr, tcp: bool, answers: Vec<(IpAddr, String)> },
    /// A TLS opening sent from `local` to `remote`.
    Tls { local: SocketAddr, remote: SocketAddr, name: String },
}

pub struct Capture {
    found: Arc<Mutex<Vec<Found>>>,
    stop: Arc<AtomicBool>,
}

impl Capture {
    /// `attach` puts the kernel filter on the new socket.
    pub fn start(attach: impl FnOnce(&OwnedFd) -> Result<()>) -> Result<Self> {
        let protocol = (libc::ETH_P_ALL as u16).to_be() as i32;
        // SAFETY: plain system call; the descriptor is owned right after.
        let raw = unsafe { libc::socket(libc::AF_PACKET, libc::SOCK_DGRAM | libc::SOCK_CLOEXEC, protocol) };
        if raw < 0 {
            bail!("packet socket: {}", std::io::Error::last_os_error());
        }
        // SAFETY: a fresh descriptor nobody else owns.
        let socket = unsafe { OwnedFd::from_raw_fd(raw) };
        attach(&socket)?;
        let timeout = libc::timeval { tv_sec: 0, tv_usec: 200_000 };
        // SAFETY: valid descriptor and option value for the whole call.
        unsafe {
            libc::setsockopt(raw, libc::SOL_SOCKET, libc::SO_RCVTIMEO, (&raw const timeout).cast(), size_of::<libc::timeval>() as u32)
        };
        let found = Arc::new(Mutex::new(Vec::new()));
        let stop = Arc::new(AtomicBool::new(false));
        {
            let (found, stop) = (Arc::clone(&found), Arc::clone(&stop));
            std::thread::spawn(move || {
                let mut reader = Reader::default();
                let mut buffer = vec![0u8; 65_536];
                while !stop.load(Ordering::Relaxed) {
                    // SAFETY: zeroed sockaddr_ll is valid; buffer and address outlive the call.
                    let (length, outgoing) = unsafe {
                        let mut from: libc::sockaddr_ll = std::mem::zeroed();
                        let mut size = size_of::<libc::sockaddr_ll>() as u32;
                        let n = libc::recvfrom(
                            socket.as_fd().as_raw_fd(),
                            buffer.as_mut_ptr().cast(),
                            buffer.len(),
                            0,
                            (&raw mut from).cast(),
                            &mut size,
                        );
                        (n, from.sll_pkttype == libc::PACKET_OUTGOING)
                    };
                    if length <= 0 {
                        continue;
                    }
                    if let Some(item) = reader.read(&buffer[..length as usize], outgoing) {
                        let mut found = found.lock().unwrap();
                        // Between two ticks; forged packets beyond that are dropped.
                        if found.len() < FOUND_MAX {
                            found.push(item);
                        }
                    }
                }
            });
        }
        Ok(Self { found, stop })
    }

    pub fn drain(&self) -> Vec<Found> {
        std::mem::take(&mut *self.found.lock().unwrap())
    }
}

impl Drop for Capture {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
    }
}

const FOUND_MAX: usize = 1_024;

/// Openings that did not fit in one segment wait here for the next one.
const PENDING_MAX: usize = 256;
const OPENING_MAX: usize = 16_384;

#[derive(Default)]
pub struct Reader {
    pending: HashMap<(SocketAddr, SocketAddr), Vec<u8>>,
}

impl Reader {
    /// An IP packet; on loopback each one is seen twice, so answers count when received and
    /// openings when sent.
    pub fn read(&mut self, packet: &[u8], outgoing: bool) -> Option<Found> {
        let (proto, source, destination, l4) = match packet.first()? >> 4 {
            4 => {
                let header = usize::from(packet.first()? & 0x0F) * 4;
                let source: [u8; 4] = packet.get(12..16)?.try_into().ok()?;
                let destination: [u8; 4] = packet.get(16..20)?.try_into().ok()?;
                (*packet.get(9)?, IpAddr::from(source), IpAddr::from(destination), header)
            }
            6 => {
                let source: [u8; 16] = packet.get(8..24)?.try_into().ok()?;
                let destination: [u8; 16] = packet.get(24..40)?.try_into().ok()?;
                (*packet.get(6)?, IpAddr::from(source), IpAddr::from(destination), 40)
            }
            _ => return None,
        };
        let port = |at: usize| Some(u16::from_be_bytes([*packet.get(at)?, *packet.get(at + 1)?]));
        let (source, destination) = (
            SocketAddr::new(crate::model::proto::normalise(source), port(l4)?),
            SocketAddr::new(crate::model::proto::normalise(destination), port(l4 + 2)?),
        );
        let payload = match proto {
            17 => packet.get(l4 + 8..)?,
            6 => packet.get(l4 + usize::from(packet.get(l4 + 12)? >> 4) * 4..)?,
            _ => return None,
        };
        if source.port() == 53 {
            if outgoing {
                return None;
            }
            // Over TCP, a DNS message starts with its length.
            let message = if proto == 6 { payload.get(2..)? } else { payload };
            let answers = parse_dns(message);
            return (!answers.is_empty()).then_some(Found::Dns { local: destination, server: source, tcp: proto == 6, answers });
        }
        if proto != 6 || !outgoing || payload.is_empty() {
            return None;
        }
        let key = (source, destination);
        let opening = match self.pending.remove(&key) {
            Some(mut start) => {
                start.extend_from_slice(payload);
                start
            }
            None if payload.first() == Some(&0x16) => payload.to_vec(),
            None => return None,
        };
        if let Some(name) = parse_client_hello(&opening) {
            return Some(Found::Tls { local: source, remote: destination, name });
        }
        let record = 5 + usize::from(u16::from_be_bytes([*opening.get(3)?, *opening.get(4)?]));
        if opening.len() < record && opening.len() < OPENING_MAX {
            if self.pending.len() >= PENDING_MAX {
                self.pending.clear();
            }
            self.pending.insert(key, opening);
        }
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ipv4(proto: u8, source: [u8; 4], destination: [u8; 4], l4: &[u8]) -> Vec<u8> {
        let mut p = vec![0x45, 0, 0, 0, 0, 0, 0, 0, 64, proto, 0, 0];
        p.extend(source);
        p.extend(destination);
        p.extend(l4);
        p
    }

    #[test]
    fn a_dns_answer_over_udp_names_the_receiving_socket() {
        let mut udp = vec![0, 53, 0xC3, 0x50, 0, 0, 0, 0];
        udp.extend([0x12, 0x34, 0x81, 0x80, 0, 1, 0, 1, 0, 0, 0, 0, 1, b'x', 2, b'i', b'o', 0, 0, 1, 0, 1]);
        udp.extend([0xC0, 0x0C, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 1, 2, 3, 4]);
        let packet = ipv4(17, [127, 0, 0, 53], [127, 0, 0, 1], &udp);
        let expected = Found::Dns {
            local: "127.0.0.1:50000".parse().unwrap(),
            server: "127.0.0.53:53".parse().unwrap(),
            tcp: false,
            answers: vec![("1.2.3.4".parse().unwrap(), "x.io".into())],
        };
        assert_eq!(Reader::default().read(&packet, false), Some(expected));
        assert_eq!(Reader::default().read(&packet, true), None, "the loopback copy on its way out");
    }

    fn ipv6_tcp(payload: &[u8]) -> Vec<u8> {
        let mut p = vec![0x60, 0, 0, 0, 0, 0, 6, 64];
        p.extend([0x2a, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]);
        p.extend([0x26, 6, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2]);
        p.extend([0xEE, 0x48, 1, 0xBB, 0, 0, 0, 1, 0, 0, 0, 1, 0x50, 0x18, 0, 0, 0, 0, 0, 0]);
        p.extend(payload);
        p
    }

    #[test]
    fn an_opening_split_in_two_segments_is_put_back_together() {
        // curl with a post-quantum key share: the server name comes after 1 300 bytes.
        let hello = include_bytes!("../../tests/fixtures/client-hello-split.bin");
        let mut reader = Reader::default();
        assert_eq!(reader.read(&ipv6_tcp(&hello[..1348]), true), None);
        let expected = Found::Tls {
            local: "[2a01::1]:61000".parse().unwrap(),
            remote: "[2606::2]:443".parse().unwrap(),
            name: "example.org".into(),
        };
        assert_eq!(reader.read(&ipv6_tcp(&hello[1348..]), true), Some(expected));
        assert!(reader.pending.is_empty());
    }

    #[test]
    fn garbage_is_ignored() {
        let mut reader = Reader::default();
        assert_eq!(reader.read(&[], false), None);
        assert_eq!(reader.read(&[0x45, 0, 1], true), None);
        assert_eq!(reader.read(&ipv4(6, [1, 1, 1, 1], [2, 2, 2, 2], &[0, 80, 0, 81]), true), None);
    }
}
