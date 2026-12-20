//! Server names: read from DNS answers and TLS openings, and the one to show for a connection.

use std::collections::HashMap;
use std::net::IpAddr;

use super::proto::{NameSeen, NameSource, normalise};

const MAX_ANSWERS: usize = 32;

/// The addresses in the `QueryResults` of a Windows DNS-Client event; CNAME entries are skipped.
pub fn dns_results(results: &str) -> Vec<IpAddr> {
    results.split(';').filter_map(|entry| entry.trim().parse().ok()).map(normalise).collect()
}

/// The addresses a DNS answer gives, each with the name that was asked for.
pub fn parse_dns(message: &[u8]) -> Vec<(IpAddr, String)> {
    dns(message).unwrap_or_default()
}

fn u16_at(bytes: &[u8], at: usize) -> Option<u16> {
    Some(u16::from_be_bytes([*bytes.get(at)?, *bytes.get(at + 1)?]))
}

/// All or nothing: a message cut short gives no answer at all.
fn dns(m: &[u8]) -> Option<Vec<(IpAddr, String)>> {
    let flags = u16_at(m, 2)?;
    // An answer (QR), without error (RCODE 0).
    if flags & 0x8000 == 0 || flags & 0x000F != 0 || u16_at(m, 4)? != 1 {
        return None;
    }
    let answers = u16_at(m, 6)?;
    let (asked, mut at) = read_name(m, 12)?;
    at += 4;
    let mut found = Vec::new();
    for _ in 0..answers {
        // Forged answers from the network must not grow the probe's memory.
        if found.len() == MAX_ANSWERS {
            break;
        }
        let (_, after) = read_name(m, at)?;
        let kind = u16_at(m, after)?;
        let length = usize::from(u16_at(m, after + 8)?);
        let data = m.get(after + 10..after + 10 + length)?;
        match (kind, data.len()) {
            (1, 4) => found.push((IpAddr::from(<[u8; 4]>::try_from(data).ok()?), asked.clone())),
            (28, 16) => found.push((normalise(IpAddr::from(<[u8; 16]>::try_from(data).ok()?)), asked.clone())),
            _ => {}
        }
        at = after + 10 + length;
    }
    Some(found)
}

/// A name at `at`, following compression pointers; returns it and where the record goes on.
fn read_name(m: &[u8], mut at: usize) -> Option<(String, usize)> {
    let mut name = String::new();
    let mut end = None;
    for _ in 0..128 {
        let length = *m.get(at)?;
        match length {
            0 => return Some((name.to_ascii_lowercase(), end.unwrap_or(at + 1))),
            l if l & 0xC0 == 0xC0 => {
                end.get_or_insert(at + 2);
                let target = usize::from(u16_at(m, at)? & 0x3FFF);
                if target >= at {
                    return None;
                }
                at = target;
            }
            l if l < 64 => {
                let label = m.get(at + 1..at + 1 + usize::from(l))?;
                if !name.is_empty() {
                    name.push('.');
                }
                name.push_str(std::str::from_utf8(label).ok()?);
                if name.len() > 255 {
                    return None;
                }
                at += 1 + usize::from(l);
            }
            _ => return None,
        }
    }
    None
}

/// The server name a TLS Client Hello asks for, if the segment holds it.
pub fn parse_client_hello(p: &[u8]) -> Option<String> {
    // Record: handshake (22), TLS 1.x; then the handshake: Client Hello (1).
    if *p.first()? != 0x16 || *p.get(1)? != 0x03 || *p.get(5)? != 0x01 {
        return None;
    }
    // Version and random, then session id, cipher suites, compression methods.
    let mut at = 9 + 2 + 32;
    at += 1 + usize::from(*p.get(at)?);
    at += 2 + usize::from(u16_at(p, at)?);
    at += 1 + usize::from(*p.get(at)?);
    let end = at + 2 + usize::from(u16_at(p, at)?);
    at += 2;
    while at + 4 <= end {
        let kind = u16_at(p, at)?;
        let length = usize::from(u16_at(p, at + 2)?);
        let data = p.get(at + 4..at + 4 + length)?;
        if kind == 0 {
            // List length, then entries of (type, length, name); type 0 is a host name.
            let mut entry = 2;
            while entry + 3 <= data.len() {
                let size = usize::from(u16_at(data, entry + 1)?);
                let name = data.get(entry + 3..entry + 3 + size)?;
                if data[entry] == 0 {
                    return std::str::from_utf8(name).ok().map(str::to_ascii_lowercase);
                }
                entry += 3 + size;
            }
            return None;
        }
        at += 4 + length;
    }
    None
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Shown {
    /// A name the program asked for: sure.
    Asked(String),
    /// From a reverse lookup: what the address says, not what the program wanted.
    Guessed(String),
    Address,
}

#[derive(Default)]
pub struct Book {
    by_program: HashMap<(String, IpAddr), String>,
    by_flow: HashMap<u64, String>,
    any: HashMap<IpAddr, String>,
    reverse: HashMap<IpAddr, String>,
    reverse_off: bool,
}

impl Book {
    pub fn learn(&mut self, seen: &NameSeen, program: &str) {
        let addr = normalise(seen.addr);
        match (seen.source, seen.flow) {
            (NameSource::Tls, Some(flow)) => {
                self.by_flow.insert(flow, seen.name.clone());
            }
            _ => {
                self.by_program.insert((program.to_owned(), addr), seen.name.clone());
                self.any.insert(addr, seen.name.clone());
            }
        }
    }

    pub fn set_reverse(&mut self, on: bool) {
        self.reverse_off = !on;
    }

    pub fn learn_reverse(&mut self, addr: IpAddr, name: String) {
        self.reverse.insert(normalise(addr), name);
    }

    pub fn name_for(&self, program: &str, flow: u64, addr: IpAddr) -> Shown {
        let addr = normalise(addr);
        let asked = self
            .by_program
            .get(&(program.to_owned(), addr))
            .or_else(|| self.by_flow.get(&flow))
            .or_else(|| self.any.get(&addr));
        let guessed = if self.reverse_off { None } else { self.reverse.get(&addr) };
        match (asked, guessed) {
            (Some(name), _) => Shown::Asked(name.clone()),
            (None, Some(name)) => Shown::Guessed(name.clone()),
            (None, None) => Shown::Address,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A DNS answer: `question`, then records of (name or pointer, type, data).
    fn answer(question: &str, records: &[(&[u8], u16, &[u8])]) -> Vec<u8> {
        let mut m = vec![0x12, 0x34, 0x81, 0x80, 0, 1];
        m.extend((records.len() as u16).to_be_bytes());
        m.extend([0, 0, 0, 0]);
        m.extend(labels(question));
        m.extend([0, 1, 0, 1]);
        for (name, kind, data) in records {
            m.extend(*name);
            m.extend(kind.to_be_bytes());
            m.extend([0, 1, 0, 0, 0, 60]);
            m.extend((data.len() as u16).to_be_bytes());
            m.extend(*data);
        }
        m
    }

    fn labels(name: &str) -> Vec<u8> {
        let mut out = Vec::new();
        for label in name.split('.') {
            out.push(label.len() as u8);
            out.extend(label.as_bytes());
        }
        out.push(0);
        out
    }

    /// Pointer to the question's name, at offset 12.
    const QUESTION: &[u8] = &[0xC0, 0x0C];

    #[test]
    fn a_and_aaaa_answers() {
        let v6: IpAddr = "2001:db8::1".parse().unwrap();
        let IpAddr::V6(v6_bytes) = v6 else { unreachable!() };
        let m = answer("Example.org", &[(QUESTION, 1, &[93, 184, 215, 14]), (QUESTION, 28, &v6_bytes.octets())]);
        assert_eq!(parse_dns(&m), vec![("93.184.215.14".parse().unwrap(), "example.org".into()), (v6, "example.org".into())]);
    }

    #[test]
    fn windows_dns_results_give_the_addresses() {
        let v4 = |s: &str| s.parse::<IpAddr>().unwrap();
        assert_eq!(dns_results("::ffff:162.159.140.220;::ffff:172.66.0.218;"), vec![v4("162.159.140.220"), v4("172.66.0.218")]);
        assert!(dns_results("").is_empty());
        assert_eq!(dns_results("type:  5 cdn.x.net;1.2.3.4;"), vec![v4("1.2.3.4")]);
        assert_eq!(dns_results("2606:4700::6810:84e5;"), vec![v4("2606:4700::6810:84e5")]);
    }

    #[test]
    fn a_long_answer_keeps_only_its_first_addresses() {
        let addresses: Vec<[u8; 4]> = (0..40u8).map(|i| [10, 0, 0, i]).collect();
        let records: Vec<(&[u8], u16, &[u8])> = addresses.iter().map(|a| (&[0xC0u8, 12][..], 1, &a[..])).collect();
        let found = parse_dns(&answer("x.io", &records));
        assert_eq!(found.len(), 32);
        assert_eq!(found[31].0, "10.0.0.31".parse::<IpAddr>().unwrap());
    }

    #[test]
    fn a_cname_chain_keeps_the_name_asked_for() {
        let cdn = labels("cdn.y.net");
        let mut m = answer("www.x.com", &[(QUESTION, 5, &cdn)]);
        // The A record is owned by the CNAME target, written in full.
        let a: (&[u8], u16, &[u8]) = (&cdn, 1, &[1, 2, 3, 4]);
        m[7] = 2;
        m.extend(a.0);
        m.extend(a.1.to_be_bytes());
        m.extend([0, 1, 0, 0, 0, 60, 0, 4]);
        m.extend(a.2);
        assert_eq!(parse_dns(&m), vec![("1.2.3.4".parse().unwrap(), "www.x.com".into())]);
    }

    #[test]
    fn questions_and_broken_messages_give_nothing() {
        let mut query = answer("example.org", &[]);
        query[2] = 0x01;
        assert!(parse_dns(&query).is_empty());
        let full = answer("example.org", &[(QUESTION, 1, &[1, 2, 3, 4])]);
        for cut in 0..full.len() {
            assert!(parse_dns(&full[..cut]).is_empty(), "cut at {cut}");
        }
        // A pointer to itself must not loop.
        let mut looping = full.clone();
        looping[12] = 0xC0;
        looping[13] = 0x0C;
        assert!(parse_dns(&looping).is_empty());
    }

    #[test]
    fn random_bytes_never_panic() {
        let mut seed = 0x2545_f491_4f6c_dd1d_u64;
        for _ in 0..10_000 {
            let len = (seed % 300) as usize;
            let bytes: Vec<u8> = (0..len)
                .map(|_| {
                    seed ^= seed << 13;
                    seed ^= seed >> 7;
                    seed ^= seed << 17;
                    seed as u8
                })
                .collect();
            let _ = parse_dns(&bytes);
            let _ = parse_client_hello(&bytes);
        }
    }

    /// A TLS record holding a Client Hello with these extensions.
    fn client_hello(extensions: &[(u16, Vec<u8>)]) -> Vec<u8> {
        let mut body = vec![0x03, 0x03];
        body.extend([7u8; 32]);
        body.push(0);
        body.extend([0, 2, 0x13, 0x01]);
        body.extend([1, 0]);
        let mut ext = Vec::new();
        for (kind, data) in extensions {
            ext.extend(kind.to_be_bytes());
            ext.extend((data.len() as u16).to_be_bytes());
            ext.extend(data);
        }
        body.extend((ext.len() as u16).to_be_bytes());
        body.extend(ext);
        let mut handshake = vec![0x01, 0, (body.len() >> 8) as u8, body.len() as u8];
        handshake.extend(body);
        let mut record = vec![0x16, 0x03, 0x01];
        record.extend((handshake.len() as u16).to_be_bytes());
        record.extend(handshake);
        record
    }

    fn server_name(name: &str) -> (u16, Vec<u8>) {
        let mut list = vec![0];
        list.extend((name.len() as u16).to_be_bytes());
        list.extend(name.as_bytes());
        let mut data = (list.len() as u16).to_be_bytes().to_vec();
        data.extend(list);
        (0, data)
    }

    #[test]
    fn the_name_of_a_client_hello() {
        let hello = client_hello(&[(10, vec![0, 2, 0, 29]), server_name("Api.Anthropic.com")]);
        assert_eq!(parse_client_hello(&hello).as_deref(), Some("api.anthropic.com"));
        assert_eq!(parse_client_hello(&client_hello(&[(10, vec![0, 2, 0, 29])])), None);
        // Only the first segment of a hello split in two: nothing, no panic.
        assert_eq!(parse_client_hello(&hello[..hello.len() - 8]), None);
    }

    fn seen(name: &str, addr: &str, source: NameSource, flow: Option<u64>) -> NameSeen {
        NameSeen { pid: 1, addr: addr.parse().unwrap(), name: name.into(), source, flow }
    }

    #[test]
    fn the_name_shown_follows_the_order_of_trust() {
        let ip: IpAddr = "1.2.3.4".parse().unwrap();
        let mut book = Book::default();
        assert_eq!(book.name_for("app:a", 7, ip), Shown::Address);
        book.learn_reverse(ip, "a1-2-3-4.deploy.cdn.net".into());
        assert_eq!(book.name_for("app:a", 7, ip), Shown::Guessed("a1-2-3-4.deploy.cdn.net".into()));
        book.learn(&seen("other.example", "1.2.3.4", NameSource::Dns, None), "app:b");
        assert_eq!(book.name_for("app:a", 7, ip), Shown::Asked("other.example".into()));
        book.learn(&seen("sni.example", "1.2.3.4", NameSource::Tls, Some(7)), "app:a");
        assert_eq!(book.name_for("app:a", 7, ip), Shown::Asked("sni.example".into()));
        assert_eq!(book.name_for("app:a", 8, ip), Shown::Asked("other.example".into()));
        book.learn(&seen("mine.example", "1.2.3.4", NameSource::Dns, None), "app:a");
        assert_eq!(book.name_for("app:a", 7, ip), Shown::Asked("mine.example".into()));
    }

    #[test]
    fn with_reverse_lookups_off_only_the_address_is_left() {
        let ip: IpAddr = "1.2.3.4".parse().unwrap();
        let mut book = Book::default();
        book.learn_reverse(ip, "host.example".into());
        book.set_reverse(false);
        assert_eq!(book.name_for("app:a", 1, ip), Shown::Address);
        book.set_reverse(true);
        assert_eq!(book.name_for("app:a", 1, ip), Shown::Guessed("host.example".into()));
    }

    #[test]
    fn mapped_addresses_are_the_same_server() {
        let mut book = Book::default();
        book.learn(&seen("x.example", "::ffff:1.2.3.4", NameSource::Dns, None), "app:a");
        assert_eq!(book.name_for("app:a", 1, "1.2.3.4".parse().unwrap()), Shown::Asked("x.example".into()));
    }
}
