//! The ETW session: network events per process, and the names its DNS queries returned.

use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, Mutex, PoisonError};

use ferrisetw::EventRecord;
use ferrisetw::parser::Parser;
use ferrisetw::provider::Provider;
use ferrisetw::schema_locator::SchemaLocator;
use ferrisetw::trace::{UserTrace, stop_trace_by_name};

use super::procs::{Describer, SYSTEM};
use crate::model::names::dns_results;
use crate::model::proto::{NameSeen, NameSource, ProcessInfo, Proto};
use crate::probe::tally::{NetEvent, Tally};

const SESSION: &str = "Polso";
const KERNEL_NETWORK: &str = "7DD42A49-5329-4832-8DFD-43D979153A88";
const DNS_CLIENT: &str = "1C95126E-7EEA-49A9-A3FE-A378B03DDB4D";
const IPV4_IPV6: u64 = 0x10 | 0x20;
const DNS_QUERY_DONE: u16 = 3008;

/// What the callbacks gathered since the last report.
#[derive(Default)]
pub struct Seen {
    pub tally: Tally,
    pub processes: Vec<ProcessInfo>,
    pub names: Vec<NameSeen>,
    /// The start time of each pid described, so that each is described once.
    pub known: HashMap<u32, u64>,
    pub describer: Describer,
}

impl Seen {
    pub fn describe(&mut self, pid: u32) {
        if let Some(info) = self.describer.describe(pid) {
            self.known.insert(pid, info.start_time);
            self.processes.push(info);
        } else {
            self.known.insert(pid, 0);
        }
    }
}

pub fn lock(seen: &Mutex<Seen>) -> std::sync::MutexGuard<'_, Seen> {
    seen.lock().unwrap_or_else(PoisonError::into_inner)
}

/// Stops a session left by a Polso that did not end cleanly, then starts this one.
pub fn start(seen: &Arc<Mutex<Seen>>) -> Result<UserTrace, String> {
    let _ = stop_trace_by_name(SESSION);
    let network = {
        let seen = Arc::clone(seen);
        Provider::by_guid(KERNEL_NETWORK)
            .any(IPV4_IPV6)
            .add_callback(move |record: &EventRecord, locator: &SchemaLocator| network(&seen, record, locator))
            .build()
    };
    let dns = {
        let seen = Arc::clone(seen);
        Provider::by_guid(DNS_CLIENT)
            .add_callback(move |record: &EventRecord, locator: &SchemaLocator| dns(&seen, record, locator))
            .build()
    };
    UserTrace::new()
        .named(SESSION.into())
        .enable(network)
        .enable(dns)
        .start_and_process()
        .map_err(|e| format!("could not start the ETW session ({e:?})"))
}

fn network(seen: &Mutex<Seen>, record: &EventRecord, locator: &SchemaLocator) {
    // send, receive, disconnect: TCP over IPv4 then IPv6, UDP over IPv4 then IPv6.
    let (sent, proto) = match record.event_id() {
        10 | 26 => (Some(true), Proto::Tcp),
        11 | 27 => (Some(false), Proto::Tcp),
        13 | 29 => (None, Proto::Tcp),
        42 | 58 => (Some(true), Proto::Udp),
        43 | 59 => (Some(false), Proto::Udp),
        _ => return,
    };
    let Ok(schema) = locator.event_schema(record) else { return };
    let parser = Parser::create(record, &schema);
    let address = |ip: &str, port: &str| -> Option<SocketAddr> {
        let ip = parser.try_parse::<IpAddr>(ip).ok()?;
        // Ports come in network order.
        Some(SocketAddr::new(ip, u16::from_be(parser.try_parse::<u16>(port).ok()?)))
    };
    let (Some(local), Some(remote)) = (address("saddr", "sport"), address("daddr", "dport")) else { return };
    let mut seen = lock(seen);
    let Some(sent) = sent else {
        seen.tally.disconnected(local, remote);
        return;
    };
    let (Ok(pid), Ok(size)) = (parser.try_parse::<u32>("PID"), parser.try_parse::<u32>("size")) else { return };
    let pid = if pid == 0 { SYSTEM } else { pid };
    // Described now: a process that exits at once would be gone by the next report.
    if !seen.known.contains_key(&pid) {
        seen.describe(pid);
    }
    seen.tally.add(&NetEvent { pid, proto, sent, size: u64::from(size), local, remote });
}

fn dns(seen: &Mutex<Seen>, record: &EventRecord, locator: &SchemaLocator) {
    if record.event_id() != DNS_QUERY_DONE {
        return;
    }
    let Ok(schema) = locator.event_schema(record) else { return };
    let parser = Parser::create(record, &schema);
    let (Ok(name), Ok(results)) = (parser.try_parse::<String>("QueryName"), parser.try_parse::<String>("QueryResults")) else { return };
    let pid = record.process_id();
    let found: Vec<NameSeen> = dns_results(&results)
        .into_iter()
        .map(|addr| NameSeen { pid, addr, name: name.clone(), source: NameSource::Dns, flow: None })
        .collect();
    lock(seen).names.extend(found);
}
