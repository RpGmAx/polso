//! The ETW session: network events per process, and the names its DNS queries returned.

use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use ferrisetw::EventRecord;
use ferrisetw::parser::Parser;
use ferrisetw::provider::Provider;
use ferrisetw::schema_locator::SchemaLocator;
use ferrisetw::trace::{TraceProperties, UserTrace, stop_trace_by_name};
use windows_sys::Win32::Foundation::ERROR_WMI_INSTANCE_NOT_FOUND;
use windows_sys::Win32::System::Diagnostics::Etw::{CONTROLTRACE_HANDLE, ControlTraceW, EVENT_TRACE_CONTROL_QUERY, EVENT_TRACE_PROPERTIES};

pub use super::procs::Started;
use super::procs::SYSTEM;
use crate::model::names::dns_results;
use crate::model::proto::{NameSeen, NameSource, Proto};
use crate::probe::tally::{NetEvent, Tally};

const SESSION: &str = "Polso";
const KERNEL_NETWORK: &str = "7DD42A49-5329-4832-8DFD-43D979153A88";
const DNS_CLIENT: &str = "1C95126E-7EEA-49A9-A3FE-A378B03DDB4D";
const KERNEL_PROCESS: &str = "22FB2CD6-0E7B-422B-A0C7-2FAD1FD0E716";
const IPV4_IPV6: u64 = 0x10 | 0x20;
const PROCESSES: u64 = 0x10;
const DNS_QUERY_DONE: u16 = 3008;
const PROCESS_START: u16 = 1;

/// What the callbacks gathered since the last report. They only take note: describing a process
/// reads files and asks the domain, too slow for the thread that empties ETW's buffers.
#[derive(Default)]
pub struct Seen {
    pub tally: Tally,
    pub names: Vec<NameSeen>,
    /// The start time of each pid described, 0 while waiting or unknown.
    pub known: HashMap<u32, u64>,
    /// Pids seen for the first time, to describe.
    pub pending: Vec<u32>,
    /// What each process started since the session began was: enough to name it once it has ended.
    pub launched: HashMap<u32, Started>,
}

impl Seen {
    pub fn note(&mut self, pid: u32) {
        if let std::collections::hash_map::Entry::Vacant(entry) = self.known.entry(pid) {
            entry.insert(0);
            self.pending.push(pid);
        }
    }

    /// A new process on this pid: whatever was described for it is another program.
    pub fn started(&mut self, pid: u32, started: Started) {
        self.known.remove(&pid);
        self.launched.insert(pid, started);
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
    let processes = {
        let seen = Arc::clone(seen);
        Provider::by_guid(KERNEL_PROCESS)
            .any(PROCESSES)
            .add_callback(move |record: &EventRecord, locator: &SchemaLocator| process(&seen, record, locator))
            .build()
    };
    // One event per datagram: under QUIC at full speed, the default 32 KB buffers fill up.
    let room = TraceProperties { buffer_size: 128, min_buffer: 8, max_buffer: 64, flush_timer: Duration::from_secs(1), ..Default::default() };
    UserTrace::new()
        .named(SESSION.into())
        .set_trace_properties(room)
        .enable(network)
        .enable(dns)
        .enable(processes)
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
    seen.note(pid);
    seen.tally.add(&NetEvent { pid, proto, sent, size: u64::from(size), local, remote });
}

fn process(seen: &Mutex<Seen>, record: &EventRecord, locator: &SchemaLocator) {
    if record.event_id() != PROCESS_START {
        return;
    }
    let Ok(schema) = locator.event_schema(record) else { return };
    let parser = Parser::create(record, &schema);
    let (Ok(pid), Ok(ppid), Ok(image)) =
        (parser.try_parse::<u32>("ProcessID"), parser.try_parse::<u32>("ParentProcessID"), parser.try_parse::<String>("ImageName"))
    else {
        return;
    };
    lock(seen).started(pid, Started { exe: image.into(), ppid });
}

/// False once the session is gone, stopped by someone else.
pub fn running() -> bool {
    const NAME_ROOM: usize = 2 * 1_024;
    let size = size_of::<EVENT_TRACE_PROPERTIES>() + 2 * NAME_ROOM;
    let mut buffer = vec![0u64; size.div_ceil(8)];
    let properties = buffer.as_mut_ptr().cast::<EVENT_TRACE_PROPERTIES>();
    let name: Vec<u16> = SESSION.encode_utf16().chain([0]).collect();
    // SAFETY: the buffer holds the properties and room for both names after them.
    let status = unsafe {
        (*properties).Wnode.BufferSize = size as u32;
        (*properties).LoggerNameOffset = size_of::<EVENT_TRACE_PROPERTIES>() as u32;
        (*properties).LogFileNameOffset = (size_of::<EVENT_TRACE_PROPERTIES>() + NAME_ROOM) as u32;
        ControlTraceW(CONTROLTRACE_HANDLE { Value: 0 }, name.as_ptr(), properties, EVENT_TRACE_CONTROL_QUERY)
    };
    status != ERROR_WMI_INSTANCE_NOT_FOUND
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn events_only_queue_new_processes() {
        let mut seen = Seen::default();
        seen.note(7);
        seen.note(7);
        assert_eq!(seen.pending, vec![7], "described later, outside the callback");
    }

    #[test]
    fn a_pid_started_again_is_described_again() {
        let mut seen = Seen::default();
        seen.note(7);
        seen.pending.clear();
        seen.started(7, Started { exe: r"C:\tools\curl.exe".into(), ppid: 3 });
        seen.note(7);
        assert_eq!(seen.pending, vec![7]);
        assert_eq!(seen.launched[&7].exe, std::path::PathBuf::from(r"C:\tools\curl.exe"));
    }
}
