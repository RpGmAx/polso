use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

use anyhow::{Context, Result, anyhow};
use aya::maps::{Array, HashMap, MapData, RingBuf};
use aya::programs::{BtfTracePoint, FEntry, FExit, SocketFilter};
use aya::{Btf, Ebpf, EbpfLoader, Pod, include_bytes_aligned};

const OBJECT: &[u8] = include_bytes_aligned!(concat!(env!("OUT_DIR"), "/polso.bpf.o"));

enum Hook {
    Entry,
    Exit,
    Trace,
}

/// Program name in `ebpf/polso.bpf.c`, and what of the kernel it watches.
const HOOKS: &[(&str, &str, Hook)] = &[
    ("sock_send_length", "sock_send_length", Hook::Trace),
    ("sock_recv_length", "sock_recv_length", Hook::Trace),
    ("udp_sendmsg_entry", "udp_sendmsg", Hook::Entry),
    ("udpv6_sendmsg_entry", "udpv6_sendmsg", Hook::Entry),
    ("udp_recvmsg_exit", "udp_recvmsg", Hook::Exit),
    ("udpv6_recvmsg_exit", "udpv6_recvmsg", Hook::Exit),
    ("inet_release_entry", "inet_release", Hook::Entry),
    ("inet6_release_entry", "inet6_release", Hook::Entry),
];

pub const FLOWS_CAPACITY: u32 = 65_536;

const AF_INET: u16 = 2;

#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct FlowKey {
    pub cookie: u64,
    pub peer: [u8; 16],
    pub peer_port: u16,
    pad: [u16; 3],
}

#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct FlowValue {
    pub tx: u64,
    pub rx: u64,
    pub tgid: u32,
    pub family: u16,
    pub proto: u8,
    pad: u8,
    pub local: [u8; 16],
    pub remote: [u8; 16],
    pub local_port: u16,
    pub remote_port: u16,
    pad2: u32,
    pub comm: [u8; 16],
}

#[repr(C)]
#[derive(Clone, Copy, Debug)]
struct RawEvent {
    kind: u32,
    tgid: u32,
    value: u64,
}

// SAFETY: plain C structs, every bit pattern is valid.
unsafe impl Pod for FlowKey {}
unsafe impl Pod for FlowValue {}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Event {
    /// The program let go of this socket (cookie).
    Closed(u64),
    /// A process used the network for the first time (pid, start in ns since boot).
    Talker { tgid: u32, start_ns: u64 },
}

pub struct Events(RingBuf<MapData>);

impl Events {
    pub fn drain(&mut self) -> Vec<Event> {
        let mut events = Vec::new();
        while let Some(item) = self.0.next() {
            if item.len() < std::mem::size_of::<RawEvent>() {
                continue;
            }
            // SAFETY: the kernel wrote a struct event, checked long enough above.
            let raw: RawEvent = unsafe { std::ptr::read_unaligned(item.as_ptr().cast()) };
            match raw.kind {
                1 => events.push(Event::Closed(raw.value)),
                2 => events.push(Event::Talker { tgid: raw.tgid, start_ns: raw.value }),
                _ => {}
            }
        }
        events
    }
}

/// One socket (or, for an unconnected UDP socket, one socket and one peer) as last counted.
#[derive(Clone, Debug)]
pub struct FlowEntry {
    pub key: FlowKey,
    pub tgid: u32,
    pub proto: u8,
    pub local: SocketAddr,
    pub remote: SocketAddr,
    pub tx: u64,
    pub rx: u64,
    pub comm: String,
}

impl From<(FlowKey, FlowValue)> for FlowEntry {
    fn from((key, value): (FlowKey, FlowValue)) -> Self {
        let comm = value.comm.split(|b| *b == 0).next().unwrap_or_default();
        Self {
            key,
            tgid: value.tgid,
            proto: value.proto,
            local: SocketAddr::new(address(value.family, value.local), value.local_port),
            remote: SocketAddr::new(address(value.family, value.remote), value.remote_port),
            tx: value.tx,
            rx: value.rx,
            comm: String::from_utf8_lossy(comm).into_owned(),
        }
    }
}

/// Dual-stack sockets carry IPv4 peers as `::ffff:a.b.c.d`: they are IPv4 for the person.
fn address(family: u16, bytes: [u8; 16]) -> IpAddr {
    if family == AF_INET {
        return IpAddr::V4(Ipv4Addr::new(bytes[0], bytes[1], bytes[2], bytes[3]));
    }
    let v6 = Ipv6Addr::from(bytes);
    match v6.to_ipv4_mapped() {
        Some(v4) => IpAddr::V4(v4),
        None => IpAddr::V6(v6),
    }
}

pub struct Counter {
    // Owns the attached programs: dropping it detaches them.
    ebpf: Ebpf,
    flows: HashMap<MapData, FlowKey, FlowValue>,
    untracked: Array<MapData, u64>,
    events: Option<Events>,
}

impl Counter {
    pub fn load() -> Result<Self> {
        Self::load_with(FLOWS_CAPACITY)
    }

    /// `capacity`: how many flows the kernel keeps at once; smaller only in tests.
    pub fn load_with(capacity: u32) -> Result<Self> {
        raise_memlock();
        let mut ebpf = EbpfLoader::new()
            .map_max_entries("FLOWS", capacity)
            .load(OBJECT)
            .context("loading the kernel programs")?;
        let btf = Btf::from_sys_fs().context("this kernel describes no types (BTF)")?;
        for (name, target, hook) in HOOKS {
            let program = ebpf
                .program_mut(name)
                .ok_or_else(|| anyhow!("program {name} missing"))?;
            let attached = match hook {
                Hook::Entry => {
                    let program: &mut FEntry = program.try_into()?;
                    program.load(target, &btf).and_then(|()| program.attach().map(drop))
                }
                Hook::Exit => {
                    let program: &mut FExit = program.try_into()?;
                    program.load(target, &btf).and_then(|()| program.attach().map(drop))
                }
                Hook::Trace => {
                    let program: &mut BtfTracePoint = program.try_into()?;
                    program.load(target, &btf).and_then(|()| program.attach().map(drop))
                }
            };
            attached.with_context(|| format!("watching {target} (Linux 6.4 or later is needed)"))?;
        }
        let mut map = |name: &str| ebpf.take_map(name).ok_or_else(|| anyhow!("map {name} missing"));
        let flows = HashMap::try_from(map("FLOWS")?)?;
        let untracked = Array::try_from(map("UNTRACKED")?)?;
        let events = Some(Events(RingBuf::try_from(map("EVENTS")?)?));
        Ok(Self { ebpf, flows, untracked, events })
    }

    /// The closing and new-process events, to read from another thread; once.
    pub fn take_events(&mut self) -> Option<Events> {
        self.events.take()
    }

    /// Starts reading the packets that can name a server.
    pub fn capture(&mut self) -> Result<super::capture::Capture> {
        let program: &mut SocketFilter = self
            .ebpf
            .program_mut("names_filter")
            .ok_or_else(|| anyhow!("program names_filter missing"))?
            .try_into()?;
        program.load()?;
        super::capture::Capture::start(|socket| Ok(program.attach(socket).map(drop)?))
    }

    /// Bytes that found no room in the kernel's table, since loading.
    pub fn untracked(&self) -> u64 {
        self.untracked.get(&0, 0).unwrap_or(0)
    }

    pub fn forget(&mut self, key: &FlowKey) {
        let _ = self.flows.remove(key);
    }

    pub fn snapshot(&self) -> Result<Vec<FlowEntry>> {
        self.flows
            .iter()
            .map(|entry| entry.map(FlowEntry::from).map_err(Into::into))
            .collect()
    }
}

/// Kernels before 5.11 charge maps to the locked-memory limit.
fn raise_memlock() {
    let unlimited = libc::rlimit { rlim_cur: libc::RLIM_INFINITY, rlim_max: libc::RLIM_INFINITY };
    // SAFETY: plain system call with a valid pointer.
    unsafe { libc::setrlimit(libc::RLIMIT_MEMLOCK, &unlimited) };
}
