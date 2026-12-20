//! What the probe tells the window: one JSON `ProbeMessage` per line.

use std::net::{IpAddr, SocketAddr};
use std::path::PathBuf;

use serde::{Deserialize, Serialize};

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub enum ProbeMessage {
    Report(Report),
    Failed(String),
}

/// What happened since the previous report.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct Report {
    pub at_ms: u64,
    /// Bytes since the previous report, for flows that moved.
    pub flows: Vec<FlowDelta>,
    pub closed: Vec<u64>,
    /// Processes seen for the first time (or again after their pid was reused).
    pub processes: Vec<ProcessInfo>,
    pub names: Vec<NameSeen>,
    /// Every listening port, when it changed; `None` when it did not.
    pub listening: Option<Vec<Listen>>,
    /// Bytes the kernel could not keep per socket (its table was full).
    pub untracked_bytes: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum Proto {
    Tcp,
    Udp,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct FlowDelta {
    pub id: u64,
    pub pid: u32,
    pub proto: Proto,
    pub local: SocketAddr,
    pub remote: SocketAddr,
    pub tx: u64,
    pub rx: u64,
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct ProcessInfo {
    pub pid: u32,
    pub ppid: u32,
    /// Distinguishes two processes that had the same pid.
    pub start_time: u64,
    pub exe: PathBuf,
    pub cmdline: Vec<String>,
    pub user: String,
    /// The cgroup path, without the `0::` prefix.
    pub cgroup: String,
    pub container: Option<String>,
    /// Windows: the executable's own description, as Task Manager shows it.
    #[serde(default)]
    pub description: Option<String>,
    /// Windows: display names of the services the process runs, sorted.
    #[serde(default)]
    pub services: Vec<String>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum NameSource {
    Dns,
    Tls,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct NameSeen {
    pub pid: u32,
    pub addr: IpAddr,
    pub name: String,
    pub source: NameSource,
    /// The connection that announced it (TLS); a DNS answer serves the whole program.
    #[serde(default)]
    pub flow: Option<u64>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Listen {
    pub pid: u32,
    pub proto: Proto,
    pub port: u16,
}

/// `::ffff:a.b.c.d` is an IPv4 address for the person reading it.
pub fn normalise(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(v6) => v6.to_ipv4_mapped().map_or(ip, IpAddr::V4),
        v4 => v4,
    }
}

pub fn is_loopback(flow: &FlowDelta) -> bool {
    flow.local.ip().is_loopback() && flow.remote.ip().is_loopback()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_report_survives_a_json_line() {
        let report = ProbeMessage::Report(Report {
            at_ms: 7,
            flows: vec![FlowDelta { id: 1, pid: 2, proto: Proto::Udp, local: "[::1]:5".parse().unwrap(), remote: "1.2.3.4:443".parse().unwrap(), tx: 3, rx: 4 }],
            listening: Some(vec![Listen { pid: 2, proto: Proto::Tcp, port: 22 }]),
            ..Default::default()
        });
        let line = serde_json::to_string(&report).unwrap();
        assert!(!line.contains('\n'));
        assert_eq!(serde_json::from_str::<ProbeMessage>(&line).unwrap(), report);
    }

    #[test]
    fn mapped_addresses_become_ipv4() {
        assert_eq!(normalise("::ffff:1.2.3.4".parse().unwrap()), "1.2.3.4".parse::<IpAddr>().unwrap());
        assert_eq!(normalise("2001:db8::1".parse().unwrap()), "2001:db8::1".parse::<IpAddr>().unwrap());
    }
}
