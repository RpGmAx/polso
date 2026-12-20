//! Plausible figures without the probe: for screenshots, and to try the window.

use std::net::{IpAddr, SocketAddr};
use std::sync::mpsc::{Receiver, channel};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use super::SourceEvent;
use crate::model::proto::{FlowDelta, Listen, NameSeen, NameSource, ProbeMessage, ProcessInfo, Proto, Report};

const APPS: &str = "/user.slice/user-1000.slice/user@1000.service/app.slice";

struct Flow {
    id: u64,
    pid: u32,
    proto: Proto,
    remote: &'static str,
    name: &'static str,
    rx: f64,
    tx: f64,
}

const FLOWS: &[Flow] = &[
    Flow { id: 1, pid: 4076, proto: Proto::Tcp, remote: "203.0.113.38:443", name: "cache5-fra1.steamcontent.com", rx: 11e6, tx: 4e5 },
    Flow { id: 2, pid: 4076, proto: Proto::Tcp, remote: "203.0.113.39:443", name: "cache6-fra1.steamcontent.com", rx: 3e6, tx: 1e5 },
    Flow { id: 3, pid: 4234, proto: Proto::Tcp, remote: "203.0.113.51:443", name: "api.steampowered.com", rx: 4e3, tx: 2e3 },
    Flow { id: 4, pid: 5120, proto: Proto::Udp, remote: "198.51.100.110:443", name: "rr3---sn-25ge7nsd.googlevideo.com", rx: 18e6, tx: 1.6e5 },
    Flow { id: 5, pid: 5120, proto: Proto::Tcp, remote: "198.51.100.238:443", name: "www.youtube.com", rx: 2e4, tx: 8e3 },
    Flow { id: 6, pid: 8054, proto: Proto::Tcp, remote: "192.0.2.10:443", name: "api.anthropic.com", rx: 3e5, tx: 1.2e5 },
    Flow { id: 7, pid: 488, proto: Proto::Udp, remote: "9.9.9.9:53", name: "dns.quad9.net", rx: 300.0, tx: 120.0 },
];

fn process(pid: u32, exe: &str, cgroup: String) -> ProcessInfo {
    ProcessInfo { pid, ppid: 1, start_time: 1, exe: exe.into(), cmdline: vec![exe.into()], user: "alex".into(), cgroup, ..Default::default() }
}

fn processes() -> Vec<ProcessInfo> {
    let steam = format!("{APPS}/app-steam@45afbde36f3f4da08e2f1c687a8ebcfd.service");
    vec![
        process(4076, "/home/alex/.local/share/Steam/ubuntu12_32/steam", steam.clone()),
        process(4234, "/home/alex/.local/share/Steam/ubuntu12_64/steamwebhelper", steam),
        process(5120, "/app/chromium/chrome", format!("{APPS}/app-flatpak-org.chromium.Chromium-5120.scope")),
        process(8054, "/opt/Claude/claude", format!("{APPS}/app-com.anthropic.Claude-8054.scope")),
        ProcessInfo { user: "systemd-resolve".into(), ..process(488, "/usr/lib/systemd/systemd-resolved", "/system.slice/systemd-resolved.service".into()) },
    ]
}

pub fn start() -> Receiver<SourceEvent> {
    let (sender, events) = channel();
    std::thread::spawn(move || {
        let local: IpAddr = "192.168.1.20".parse().expect("valid");
        // A minute and a half already seen: the graphs are full from the start.
        const PAST: u64 = 90;
        let first = SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default().as_millis() as u64 - PAST * 1_000;
        for second in 0u64.. {
            let at_ms = first + second * 1_000;
            let mut report = Report { at_ms, ..Report::default() };
            if second == 0 {
                report.processes = processes();
                report.listening = Some(vec![
                    Listen { pid: 4076, proto: Proto::Udp, port: 27036 },
                    Listen { pid: 4076, proto: Proto::Tcp, port: 27060 },
                    Listen { pid: 488, proto: Proto::Udp, port: 53 },
                ]);
                report.names = FLOWS
                    .iter()
                    .map(|f| NameSeen {
                        pid: f.pid,
                        addr: f.remote.parse::<SocketAddr>().expect("valid").ip(),
                        name: f.name.into(),
                        source: NameSource::Dns,
                        flow: None,
                    })
                    .collect();
            }
            for (i, flow) in FLOWS.iter().enumerate() {
                // The short API call ends after 20 s.
                if flow.id == 3 && second >= 20 {
                    if second == 20 {
                        report.closed.push(3);
                    }
                    continue;
                }
                let wave = 1.0 + 0.35 * ((second as f64) / 6.0 + i as f64).sin();
                report.flows.push(FlowDelta {
                    id: flow.id,
                    pid: flow.pid,
                    proto: flow.proto,
                    local: SocketAddr::new(local, 40_000 + flow.id as u16),
                    remote: flow.remote.parse().expect("valid"),
                    tx: (flow.tx * wave) as u64,
                    rx: (flow.rx * wave) as u64,
                });
            }
            if sender.send(SourceEvent::Message(ProbeMessage::Report(report))).is_err() {
                return;
            }
            if second >= PAST {
                std::thread::sleep(Duration::from_secs(1));
            }
        }
    });
    events
}
