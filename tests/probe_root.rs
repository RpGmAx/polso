//! Probe against real traffic. Needs root: `sudo -E env PATH=$PATH cargo test --test probe_root -- --ignored --test-threads=1`.
#![cfg(target_os = "linux")]

use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream, UdpSocket};
use std::process::Command;
use std::time::Duration;

use polso::model::proto::Report;
use polso::probe::collect::Collector;
use polso::probe::ebpf::{Counter, FlowEntry};

const CHILD: &str = "POLSO_TEST_CHILD";
const TCP_BYTES: u64 = 50_000_000;
const DATAGRAMS: usize = 1_000;
const DATAGRAM: usize = 1_200;
const SHORT: usize = 1_000;
const SHORT_BYTES: usize = 10_000;

/// Runs this test binary again as another process, which acts on `POLSO_TEST_CHILD`.
fn spawn_child(role: &str) -> u32 {
    let mut child = Command::new(std::env::current_exe().unwrap())
        .args(["--exact", "child", "--ignored", "--nocapture"])
        .env(CHILD, role)
        .spawn()
        .unwrap();
    let pid = child.id();
    assert!(child.wait().unwrap().success(), "child {role} failed");
    pid
}

#[test]
#[ignore]
fn child() {
    let Ok(role) = std::env::var(CHILD) else {
        return;
    };
    let parts: Vec<&str> = role.split(':').collect();
    match parts[0] {
        "tcp" => {
            let mut stream = TcpStream::connect(("127.0.0.1", parts[1].parse::<u16>().unwrap())).unwrap();
            let chunk = vec![7u8; 65_536];
            let mut left = TCP_BYTES as usize;
            while left > 0 {
                let n = left.min(chunk.len());
                stream.write_all(&chunk[..n]).unwrap();
                left -= n;
            }
        }
        "udp" => {
            let port: u16 = parts[1].parse().unwrap();
            let connected = UdpSocket::bind("127.0.0.1:0").unwrap();
            connected.connect(("127.0.0.1", port)).unwrap();
            let loose = UdpSocket::bind("127.0.0.1:0").unwrap();
            for socket in [&connected, &loose] {
                socket.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
            }
            let out = [3u8; DATAGRAM];
            let mut back = [0u8; 2_048];
            for _ in 0..DATAGRAMS {
                connected.send(&out).unwrap();
                assert_eq!(connected.recv(&mut back).unwrap(), DATAGRAM);
                loose.send_to(&out, ("127.0.0.1", port)).unwrap();
                assert_eq!(loose.recv_from(&mut back).unwrap().0, DATAGRAM);
            }
        }
        "short" => {
            let port: u16 = parts[1].parse().unwrap();
            let count: usize = parts[2].parse().unwrap();
            let data = vec![1u8; SHORT_BYTES];
            for _ in 0..count {
                let mut stream = TcpStream::connect(("127.0.0.1", port)).unwrap();
                stream.write_all(&data).unwrap();
            }
        }
        "late-thread" => {
            let port: u16 = parts[1].parse().unwrap();
            std::thread::sleep(Duration::from_millis(50));
            std::thread::spawn(move || {
                let mut stream = TcpStream::connect(("127.0.0.1", port)).unwrap();
                stream.write_all(&[1u8; SHORT_BYTES]).unwrap();
            })
            .join()
            .unwrap();
            // Alive long enough for the probe to read it in /proc.
            std::thread::sleep(Duration::from_millis(500));
        }
        other => panic!("unknown role {other}"),
    }
}

fn sum(flows: &[FlowEntry], keep: impl Fn(&FlowEntry) -> bool) -> (u64, u64) {
    flows
        .iter()
        .filter(|f| keep(f))
        .fold((0, 0), |(tx, rx), f| (tx + f.tx, rx + f.rx))
}

#[test]
#[ignore]
fn tcp_exact() {
    let counter = Counter::load().unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let reader = std::thread::spawn(move || {
        let (mut stream, _) = listener.accept().unwrap();
        let mut sink = Vec::new();
        stream.read_to_end(&mut sink).unwrap();
        sink.len() as u64
    });
    let pid = spawn_child(&format!("tcp:{port}"));
    assert_eq!(reader.join().unwrap(), TCP_BYTES);

    let flows = counter.snapshot().unwrap();
    let (tx, _) = sum(&flows, |f| f.tgid == pid);
    let me = std::process::id();
    let (_, rx) = sum(&flows, |f| f.tgid == me && f.local.port() == port);
    assert_eq!(tx, TCP_BYTES, "sent by the child");
    assert_eq!(rx, TCP_BYTES, "read by the listener");
}

#[test]
#[ignore]
fn udp_exact() {
    let counter = Counter::load().unwrap();
    let server = UdpSocket::bind("127.0.0.1:0").unwrap();
    server.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    let port = server.local_addr().unwrap().port();
    let echo = std::thread::spawn(move || {
        let mut buffer = [0u8; 2_048];
        for _ in 0..2 * DATAGRAMS {
            let (n, from) = server.recv_from(&mut buffer).unwrap();
            server.send_to(&buffer[..n], from).unwrap();
        }
    });
    let pid = spawn_child(&format!("udp:{port}"));
    echo.join().unwrap();

    let expected = (2 * DATAGRAMS * DATAGRAM) as u64;
    let flows = counter.snapshot().unwrap();
    assert_eq!(sum(&flows, |f| f.tgid == pid), (expected, expected), "child");
    let me = std::process::id();
    assert_eq!(
        sum(&flows, |f| f.tgid == me && f.local.port() == port),
        (expected, expected),
        "server"
    );
    // The unconnected socket's flow knows who it talked to.
    assert!(
        flows
            .iter()
            .any(|f| f.tgid == pid && f.remote.port() == port && f.tx == (DATAGRAMS * DATAGRAM) as u64)
    );
}

/// A listener that reads `count` connections to the end, in a thread.
fn sink(count: usize) -> (u16, std::thread::JoinHandle<u64>) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let thread = std::thread::spawn(move || {
        let mut total = 0;
        for _ in 0..count {
            let (mut stream, _) = listener.accept().unwrap();
            let mut sink = Vec::new();
            total += stream.read_to_end(&mut sink).unwrap() as u64;
        }
        total
    });
    (port, thread)
}

/// Ticks a few times after the traffic, as the probe does every second.
fn reports(collector: &mut Collector) -> Vec<Report> {
    (1..=4)
        .map(|i| {
            std::thread::sleep(Duration::from_millis(300));
            collector.tick(i * 300)
        })
        .collect()
}

#[test]
#[ignore]
fn short_connections_are_all_counted_and_closed() {
    let mut collector = Collector::new(Counter::load().unwrap()).unwrap();
    let (port, reader) = sink(SHORT);
    let pid = spawn_child(&format!("short:{port}:{SHORT}"));
    assert_eq!(reader.join().unwrap(), (SHORT * SHORT_BYTES) as u64);
    let reports = reports(&mut collector);
    let flows: Vec<_> = reports.iter().flat_map(|r| &r.flows).filter(|f| f.pid == pid).collect();
    assert_eq!(flows.iter().map(|f| f.tx).sum::<u64>(), (SHORT * SHORT_BYTES) as u64);
    let closed: std::collections::HashSet<u64> = reports.iter().flat_map(|r| r.closed.iter().copied()).collect();
    let ids: std::collections::HashSet<u64> = flows.iter().map(|f| f.id).collect();
    assert_eq!(ids.len(), SHORT, "one flow per connection");
    assert!(ids.is_subset(&closed), "every connection is reported closed");
}

#[test]
#[ignore]
fn a_process_gone_at_once_still_has_a_name() {
    let mut collector = Collector::new(Counter::load().unwrap()).unwrap();
    let (port, reader) = sink(1);
    let pid = spawn_child(&format!("short:{port}:1"));
    reader.join().unwrap();
    let reports = reports(&mut collector);
    let process = reports.iter().flat_map(|r| &r.processes).find(|p| p.pid == pid).expect("process reported");
    let name = process.exe.file_name().map(|n| n.to_string_lossy().into_owned()).or_else(|| process.cmdline.first().cloned()).unwrap_or_default();
    assert!(name.starts_with("probe_root"), "{process:?}");
}

#[test]
#[ignore]
fn a_late_thread_does_not_blank_its_process() {
    let mut collector = Collector::new(Counter::load().unwrap()).unwrap();
    let (port, reader) = sink(1);
    let pid = spawn_child(&format!("late-thread:{port}"));
    reader.join().unwrap();
    let reports = reports(&mut collector);
    let described: Vec<_> = reports.iter().flat_map(|r| &r.processes).filter(|p| p.pid == pid).collect();
    assert_eq!(described.len(), 1, "{described:?}");
    assert!(described[0].exe.file_name().is_some_and(|n| n.to_string_lossy().starts_with("probe_root")), "{described:?}");
    assert!(!described[0].cgroup.is_empty(), "{described:?}");
}

#[test]
#[ignore]
fn a_full_table_shows_untracked_bytes() {
    let mut collector = Collector::new(Counter::load_with(16).unwrap()).unwrap();
    let (port, reader) = sink(100);
    spawn_child(&format!("short:{port}:100"));
    reader.join().unwrap();
    let untracked: u64 = reports(&mut collector).iter().map(|r| r.untracked_bytes).sum();
    assert!(untracked > 0);
}

#[test]
#[ignore]
fn idle_peers_leave_room_for_new_connections() {
    let mut collector = Collector::new(Counter::load_with(64).unwrap()).unwrap();
    collector.forget_idle_peers_after(2);
    let spray = UdpSocket::bind("127.0.0.1:0").unwrap();
    for port in 40_000..40_100 {
        spray.send_to(&[0u8; 10], ("127.0.0.1", port)).unwrap();
    }
    for second in 0..4 {
        collector.tick(second * 1_000);
        std::thread::sleep(Duration::from_secs(1));
    }
    let (port, reader) = sink(1);
    let pid = spawn_child(&format!("short:{port}:1"));
    reader.join().unwrap();
    let sent: u64 = reports(&mut collector).iter().flat_map(|r| &r.flows).filter(|f| f.pid == pid).map(|f| f.tx).sum();
    assert_eq!(sent, SHORT_BYTES as u64);
    drop(spray);
}

#[test]
#[ignore]
fn the_probe_stops_when_its_window_goes() {
    use std::io::BufRead;
    let mut probe = Command::new(env!("CARGO_BIN_EXE_polso"))
        .arg(polso::probe::ARGUMENT)
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .spawn()
        .unwrap();
    let mut first = String::new();
    std::io::BufReader::new(probe.stdout.take().unwrap()).read_line(&mut first).unwrap();
    assert!(first.contains("Report"), "{first}");
    drop(probe.stdin.take());
    let deadline = std::time::Instant::now() + Duration::from_secs(1);
    while probe.try_wait().unwrap().is_none() {
        assert!(std::time::Instant::now() < deadline, "still running 1 s after stdin closed");
        std::thread::sleep(Duration::from_millis(20));
    }
}

#[test]
#[ignore]
fn names_come_from_dns_and_tls() {
    use polso::model::proto::NameSource;
    let mut collector = Collector::new(Counter::load().unwrap()).unwrap();
    assert_eq!(collector.names_problem(), None);
    std::thread::sleep(Duration::from_millis(300));
    // The system resolver answers on its own socket: ask a public one directly.
    let mut query = vec![0x51, 0x7e, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0, 7];
    query.extend(b"example\x03org\x00\x00\x01\x00\x01");
    let dns = std::net::UdpSocket::bind("0.0.0.0:0").unwrap();
    dns.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
    dns.send_to(&query, "1.1.1.1:53").unwrap();
    dns.recv(&mut [0u8; 512]).expect("needs the Internet");
    let mut curl = Command::new("curl").args(["-s", "-o", "/dev/null", "https://example.org"]).spawn().unwrap();
    let pid = curl.id();
    assert!(curl.wait().unwrap().success(), "needs the Internet");
    let names: Vec<_> = reports(&mut collector).into_iter().flat_map(|r| r.names).collect();
    let me = std::process::id();
    assert!(names.iter().any(|n| n.pid == pid && n.name == "example.org" && n.source == NameSource::Tls && n.flow.is_some()), "{names:?}");
    assert!(names.iter().any(|n| n.pid == me && n.name == "example.org" && n.source == NameSource::Dns), "{names:?}");
}
