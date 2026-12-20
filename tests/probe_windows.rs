//! The ETW probe against real traffic. Needs administrator:
//! `cargo test --test probe_windows -- --ignored --test-threads=1`.
#![cfg(windows)]

use std::io::{Read, Write};
use std::net::{IpAddr, Ipv4Addr, SocketAddr, TcpListener, TcpStream, ToSocketAddrs, UdpSocket};
use std::process::Command;
use std::time::{Duration, Instant};

use polso::model::proto::{ProbeMessage, ProcessInfo, Report};
use polso::probe::{Mode, Source, SourceEvent, start};

const CHILD: &str = "POLSO_TEST_CHILD";
const CONNECTIONS: usize = 200;
const PER_CONNECTION: usize = 10_000;
const DATAGRAMS: usize = 500;
const DATAGRAM: usize = 1_200;

/// Loopback may not reach the network events: the trial measured on the LAN address.
fn lan() -> IpAddr {
    UdpSocket::bind("0.0.0.0:0")
        .and_then(|s| s.connect("192.0.2.1:9").map(|()| s))
        .and_then(|s| s.local_addr())
        .map(|a| a.ip())
        .unwrap_or(IpAddr::V4(Ipv4Addr::LOCALHOST))
}

/// The first report, once the session runs.
fn started() -> Source {
    let source = start(Mode::Elevated);
    match source.events.recv_timeout(Duration::from_secs(15)) {
        Ok(SourceEvent::Message(ProbeMessage::Report(_))) => source,
        other => panic!("the probe did not start: {other:?}"),
    }
}

/// Reports for `seconds`, or until `done` says enough.
fn reports(source: &Source, seconds: u64, mut done: impl FnMut(&Report) -> bool) {
    let deadline = Instant::now() + Duration::from_secs(seconds);
    while Instant::now() < deadline {
        if let Ok(SourceEvent::Message(ProbeMessage::Report(report))) = source.events.recv_timeout(Duration::from_secs(2))
            && done(&report)
        {
            return;
        }
    }
}

#[test]
#[ignore]
fn child() {
    let Ok(to) = std::env::var(CHILD) else { return };
    let socket = UdpSocket::bind("0.0.0.0:0").unwrap();
    socket.send_to(&[3u8; PER_CONNECTION], to.parse::<SocketAddr>().unwrap()).unwrap();
}

#[test]
#[ignore]
fn counts_tcp_and_udp_for_the_right_process() {
    let source = started();
    let me = std::process::id();
    let listener = TcpListener::bind(SocketAddr::new(lan(), 0)).unwrap();
    let server = listener.local_addr().unwrap();
    let accepting = std::thread::spawn(move || {
        for _ in 0..CONNECTIONS {
            let (mut stream, _) = listener.accept().unwrap();
            stream.read_to_end(&mut Vec::new()).unwrap();
        }
    });
    for _ in 0..CONNECTIONS {
        TcpStream::connect(server).unwrap().write_all(&[5u8; PER_CONNECTION]).unwrap();
    }
    accepting.join().unwrap();

    let echo = UdpSocket::bind(SocketAddr::new(lan(), 0)).unwrap();
    let echo_at = echo.local_addr().unwrap();
    let echoing = std::thread::spawn(move || {
        let mut buffer = [0u8; 2_048];
        for _ in 0..DATAGRAMS {
            let (n, from) = echo.recv_from(&mut buffer).unwrap();
            echo.send_to(&buffer[..n], from).unwrap();
        }
    });
    let client = UdpSocket::bind(SocketAddr::new(lan(), 0)).unwrap();
    let client_at = client.local_addr().unwrap();
    let mut back = [0u8; 2_048];
    for _ in 0..DATAGRAMS {
        client.send_to(&[9u8; DATAGRAM], echo_at).unwrap();
        client.recv_from(&mut back).unwrap();
    }
    echoing.join().unwrap();

    let tcp = (CONNECTIONS * PER_CONNECTION) as u64;
    let udp = (DATAGRAMS * DATAGRAM) as u64;
    let (mut sent, mut received, mut udp_sent, mut udp_received) = (0, 0, 0, 0);
    reports(&source, 15, |report| {
        for f in report.flows.iter().filter(|f| f.pid == me) {
            if f.remote == server {
                sent += f.tx;
            }
            if f.local == server {
                received += f.rx;
            }
            if f.local == client_at && f.remote == echo_at {
                udp_sent += f.tx;
                udp_received += f.rx;
            }
        }
        (sent, received, udp_sent, udp_received) == (tcp, tcp, udp, udp)
    });
    assert_eq!((sent, received, udp_sent, udp_received), (tcp, tcp, udp, udp));
}

#[test]
#[ignore]
fn a_short_lived_process_keeps_its_name() {
    let source = started();
    let sink = UdpSocket::bind(SocketAddr::new(lan(), 0)).unwrap();
    let mut child = Command::new(std::env::current_exe().unwrap())
        .args(["--exact", "child", "--ignored"])
        .env(CHILD, sink.local_addr().unwrap().to_string())
        .spawn()
        .unwrap();
    let pid = child.id();
    assert!(child.wait().unwrap().success());
    // As after a script step: nothing keeps the ended process open.
    drop(child);
    let exe = std::env::current_exe().unwrap();
    let (mut described, mut sent) = (Vec::new(), 0);
    let named = |described: &[ProcessInfo]| described.iter().any(|p| p.exe.to_string_lossy().eq_ignore_ascii_case(&exe.to_string_lossy()));
    reports(&source, 15, |report| {
        described.extend(report.processes.iter().filter(|p| p.pid == pid).cloned());
        sent += report.flows.iter().filter(|f| f.pid == pid).map(|f| f.tx).sum::<u64>();
        named(&described) && sent == PER_CONNECTION as u64
    });
    assert!(named(&described), "the child {pid} was described as {described:?}, not as {}", exe.display());
    assert_eq!(sent, PER_CONNECTION as u64);
}

#[test]
#[ignore]
fn names_come_from_dns() {
    let source = started();
    let me = std::process::id();
    let addresses: Vec<IpAddr> = ("example.com", 443).to_socket_addrs().unwrap().map(|a| a.ip()).collect();
    let mut found = false;
    reports(&source, 15, |report| {
        found |= report.names.iter().any(|n| n.pid == me && n.name == "example.com" && addresses.contains(&n.addr));
        found
    });
    assert!(found, "no DNS name for example.com");
}

#[test]
#[ignore]
fn a_second_probe_leaves_the_first_alone() {
    let first = started();
    let second = start(Mode::Elevated);
    match second.events.recv_timeout(Duration::from_secs(15)) {
        Ok(SourceEvent::AlreadyCounting) => {}
        other => panic!("the second probe should refuse: {other:?}"),
    }
    let listener = TcpListener::bind(SocketAddr::new(lan(), 0)).unwrap();
    let server = listener.local_addr().unwrap();
    let reading = std::thread::spawn(move || listener.accept().unwrap().0.read_to_end(&mut Vec::new()).unwrap());
    TcpStream::connect(server).unwrap().write_all(&[1u8; 100_000]).unwrap();
    reading.join().unwrap();
    let mut counted = 0;
    reports(&first, 15, |report| {
        counted += report.flows.iter().filter(|f| f.remote == server).map(|f| f.tx).sum::<u64>();
        counted == 100_000
    });
    assert_eq!(counted, 100_000, "the first probe stopped counting");
}

#[test]
#[ignore]
fn a_closed_connection_is_told_closed() {
    let source = started();
    let listener = TcpListener::bind(SocketAddr::new(lan(), 0)).unwrap();
    let server = listener.local_addr().unwrap();
    let reading = std::thread::spawn(move || listener.accept().unwrap().0.read_to_end(&mut Vec::new()).unwrap());
    let mut client = TcpStream::connect(server).unwrap();
    client.write_all(&[1u8; 1_000]).unwrap();
    drop(client);
    reading.join().unwrap();
    let (mut id, mut closed) = (None, false);
    reports(&source, 15, |report| {
        id = id.or_else(|| report.flows.iter().find(|f| f.remote == server).map(|f| f.id));
        closed |= id.is_some_and(|id| report.closed.contains(&id));
        closed
    });
    assert!(id.is_some(), "the connection was not counted");
    assert!(closed, "the connection was not told closed");
}

#[test]
#[ignore]
fn a_session_stopped_from_outside_is_told() {
    let source = started();
    ferrisetw::trace::stop_trace_by_name("Polso").unwrap();
    let deadline = Instant::now() + Duration::from_secs(10);
    while Instant::now() < deadline {
        if let Ok(SourceEvent::Message(ProbeMessage::Failed(_))) = source.events.recv_timeout(Duration::from_secs(2)) {
            return;
        }
    }
    panic!("the window was not told that counting stopped");
}
