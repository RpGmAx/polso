#![cfg(target_os = "linux")]

use std::net::TcpListener;
use std::time::{Duration, Instant};

use polso::model::proto::{ProbeMessage, Proto};
use polso::probe::{Mode, SourceEvent, start};

#[test]
fn lists_a_listening_port_without_rights() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let source = start(Mode::Unprivileged);
    let deadline = Instant::now() + Duration::from_secs(10);
    while Instant::now() < deadline {
        let Ok(SourceEvent::Message(ProbeMessage::Report(report))) = source.events.recv_timeout(Duration::from_secs(10)) else {
            continue;
        };
        let found = report.listening.unwrap_or_default().into_iter().any(|l| l.port == port && l.proto == Proto::Tcp && l.pid == std::process::id());
        if found {
            return;
        }
    }
    panic!("port {port} not listed");
}

#[test]
fn counts_tcp_bytes_without_rights() {
    use std::io::{Read, Write};
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let source = start(Mode::Unprivileged);
    let first = source.events.recv_timeout(Duration::from_secs(10));
    assert!(matches!(first, Ok(SourceEvent::Message(ProbeMessage::Report(_)))));
    let mut client = std::net::TcpStream::connect(listener.local_addr().unwrap()).unwrap();
    let (mut server, _) = listener.accept().unwrap();
    client.write_all(&vec![1u8; 1_000_000]).unwrap();
    server.read_exact(&mut vec![0u8; 1_000_000]).unwrap();
    let (mut sent, mut received) = (0, 0);
    let deadline = Instant::now() + Duration::from_secs(10);
    while Instant::now() < deadline && (sent, received) != (1_000_000, 1_000_000) {
        let Ok(SourceEvent::Message(ProbeMessage::Report(report))) = source.events.recv_timeout(Duration::from_secs(5)) else {
            continue;
        };
        let ends = [client.local_addr().unwrap(), server.local_addr().unwrap()];
        for flow in report.flows.iter().filter(|f| f.pid == std::process::id() && ends.contains(&f.local)) {
            sent += flow.tx;
            received += flow.rx;
        }
    }
    assert_eq!((sent, received), (1_000_000, 1_000_000));
}

#[test]
fn a_closed_connection_is_soon_told_closed() {
    use std::io::{Read, Write};
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let source = start(Mode::Unprivileged);
    let mut client = std::net::TcpStream::connect(listener.local_addr().unwrap()).unwrap();
    let (mut server, _) = listener.accept().unwrap();
    client.write_all(b"ping").unwrap();
    server.read_exact(&mut [0u8; 4]).unwrap();
    let local = client.local_addr().unwrap();
    let mut id = None;
    let deadline = Instant::now() + Duration::from_secs(10);
    while id.is_none() && Instant::now() < deadline {
        if let Ok(SourceEvent::Message(ProbeMessage::Report(report))) = source.events.recv_timeout(Duration::from_secs(5)) {
            id = report.flows.iter().find(|f| f.local == local).map(|f| f.id);
        }
    }
    let id = id.expect("the connection is listed");
    // Closing first leaves the client's socket in TIME_WAIT for a minute.
    drop(client);
    let deadline = Instant::now() + Duration::from_secs(5);
    while Instant::now() < deadline {
        if let Ok(SourceEvent::Message(ProbeMessage::Report(report))) = source.events.recv_timeout(Duration::from_secs(5))
            && report.closed.contains(&id)
        {
            return;
        }
    }
    panic!("still open 5 s after it closed");
}
