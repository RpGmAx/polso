//! What Windows tells any user: connections and listening ports, without rates.
#![cfg(windows)]

use std::net::{TcpListener, TcpStream};
use std::time::{Duration, Instant};

use polso::model::proto::{ProbeMessage, Proto};
use polso::probe::{Mode, SourceEvent, start};

#[test]
fn lists_a_connection_and_a_listening_port_without_rights() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let server = listener.local_addr().unwrap();
    let client = TcpStream::connect(server).unwrap();
    let _accepted = listener.accept().unwrap();
    let local = client.local_addr().unwrap();
    let me = std::process::id();
    let source = start(Mode::Unprivileged);
    let (mut listed, mut connected) = (false, false);
    let deadline = Instant::now() + Duration::from_secs(15);
    while Instant::now() < deadline && !(listed && connected) {
        match source.events.recv_timeout(Duration::from_secs(5)) {
            Ok(SourceEvent::Message(ProbeMessage::Report(report))) => {
                listed |= report.listening.iter().flatten().any(|l| l.pid == me && l.proto == Proto::Tcp && l.port == server.port());
                connected |= report.flows.iter().any(|f| f.pid == me && f.local == local && f.remote == server && f.tx == 0);
            }
            Ok(other) => panic!("unexpected {other:?}"),
            Err(_) => {}
        }
    }
    assert!(listed, "port {} not listed", server.port());
    assert!(connected, "connection {local} → {server} not listed");
}
