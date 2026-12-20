//! Trial build for Windows: measures whether ETW network events are precise enough for Polso.
//! Run as administrator; writes `polso-measure.txt` next to the program.

use std::collections::HashMap;
use std::fmt::Write as _;
use std::io::{Read, Write};
use std::net::{IpAddr, Ipv4Addr, SocketAddr, TcpListener, TcpStream, UdpSocket};
use std::process::Command;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use ferrisetw::EventRecord;
use ferrisetw::parser::Parser;
use ferrisetw::provider::Provider;
use ferrisetw::schema_locator::SchemaLocator;
use ferrisetw::trace::UserTrace;

const SESSION: &str = "Polso-measure";
const KERNEL_NETWORK: &str = "7DD42A49-5329-4832-8DFD-43D979153A88";
const DNS_CLIENT: &str = "1C95126E-7EEA-49A9-A3FE-A378B03DDB4D";
const KEYWORD_IPV4_IPV6: u64 = 0x10 | 0x20;
pub const DEFAULT_URL: &str = "https://speed.cloudflare.com/__down?bytes=99000000";

const CONNECTIONS: usize = 1_000;
const PER_CONNECTION: usize = 10_000;
const DATAGRAMS: usize = 2_000;
const DATAGRAM: usize = 1_200;

#[derive(Default)]
struct Seen {
    /// Bytes by the process the event names (its PID field), sent and received.
    bytes: HashMap<u32, (u64, u64)>,
    /// Received bytes whose event names the idle or system process.
    system_rx: u64,
    events: u64,
    dns: Vec<(u32, String, String)>,
}

pub fn run(url: &str) -> String {
    let seen = Arc::new(Mutex::new(Seen::default()));
    let _ = ferrisetw::trace::stop_trace_by_name(SESSION);
    let network = {
        let seen = Arc::clone(&seen);
        Provider::by_guid(KERNEL_NETWORK)
            .any(KEYWORD_IPV4_IPV6)
            .add_callback(move |record: &EventRecord, locator: &SchemaLocator| network_event(&seen, record, locator))
            .build()
    };
    let dns = {
        let seen = Arc::clone(&seen);
        Provider::by_guid(DNS_CLIENT)
            .add_callback(move |record: &EventRecord, locator: &SchemaLocator| dns_event(&seen, record, locator))
            .build()
    };
    let trace = match UserTrace::new().named(SESSION.into()).enable(network).enable(dns).start_and_process() {
        Ok(trace) => trace,
        Err(e) => {
            return format!(
                "Could not start the ETW session ({e:?}).\nRight-click the program and choose « Run as administrator »."
            );
        }
    };

    let me = std::process::id();
    let local = lan_address();
    let mut out = String::new();
    let _ = writeln!(out, "Polso measurement — {}", system());
    let _ = writeln!(out, "LAN address used for local tests: {local}\n");

    // 1. A real download by curl.exe.
    let (cpu, took, result) = phase(&seen, || {
        Command::new("curl.exe")
            .args(["-s", "-o", "NUL", "-w", "%{size_download}", url])
            .output()
            .map(|o| (o.status.success(), String::from_utf8_lossy(&o.stdout).trim().parse::<u64>().unwrap_or(0)))
    });
    let _ = writeln!(out, "1. curl.exe download of {url}");
    match result.0 {
        Ok((true, body)) => {
            let s = seen.lock().unwrap();
            let curl = curl_pid(&s, body);
            let (tx, rx) = curl.map(|pid| s.bytes[&pid]).unwrap_or_default();
            let _ = writeln!(
                out,
                "   body {body} bytes, curl received {rx} ({:+.2} %), sent {tx}, in {:.1} s ({:.1} MB/s)",
                percent(rx, body),
                took.as_secs_f64(),
                body as f64 / took.as_secs_f64() / 1e6
            );
            let names: Vec<_> = s.dns.iter().filter(|(pid, ..)| Some(*pid) == curl).map(|(_, n, r)| format!("{n} → {r}")).collect();
            let _ = writeln!(out, "   DNS names seen for curl: {}", if names.is_empty() { "none".into() } else { names.join("; ") });
            summary(&mut out, &s, cpu, took);
        }
        other => {
            let _ = writeln!(out, "   curl.exe failed: {other:?}");
        }
    }

    // 2. Many short TCP connections, both ends in this process.
    let (cpu, took, result) = phase(&seen, || short_connections(local));
    let expected = (CONNECTIONS * PER_CONNECTION) as u64;
    let _ = writeln!(out, "\n2. {CONNECTIONS} TCP connections × {PER_CONNECTION} bytes to {local}");
    if let Err(e) = result.0 {
        let _ = writeln!(out, "   failed: {e}");
    }
    {
        let s = seen.lock().unwrap();
        let (tx, rx) = s.bytes.get(&me).copied().unwrap_or_default();
        let _ = writeln!(out, "   expected sent = received = {expected}; counted sent {tx} ({:+.2} %), received {rx} ({:+.2} %)", percent(tx, expected), percent(rx, expected));
        summary(&mut out, &s, cpu, took);
    }

    // 3. UDP datagrams, echoed back, both ends in this process.
    let (cpu, took, result) = phase(&seen, || udp_echo(local));
    let expected = (2 * DATAGRAMS * DATAGRAM) as u64;
    let _ = writeln!(out, "\n3. {DATAGRAMS} UDP datagrams × {DATAGRAM} bytes, echoed, to {local}");
    if let Err(e) = result.0 {
        let _ = writeln!(out, "   failed: {e}");
    }
    {
        let s = seen.lock().unwrap();
        let (tx, rx) = s.bytes.get(&me).copied().unwrap_or_default();
        let _ = writeln!(out, "   expected sent = received = {expected}; counted sent {tx} ({:+.2} %), received {rx} ({:+.2} %)", percent(tx, expected), percent(rx, expected));
        summary(&mut out, &s, cpu, took);
    }

    // 4. Nothing done by us: what the PC does on its own.
    let (cpu, took, _) = phase(&seen, || std::thread::sleep(Duration::from_secs(10)));
    let _ = writeln!(out, "\n4. 10 s without test traffic");
    {
        let s = seen.lock().unwrap();
        summary(&mut out, &s, cpu, took);
    }

    let _ = writeln!(out, "\nETW: {}", lost_events());
    drop(trace);
    out
}

/// Resets the counters, runs `action`, waits for ETW to deliver, returns CPU used by this process.
fn phase<T>(seen: &Mutex<Seen>, action: impl FnOnce() -> T) -> (f64, Duration, (T,)) {
    *seen.lock().unwrap() = Seen::default();
    let cpu = cpu_seconds();
    let start = Instant::now();
    let result = action();
    let took = start.elapsed();
    // Real-time buffers are flushed every second.
    std::thread::sleep(Duration::from_secs(3));
    (cpu_seconds() - cpu, took, (result,))
}

fn summary(out: &mut String, s: &Seen, cpu: f64, took: Duration) {
    let _ = writeln!(
        out,
        "   events {}, received bytes named as process 0 or 4: {}, Polso CPU {:.2} s for {:.1} s",
        s.events,
        s.system_rx,
        cpu,
        took.as_secs_f64() + 3.0
    );
}

fn percent(counted: u64, expected: u64) -> f64 {
    (counted as f64 - expected as f64) / expected as f64 * 100.0
}

/// The process that received about the body size: curl itself.
fn curl_pid(s: &Seen, body: u64) -> Option<u32> {
    s.bytes
        .iter()
        .min_by_key(|(_, (_, rx))| rx.abs_diff(body))
        .map(|(pid, _)| *pid)
}

fn network_event(seen: &Mutex<Seen>, record: &EventRecord, locator: &SchemaLocator) {
    let Ok(schema) = locator.event_schema(record) else {
        return;
    };
    let parser = Parser::create(record, &schema);
    let (Ok(pid), Ok(size)) = (parser.try_parse::<u32>("PID"), parser.try_parse::<u32>("size")) else {
        return;
    };
    // TcpIp send/recv: 10/11 (IPv4), 26/27 (IPv6); UdpIp: 42/43, 58/59.
    let sent = match record.event_id() {
        10 | 26 | 42 | 58 => true,
        11 | 27 | 43 | 59 => false,
        _ => return,
    };
    let mut s = seen.lock().unwrap();
    s.events += 1;
    let entry = s.bytes.entry(pid).or_default();
    if sent {
        entry.0 += u64::from(size);
    } else {
        entry.1 += u64::from(size);
        if pid == 0 || pid == 4 {
            s.system_rx += u64::from(size);
        }
    }
}

fn dns_event(seen: &Mutex<Seen>, record: &EventRecord, locator: &SchemaLocator) {
    let Ok(schema) = locator.event_schema(record) else {
        return;
    };
    let parser = Parser::create(record, &schema);
    let (Ok(name), Ok(results)) = (parser.try_parse::<String>("QueryName"), parser.try_parse::<String>("QueryResults")) else {
        return;
    };
    seen.lock().unwrap().dns.push((record.process_id(), name, results));
}

fn lan_address() -> IpAddr {
    // Connecting a UDP socket sends nothing; it only picks the outgoing interface.
    UdpSocket::bind("0.0.0.0:0")
        .and_then(|s| s.connect("192.0.2.1:9").map(|()| s))
        .and_then(|s| s.local_addr())
        .map(|a| a.ip())
        .unwrap_or(IpAddr::V4(Ipv4Addr::LOCALHOST))
}

fn short_connections(local: IpAddr) -> std::io::Result<()> {
    let listener = TcpListener::bind(SocketAddr::new(local, 0))?;
    let address = listener.local_addr()?;
    let server = std::thread::spawn(move || -> std::io::Result<()> {
        for _ in 0..CONNECTIONS {
            let (mut stream, _) = listener.accept()?;
            let mut sink = Vec::with_capacity(PER_CONNECTION);
            stream.read_to_end(&mut sink)?;
        }
        Ok(())
    });
    let data = vec![5u8; PER_CONNECTION];
    for _ in 0..CONNECTIONS {
        let mut stream = TcpStream::connect(address)?;
        stream.write_all(&data)?;
    }
    server.join().expect("server thread")
}

fn udp_echo(local: IpAddr) -> std::io::Result<()> {
    let server = UdpSocket::bind(SocketAddr::new(local, 0))?;
    let address = server.local_addr()?;
    server.set_read_timeout(Some(Duration::from_secs(5)))?;
    let echo = std::thread::spawn(move || -> std::io::Result<()> {
        let mut buffer = [0u8; 2_048];
        for _ in 0..DATAGRAMS {
            let (n, from) = server.recv_from(&mut buffer)?;
            server.send_to(&buffer[..n], from)?;
        }
        Ok(())
    });
    let client = UdpSocket::bind(SocketAddr::new(local, 0))?;
    client.set_read_timeout(Some(Duration::from_secs(5)))?;
    let out = [9u8; DATAGRAM];
    let mut back = [0u8; 2_048];
    for _ in 0..DATAGRAMS {
        client.send_to(&out, address)?;
        client.recv_from(&mut back)?;
    }
    echo.join().expect("echo thread")
}

fn cpu_seconds() -> f64 {
    use windows_sys::Win32::Foundation::FILETIME;
    use windows_sys::Win32::System::Threading::{GetCurrentProcess, GetProcessTimes};
    let mut times = [FILETIME { dwLowDateTime: 0, dwHighDateTime: 0 }; 4];
    let [created, exited, kernel, user] = &mut times;
    // SAFETY: four valid out pointers; the pseudo handle needs no closing.
    unsafe { GetProcessTimes(GetCurrentProcess(), created, exited, kernel, user) };
    let ticks = |t: &FILETIME| (u64::from(t.dwHighDateTime) << 32 | u64::from(t.dwLowDateTime)) as f64 / 1e7;
    ticks(kernel) + ticks(user)
}

fn lost_events() -> String {
    use windows_sys::Win32::System::Diagnostics::Etw::{
        CONTROLTRACE_HANDLE, ControlTraceW, EVENT_TRACE_CONTROL_QUERY, EVENT_TRACE_PROPERTIES,
    };
    const NAME_SPACE: usize = 1024 * 2;
    let size = std::mem::size_of::<EVENT_TRACE_PROPERTIES>() + NAME_SPACE;
    let mut buffer = vec![0u64; size.div_ceil(8)];
    let properties = buffer.as_mut_ptr().cast::<EVENT_TRACE_PROPERTIES>();
    let name: Vec<u16> = SESSION.encode_utf16().chain([0]).collect();
    // SAFETY: the buffer is zeroed, aligned and large enough for the header plus the name.
    let status = unsafe {
        (*properties).Wnode.BufferSize = size as u32;
        (*properties).LoggerNameOffset = std::mem::size_of::<EVENT_TRACE_PROPERTIES>() as u32;
        ControlTraceW(CONTROLTRACE_HANDLE { Value: 0 }, name.as_ptr(), properties, EVENT_TRACE_CONTROL_QUERY)
    };
    if status != 0 {
        return format!("could not query the session (error {status})");
    }
    // SAFETY: filled by the successful call above.
    let p = unsafe { &*properties };
    format!("events lost {}, real-time buffers lost {}, buffers lost {}", p.EventsLost, p.RealTimeBuffersLost, p.LogBuffersLost)
}

fn system() -> String {
    Command::new("cmd.exe")
        .args(["/c", "ver"])
        .output()
        .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_owned())
        .unwrap_or_default()
}

pub fn show(text: &str) {
    use windows_sys::Win32::UI::WindowsAndMessaging::{MB_ICONINFORMATION, MessageBoxW};
    let wide = |s: &str| s.encode_utf16().chain([0]).collect::<Vec<u16>>();
    // SAFETY: both texts are NUL-terminated and outlive the call.
    unsafe { MessageBoxW(std::ptr::null_mut(), wide(text).as_ptr(), wide("Polso").as_ptr(), MB_ICONINFORMATION) };
}
