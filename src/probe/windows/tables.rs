//! The tables Windows gives any user: which process holds which connection, and which ports listen.

use std::ffi::c_void;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::ptr::addr_of;

use windows_sys::Win32::Foundation::{ERROR_INSUFFICIENT_BUFFER, NO_ERROR};
use windows_sys::Win32::NetworkManagement::IpHelper::{
    GetExtendedTcpTable, GetExtendedUdpTable, MIB_TCP_STATE_LISTEN, MIB_TCP6ROW_OWNER_PID, MIB_TCP6TABLE_OWNER_PID, MIB_TCPROW_OWNER_PID,
    MIB_TCPTABLE_OWNER_PID, MIB_UDP6ROW_OWNER_PID, MIB_UDP6TABLE_OWNER_PID, MIB_UDPROW_OWNER_PID, MIB_UDPTABLE_OWNER_PID,
    TCP_TABLE_OWNER_PID_ALL, UDP_TABLE_OWNER_PID,
};
use windows_sys::Win32::Networking::WinSock::{AF_INET, AF_INET6};

use crate::model::proto::{Listen, Proto};

struct Row {
    pid: u32,
    local: SocketAddr,
    remote: SocketAddr,
    listening: bool,
}

/// A table read with the usual « too small, here is the size » retry; `u64`s keep its rows aligned.
fn read(get: impl Fn(*mut c_void, *mut u32) -> u32) -> Vec<u64> {
    let mut size = 0u32;
    for _ in 0..4 {
        let mut buffer = vec![0u64; (size as usize).div_ceil(8).max(1)];
        let mut given = (buffer.len() * 8) as u32;
        match get(buffer.as_mut_ptr().cast(), &mut given) {
            NO_ERROR => return buffer,
            ERROR_INSUFFICIENT_BUFFER => size = given,
            _ => break,
        }
    }
    Vec::new()
}

/// The rows after a table's entry count.
///
/// # Safety
/// `buffer` holds a table `T` filled by Windows, whose `table` field is followed by its rows.
unsafe fn rows<T, R: Copy>(buffer: &[u64], count: impl Fn(*const T) -> u32, first: impl Fn(*const T) -> *const R) -> Vec<R> {
    if buffer.is_empty() {
        return Vec::new();
    }
    let table = buffer.as_ptr().cast::<T>();
    // SAFETY: the caller's promise; the count comes from the same table.
    unsafe { std::slice::from_raw_parts(first(table), count(table) as usize).to_vec() }
}

/// Ports are stored in network order in the low 16 bits.
fn port(value: u32) -> u16 {
    u16::from_be(value as u16)
}

fn v4(address: u32, port_value: u32) -> SocketAddr {
    SocketAddr::new(IpAddr::V4(Ipv4Addr::from(address.to_ne_bytes())), port(port_value))
}

fn v6(address: [u8; 16], port_value: u32) -> SocketAddr {
    SocketAddr::new(IpAddr::V6(Ipv6Addr::from(address)), port(port_value))
}

fn tcp() -> Vec<Row> {
    let table = |family: u16| {
        // SAFETY: the buffer and its size are the ones handed to Windows.
        read(|buffer, size| unsafe { GetExtendedTcpTable(buffer, size, 0, u32::from(family), TCP_TABLE_OWNER_PID_ALL, 0) })
    };
    let listening = |state: u32| state == MIB_TCP_STATE_LISTEN as u32;
    // SAFETY: each buffer was filled for the table type read from it.
    let four: Vec<MIB_TCPROW_OWNER_PID> =
        unsafe { rows(&table(AF_INET), |t: *const MIB_TCPTABLE_OWNER_PID| (*t).dwNumEntries, |t| addr_of!((*t).table).cast()) };
    // SAFETY: as above.
    let six: Vec<MIB_TCP6ROW_OWNER_PID> =
        unsafe { rows(&table(AF_INET6), |t: *const MIB_TCP6TABLE_OWNER_PID| (*t).dwNumEntries, |t| addr_of!((*t).table).cast()) };
    four.iter()
        .map(|r| Row { pid: r.dwOwningPid, local: v4(r.dwLocalAddr, r.dwLocalPort), remote: v4(r.dwRemoteAddr, r.dwRemotePort), listening: listening(r.dwState) })
        .chain(six.iter().map(|r| Row {
            pid: r.dwOwningPid,
            local: v6(r.ucLocalAddr, r.dwLocalPort),
            remote: v6(r.ucRemoteAddr, r.dwRemotePort),
            listening: listening(r.dwState),
        }))
        .collect()
}

fn udp() -> Vec<Row> {
    let table = |family: u16| {
        // SAFETY: the buffer and its size are the ones handed to Windows.
        read(|buffer, size| unsafe { GetExtendedUdpTable(buffer, size, 0, u32::from(family), UDP_TABLE_OWNER_PID, 0) })
    };
    let nowhere = SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0);
    // SAFETY: each buffer was filled for the table type read from it.
    let four: Vec<MIB_UDPROW_OWNER_PID> =
        unsafe { rows(&table(AF_INET), |t: *const MIB_UDPTABLE_OWNER_PID| (*t).dwNumEntries, |t| addr_of!((*t).table).cast()) };
    // SAFETY: as above.
    let six: Vec<MIB_UDP6ROW_OWNER_PID> =
        unsafe { rows(&table(AF_INET6), |t: *const MIB_UDP6TABLE_OWNER_PID| (*t).dwNumEntries, |t| addr_of!((*t).table).cast()) };
    four.iter()
        .map(|r| Row { pid: r.dwOwningPid, local: v4(r.dwLocalAddr, r.dwLocalPort), remote: nowhere, listening: true })
        .chain(six.iter().map(|r| Row { pid: r.dwOwningPid, local: v6(r.ucLocalAddr, r.dwLocalPort), remote: nowhere, listening: true }))
        .collect()
}

/// TCP connections and the process holding each; closed ones waiting out TIME_WAIT have none.
pub fn connections() -> Vec<(u32, SocketAddr, SocketAddr)> {
    tcp().into_iter().filter(|r| !r.listening && r.pid != 0).map(|r| (r.pid, r.local, r.remote)).collect()
}

pub fn listening() -> Vec<Listen> {
    let tcp = tcp().into_iter().filter(|r| r.listening).map(|r| Listen { pid: r.pid, proto: Proto::Tcp, port: r.local.port() });
    let udp = udp().into_iter().map(|r| Listen { pid: r.pid, proto: Proto::Udp, port: r.local.port() });
    let mut found: Vec<Listen> = tcp.chain(udp).filter(|l| l.pid != 0).collect();
    found.sort_by_key(|l| (l.pid, l.port, l.proto == Proto::Udp));
    found.dedup();
    found
}
