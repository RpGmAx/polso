//! What `/proc` says about a process.

use std::fs;
use std::path::{Path, PathBuf};

use crate::model::proto::ProcessInfo;

pub fn read(pid: u32) -> Option<ProcessInfo> {
    let dir = PathBuf::from(format!("/proc/{pid}"));
    let (comm, ppid, start_time) = stat(&fs::read_to_string(dir.join("stat")).ok()?)?;
    let exe = fs::read_link(dir.join("exe"))
        .map(|p| PathBuf::from(p.to_string_lossy().trim_end_matches(" (deleted)")))
        .unwrap_or_default();
    let mut cmdline: Vec<String> = fs::read(dir.join("cmdline"))
        .unwrap_or_default()
        .split(|b| *b == 0)
        .filter(|a| !a.is_empty())
        .map(|a| String::from_utf8_lossy(a).into_owned())
        .collect();
    if cmdline.is_empty() {
        cmdline.push(comm);
    }
    let uid = fs::read_to_string(dir.join("status"))
        .ok()
        .and_then(|s| s.lines().find_map(|l| l.strip_prefix("Uid:"))?.split_whitespace().next()?.parse().ok());
    let cgroup = fs::read_to_string(dir.join("cgroup"))
        .ok()
        .and_then(|s| s.lines().find_map(|l| l.strip_prefix("0::")).map(str::to_owned))
        .unwrap_or_default();
    let container = docker_name(&cgroup);
    Some(ProcessInfo { pid, ppid, start_time, exe, cmdline, user: uid.map(user_name).unwrap_or_default(), cgroup, container, ..Default::default() })
}

/// Enough to tell whether a pid still holds the process described earlier.
pub fn start_time(pid: u32) -> Option<u64> {
    Some(stat(&fs::read_to_string(format!("/proc/{pid}/stat")).ok()?)?.2)
}

/// The name, ppid and start time.
fn stat(text: &str) -> Option<(String, u32, u64)> {
    let close = text.rfind(')')?;
    let comm = text.get(text.find('(')? + 1..close)?.to_owned();
    // Fields after the name: state, ppid, … starttime is the 20th.
    let fields: Vec<&str> = text.get(close + 2..)?.split_whitespace().collect();
    Some((comm, fields.get(1)?.parse().ok()?, fields.get(19)?.parse().ok()?))
}

/// For a process gone before it could be read: the name the kernel gave.
pub fn from_comm(pid: u32, comm: &str, start_time: u64) -> ProcessInfo {
    ProcessInfo { pid, start_time, cmdline: vec![comm.to_owned()], ..Default::default() }
}

/// `start_ns`: nanoseconds since boot, as the kernel counts them; in the ticks of `/proc`.
pub fn ticks(start_ns: u64) -> u64 {
    // SAFETY: plain query of a constant.
    let per_second = unsafe { libc::sysconf(libc::_SC_CLK_TCK) }.max(1) as u64;
    start_ns / (1_000_000_000 / per_second)
}

fn docker_name(cgroup: &str) -> Option<String> {
    let leaf = cgroup.rsplit('/').next()?;
    let id = leaf.strip_prefix("docker-")?.strip_suffix(".scope")?;
    let config = Path::new("/var/lib/docker/containers").join(id).join("config.v2.json");
    let value: serde_json::Value = serde_json::from_slice(&fs::read(config).ok()?).ok()?;
    Some(value.get("Name")?.as_str()?.trim_start_matches('/').to_owned())
}

fn user_name(uid: u32) -> String {
    let mut buffer = vec![0 as libc::c_char; 4096];
    // SAFETY: zeroed passwd is a valid out value; the buffer outlives the call and its result.
    unsafe {
        let mut entry: libc::passwd = std::mem::zeroed();
        let mut found = std::ptr::null_mut();
        let status = libc::getpwuid_r(uid, &mut entry, buffer.as_mut_ptr(), buffer.len(), &mut found);
        if status == 0 && !found.is_null() && !entry.pw_name.is_null() {
            return std::ffi::CStr::from_ptr(entry.pw_name).to_string_lossy().into_owned();
        }
    }
    uid.to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_this_process() {
        let me = read(std::process::id()).unwrap();
        assert_eq!(me.exe, std::env::current_exe().unwrap());
        assert_eq!(me.ppid, std::os::unix::process::parent_id());
        assert!(me.start_time > 0);
        assert!(!me.user.is_empty() && me.user.parse::<u32>().is_err(), "{}", me.user);
        assert!(me.cgroup.starts_with('/'), "{}", me.cgroup);
    }

    #[test]
    fn the_start_time_alone_matches_the_full_read() {
        assert_eq!(start_time(std::process::id()), read(std::process::id()).map(|p| p.start_time));
    }

    #[test]
    fn a_missing_process_is_none() {
        assert!(read(u32::MAX - 1).is_none());
        assert!(start_time(u32::MAX - 1).is_none());
    }
}
