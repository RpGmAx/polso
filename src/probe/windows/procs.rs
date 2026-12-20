//! What a Windows process is: its program file and description, command line, owner and services.

use std::collections::HashMap;
use std::ffi::{OsString, c_void};
use std::os::windows::ffi::{OsStrExt, OsStringExt};
use std::path::{Path, PathBuf};

use windows_sys::Wdk::System::Threading::{NtQueryInformationProcess, ProcessBasicInformation, ProcessCommandLineInformation};
use windows_sys::Win32::Foundation::{CloseHandle, FILETIME, HANDLE, LocalFree, UNICODE_STRING};
use windows_sys::Win32::Security::{GetTokenInformation, LookupAccountSidW, TOKEN_QUERY, TOKEN_USER, TokenUser};
use windows_sys::Win32::Storage::FileSystem::{GetFileVersionInfoSizeW, GetFileVersionInfoW, VerQueryValueW};
use windows_sys::Win32::System::Services::{
    CloseServiceHandle, ENUM_SERVICE_STATUS_PROCESSW, EnumServicesStatusExW, OpenSCManagerW, SC_ENUM_PROCESS_INFO, SC_MANAGER_ENUMERATE_SERVICE,
    SERVICE_ACTIVE, SERVICE_WIN32,
};
use windows_sys::Win32::System::Threading::{
    GetProcessTimes, OpenProcess, OpenProcessToken, PROCESS_BASIC_INFORMATION, PROCESS_NAME_WIN32, PROCESS_QUERY_LIMITED_INFORMATION,
    QueryFullProcessImageNameW,
};
use windows_sys::Win32::UI::Shell::CommandLineToArgvW;

use crate::model::proto::ProcessInfo;

/// The kernel's own process; its traffic is also reported under the idle process, pid 0.
pub const SYSTEM: u32 = 4;

struct Handle(HANDLE);

impl Drop for Handle {
    fn drop(&mut self) {
        // SAFETY: a handle this program opened and closes once.
        unsafe { CloseHandle(self.0) };
    }
}

fn open(pid: u32) -> Option<Handle> {
    // SAFETY: plain system call.
    let handle = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid) };
    (!handle.is_null()).then_some(Handle(handle))
}

fn wide(text: &str) -> Vec<u16> {
    std::ffi::OsStr::new(text).encode_wide().chain([0]).collect()
}

fn from_wide(text: &[u16]) -> String {
    OsString::from_wide(text).to_string_lossy().into_owned()
}

/// # Safety
/// `text` is a null-terminated UTF-16 string.
unsafe fn from_pointer(text: *const u16) -> String {
    // SAFETY: the caller's promise.
    let length = (0..).take_while(|&i| unsafe { *text.add(i) } != 0).count();
    // SAFETY: as above, `length` units before the terminator.
    from_wide(unsafe { std::slice::from_raw_parts(text, length) })
}

fn created(process: &Handle) -> Option<u64> {
    // SAFETY: zeroed FILETIMEs are valid, and filled by the call.
    let mut times: [FILETIME; 4] = unsafe { std::mem::zeroed() };
    let [creation, exit, kernel, user] = &mut times;
    // SAFETY: four valid out-pointers.
    let ok = unsafe { GetProcessTimes(process.0, creation, exit, kernel, user) } != 0;
    ok.then(|| (u64::from(times[0].dwHighDateTime) << 32) | u64::from(times[0].dwLowDateTime))
}

/// When the process now holding `pid` started: tells a reused pid from the process described before.
pub fn start_time(pid: u32) -> Option<u64> {
    created(&open(pid)?)
}

fn image(process: &Handle) -> Option<PathBuf> {
    let mut buffer = vec![0u16; 32_768];
    let mut length = buffer.len() as u32;
    // SAFETY: the buffer and its length in UTF-16 units.
    let ok = unsafe { QueryFullProcessImageNameW(process.0, PROCESS_NAME_WIN32, buffer.as_mut_ptr(), &mut length) } != 0;
    ok.then(|| PathBuf::from(OsString::from_wide(&buffer[..length as usize])))
}

/// `NtQueryInformationProcess` into a buffer of the size it asks for.
fn query(process: &Handle, class: i32) -> Option<Vec<u64>> {
    let mut needed = 0u32;
    // SAFETY: a zero-length query only reports the size needed.
    unsafe { NtQueryInformationProcess(process.0, class, std::ptr::null_mut(), 0, &mut needed) };
    let size = (needed as usize).max(size_of::<PROCESS_BASIC_INFORMATION>());
    let mut buffer = vec![0u64; size.div_ceil(8)];
    // SAFETY: the buffer and its size in bytes.
    let status = unsafe { NtQueryInformationProcess(process.0, class, buffer.as_mut_ptr().cast(), (buffer.len() * 8) as u32, &mut needed) };
    (status >= 0).then_some(buffer)
}

fn parent(process: &Handle) -> u32 {
    query(process, ProcessBasicInformation)
        // SAFETY: the buffer holds a PROCESS_BASIC_INFORMATION.
        .map(|b| unsafe { (*b.as_ptr().cast::<PROCESS_BASIC_INFORMATION>()).InheritedFromUniqueProcessId } as u32)
        .unwrap_or(0)
}

fn command_line(process: &Handle) -> Vec<String> {
    let Some(buffer) = query(process, ProcessCommandLineInformation) else { return Vec::new() };
    // SAFETY: the buffer starts with a UNICODE_STRING pointing into the buffer.
    let line = unsafe {
        let text = &*buffer.as_ptr().cast::<UNICODE_STRING>();
        if text.Buffer.is_null() || text.Length == 0 {
            return Vec::new();
        }
        std::slice::from_raw_parts(text.Buffer, usize::from(text.Length) / 2).to_vec()
    };
    let line: Vec<u16> = line.into_iter().chain([0]).collect();
    let mut count = 0;
    // SAFETY: a null-terminated, non-empty line (an empty one would give this program's own path).
    let arguments = unsafe { CommandLineToArgvW(line.as_ptr(), &mut count) };
    if arguments.is_null() {
        return Vec::new();
    }
    // SAFETY: `count` null-terminated strings, freed once with LocalFree.
    let found = (0..count as usize).map(|i| unsafe { from_pointer(*arguments.add(i)) }).collect();
    // SAFETY: as above.
    unsafe { LocalFree(arguments.cast()) };
    found
}

fn owner(process: &Handle) -> String {
    let mut token: HANDLE = std::ptr::null_mut();
    // SAFETY: plain system call with an out-pointer.
    if unsafe { OpenProcessToken(process.0, TOKEN_QUERY, &mut token) } == 0 {
        return String::new();
    }
    let token = Handle(token);
    let mut needed = 0u32;
    // SAFETY: a zero-length query only reports the size needed.
    unsafe { GetTokenInformation(token.0, TokenUser, std::ptr::null_mut(), 0, &mut needed) };
    let mut buffer = vec![0u64; (needed as usize).div_ceil(8).max(1)];
    // SAFETY: the buffer and its size in bytes.
    if unsafe { GetTokenInformation(token.0, TokenUser, buffer.as_mut_ptr().cast(), (buffer.len() * 8) as u32, &mut needed) } == 0 {
        return String::new();
    }
    // SAFETY: the buffer holds a TOKEN_USER.
    let sid = unsafe { (*buffer.as_ptr().cast::<TOKEN_USER>()).User.Sid };
    let (mut name, mut domain) = (vec![0u16; 256], vec![0u16; 256]);
    let (mut name_length, mut domain_length, mut kind) = (256u32, 256u32, 0);
    // SAFETY: two buffers and their lengths in UTF-16 units.
    let ok = unsafe {
        LookupAccountSidW(std::ptr::null(), sid, name.as_mut_ptr(), &mut name_length, domain.as_mut_ptr(), &mut domain_length, &mut kind)
    } != 0;
    if ok { from_wide(&name[..name_length as usize]) } else { String::new() }
}

/// The description Explorer and Task Manager show, from the file's version resource.
fn file_description(path: &Path) -> Option<String> {
    let path: Vec<u16> = path.as_os_str().encode_wide().chain([0]).collect();
    // SAFETY: a null-terminated path.
    let size = unsafe { GetFileVersionInfoSizeW(path.as_ptr(), std::ptr::null_mut()) };
    if size == 0 {
        return None;
    }
    let mut block = vec![0u64; (size as usize).div_ceil(8)];
    // SAFETY: the buffer and its size in bytes.
    if unsafe { GetFileVersionInfoW(path.as_ptr(), 0, size, block.as_mut_ptr().cast()) } == 0 {
        return None;
    }
    let value = |key: &str| -> Option<(*const c_void, u32)> {
        let (mut found, mut length) = (std::ptr::null_mut(), 0u32);
        // SAFETY: a version block read above and a null-terminated key.
        let ok = unsafe { VerQueryValueW(block.as_ptr().cast(), wide(key).as_ptr(), &mut found, &mut length) } != 0;
        (ok && !found.is_null() && length > 0).then_some((found.cast_const(), length))
    };
    let language = value(r"\VarFileInfo\Translation")
        // SAFETY: a translation entry is two u16: language, then code page.
        .map(|(p, _)| unsafe { (*p.cast::<u16>(), *p.cast::<u16>().add(1)) })
        .map_or_else(|| "040904b0".to_owned(), |(language, page)| format!("{language:04x}{page:04x}"));
    let (text, _) = value(&format!(r"\StringFileInfo\{language}\FileDescription"))?;
    // SAFETY: a null-terminated string inside the block.
    let text = unsafe { from_pointer(text.cast()) };
    let text = text.trim();
    (!text.is_empty()).then(|| text.to_owned())
}

/// Display names of the services running in `pid`, sorted.
fn services(pid: u32) -> Vec<String> {
    // SAFETY: plain system call.
    let manager = unsafe { OpenSCManagerW(std::ptr::null(), std::ptr::null(), SC_MANAGER_ENUMERATE_SERVICE) };
    if manager.is_null() {
        return Vec::new();
    }
    let mut found = Vec::new();
    let (mut needed, mut count, mut resume) = (0u32, 0u32, 0u32);
    let mut buffer: Vec<u64> = Vec::new();
    for _ in 0..4 {
        // SAFETY: the buffer and its size in bytes; strings point into it.
        let ok = unsafe {
            EnumServicesStatusExW(
                manager,
                SC_ENUM_PROCESS_INFO,
                SERVICE_WIN32,
                SERVICE_ACTIVE,
                buffer.as_mut_ptr().cast(),
                (buffer.len() * 8) as u32,
                &mut needed,
                &mut count,
                &mut resume,
                std::ptr::null(),
            )
        } != 0;
        let entries = buffer.as_ptr().cast::<ENUM_SERVICE_STATUS_PROCESSW>();
        for i in 0..count as usize {
            // SAFETY: `count` entries were written at the start of the buffer.
            let entry = unsafe { &*entries.add(i) };
            if entry.ServiceStatusProcess.dwProcessId == pid {
                // SAFETY: a null-terminated string inside the buffer.
                found.push(unsafe { from_pointer(entry.lpDisplayName) });
            }
        }
        if ok {
            break;
        }
        buffer = vec![0u64; (needed as usize).div_ceil(8) + 1];
    }
    // SAFETY: the handle opened above.
    unsafe { CloseServiceHandle(manager) };
    found.sort();
    found
}

/// Describes processes, reading each program file's description once.
#[derive(Default)]
pub struct Describer {
    descriptions: HashMap<PathBuf, Option<String>>,
}

impl Describer {
    pub fn describe(&mut self, pid: u32) -> Option<ProcessInfo> {
        if pid == SYSTEM || pid == 0 {
            return Some(ProcessInfo { pid: SYSTEM, cmdline: vec!["System".to_owned()], ..Default::default() });
        }
        let process = open(pid)?;
        let exe = image(&process).unwrap_or_default();
        let description = match self.descriptions.get(&exe) {
            Some(known) => known.clone(),
            None => {
                let found = file_description(&exe);
                self.descriptions.insert(exe.clone(), found.clone());
                found
            }
        };
        let is_svchost = exe.file_name().is_some_and(|n| n.eq_ignore_ascii_case("svchost.exe"));
        Some(ProcessInfo {
            pid,
            ppid: parent(&process),
            start_time: created(&process).unwrap_or_default(),
            cmdline: command_line(&process),
            user: owner(&process),
            services: if is_svchost { services(pid) } else { Vec::new() },
            description,
            exe,
            ..Default::default()
        })
    }
}
