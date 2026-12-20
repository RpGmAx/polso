//! Windows counts every program only for an administrator, asked for with the system's own prompt.

use windows_sys::Win32::Foundation::{ERROR_CANCELLED, GetLastError};
use windows_sys::Win32::System::Com::{COINIT_APARTMENTTHREADED, COINIT_DISABLE_OLE1DDE, CoInitializeEx};
use windows_sys::Win32::UI::Shell::{IsUserAnAdmin, ShellExecuteW};
use windows_sys::Win32::UI::WindowsAndMessaging::SW_SHOWNORMAL;

pub fn is_admin() -> bool {
    // SAFETY: plain system call.
    unsafe { IsUserAnAdmin() != 0 }
}

/// Starts this program again as administrator. Blocks while Windows asks; false if the person
/// said no.
pub fn restart(arguments: &str) -> Result<bool, String> {
    let program = std::env::current_exe().map_err(|e| e.to_string())?;
    let wide = |text: &str| text.encode_utf16().chain([0]).collect::<Vec<u16>>();
    let program = wide(&program.to_string_lossy());
    // SAFETY: every text is NUL-terminated and outlives the call; this thread is ours.
    let (result, error) = unsafe {
        CoInitializeEx(std::ptr::null(), (COINIT_APARTMENTTHREADED | COINIT_DISABLE_OLE1DDE) as u32);
        let result = ShellExecuteW(
            std::ptr::null_mut(),
            wide("runas").as_ptr(),
            program.as_ptr(),
            wide(arguments).as_ptr(),
            std::ptr::null(),
            SW_SHOWNORMAL,
        );
        (result as isize, GetLastError())
    };
    match result > 32 {
        true => Ok(true),
        false if error == ERROR_CANCELLED => Ok(false),
        false => Err(std::io::Error::from_raw_os_error(error as i32).to_string()),
    }
}
