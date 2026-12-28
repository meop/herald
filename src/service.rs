//! Runs a job as a Windows service.

use std::ffi::c_void;
use std::process::{ExitCode, exit};
use std::sync::OnceLock;
use windows_sys::Win32::Foundation::{ERROR_CALL_NOT_IMPLEMENTED, NO_ERROR};
use windows_sys::Win32::System::Services::{
    RegisterServiceCtrlHandlerExW, SERVICE_ACCEPT_SHUTDOWN, SERVICE_ACCEPT_STOP,
    SERVICE_CONTROL_INTERROGATE, SERVICE_CONTROL_SHUTDOWN, SERVICE_CONTROL_STOP, SERVICE_RUNNING,
    SERVICE_STATUS, SERVICE_STATUS_HANDLE, SERVICE_STOPPED, SERVICE_TABLE_ENTRYW,
    SERVICE_WIN32_OWN_PROCESS, SetServiceStatus, StartServiceCtrlDispatcherW,
};

static JOB: OnceLock<fn() -> ExitCode> = OnceLock::new();
// a handle is a pointer, which a static cannot hold
static STATUS: OnceLock<usize> = OnceLock::new();

/// Runs `job` and does not return when windows started this process as a service; else returns at once.
pub fn run(job: fn() -> ExitCode) {
    let _ = JOB.set(job);
    // a service with a process of its own is not looked up by name
    let mut name = [0u16];
    let table = [
        SERVICE_TABLE_ENTRYW {
            lpServiceName: name.as_mut_ptr(),
            lpServiceProc: Some(service_main),
        },
        SERVICE_TABLE_ENTRYW::default(),
    ];
    // SAFETY: the table ends in an empty entry, and it and the name outlive the call
    if unsafe { StartServiceCtrlDispatcherW(table.as_ptr()) } != 0 {
        exit(0);
    }
}

unsafe extern "system" fn service_main(_: u32, _: *mut *mut u16) {
    let name = [0u16];
    // SAFETY: the name ends in a nul, and the handler takes no context
    let status =
        unsafe { RegisterServiceCtrlHandlerExW(name.as_ptr(), Some(control), std::ptr::null()) };
    let _ = STATUS.set(status as usize);
    report(SERVICE_RUNNING);
    if let Some(job) = JOB.get() {
        let _ = job();
    }
    // gone without a word of stopping, which windows takes for a crash and restarts
    exit(1);
}

unsafe extern "system" fn control(control: u32, _: u32, _: *mut c_void, _: *mut c_void) -> u32 {
    match control {
        SERVICE_CONTROL_STOP | SERVICE_CONTROL_SHUTDOWN => {
            // `run` ends the process, once windows has had this answer
            report(SERVICE_STOPPED);
            NO_ERROR
        }
        SERVICE_CONTROL_INTERROGATE => NO_ERROR,
        _ => ERROR_CALL_NOT_IMPLEMENTED,
    }
}

fn report(state: u32) {
    let Some(&handle) = STATUS.get() else {
        return;
    };
    let status = SERVICE_STATUS {
        dwServiceType: SERVICE_WIN32_OWN_PROCESS,
        dwCurrentState: state,
        dwControlsAccepted: SERVICE_ACCEPT_STOP | SERVICE_ACCEPT_SHUTDOWN,
        ..Default::default()
    };
    // SAFETY: the handle is the one windows gave for this service
    unsafe { SetServiceStatus(handle as SERVICE_STATUS_HANDLE, &status) };
}
