// stands in for the mdns a host or a network lacks
#![cfg_attr(windows, windows_subsystem = "windows")]

mod addr;
mod dns;
mod gateway;
mod heard;
mod plain;
#[cfg(unix)]
mod reflect;
mod resolve;
mod respond;
#[cfg(windows)]
mod service;

use std::process::ExitCode;

const USAGE: &str = "\
usage: herald <job>

  respond [<listen>]            answer one-shot mdns queries for this host's name, and, given an address, plain dns
                                there for the .local names of others
  reflect <outside> <inside>... carry address questions for .local names from the networks behind this host's
                                nat, by interface, out to the one it is on, and their answers back in
  gateway <listen> <domain> <interface>
                                answer plain dns for <host>.<domain> with the address <host>.local has on the
                                interface's network
";

fn main() -> ExitCode {
    // no window of its own, so a task at logon opens none; run from a terminal, it writes to that terminal's
    #[cfg(windows)]
    // SAFETY: takes no pointers, and fails harmlessly when there is no parent console
    unsafe {
        windows_sys::Win32::System::Console::AttachConsole(
            windows_sys::Win32::System::Console::ATTACH_PARENT_PROCESS,
        );
    }
    let args: Vec<String> = std::env::args().skip(1).collect();
    match args.iter().map(String::as_str).collect::<Vec<_>>()[..] {
        ["respond"] | ["respond", _] => {
            #[cfg(windows)]
            service::run(respond);
            respond()
        }
        ["reflect", _, _, ..] => reflect(&args[1..]),
        ["gateway", listen, domain, iface] => {
            if let Err(e) = gateway::run(listen, domain, iface) {
                eprintln!("herald: gateway: {e}");
            }
            ExitCode::FAILURE
        }
        ["-h" | "--help" | "help"] => {
            print!("{USAGE}");
            ExitCode::SUCCESS
        }
        _ => {
            eprint!("{USAGE}");
            ExitCode::from(2)
        }
    }
}

fn respond() -> ExitCode {
    if let Err(e) = respond::run(std::env::args().nth(2).as_deref()) {
        eprintln!("herald: respond: {e}");
    }
    ExitCode::FAILURE
}

#[cfg(unix)]
fn reflect(names: &[String]) -> ExitCode {
    if let Err(e) = reflect::run(names) {
        eprintln!("herald: reflect: {e}");
    }
    ExitCode::FAILURE
}

#[cfg(not(unix))]
fn reflect(_: &[String]) -> ExitCode {
    eprintln!("herald: reflect runs on macos and linux");
    ExitCode::from(2)
}
