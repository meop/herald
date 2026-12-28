// answers a one-shot mdns query to the querier's own port, as RFC 6762 §6.7 asks: windows' own responder answers it
// only by multicast, which such a querier never hears
//
// and mends windows' own lookups of other hosts. an address it was given in an additional section, as a mac gives it,
// windows stores in a form that fails every lookup of that type (WSANO_RECOVERY) until the ttl is out. it takes the first
// answer it hears, so one from here, with the address in the answer section, comes before the network's. a name not
// heard before is answered by the network, so windows is made to ask for it again
use crate::heard::{Again, Heard};
use crate::{addr, dns};
use socket2::{Domain, Protocol, SockAddr, Socket, Type};
use std::io;
use std::mem::MaybeUninit;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4, SocketAddrV6};
use std::sync::{Mutex, PoisonError};
use std::thread;
use std::time::{Duration, Instant};

const PORT: u16 = 5353;
const GROUP_V4: Ipv4Addr = Ipv4Addr::new(224, 0, 0, 251);
const GROUP_V6: Ipv6Addr = Ipv6Addr::new(0xff02, 0, 0, 0, 0, 0, 0, 0xfb);
// interfaces come and go (dhcp, vpns, a cable): their groups are joined again this often
const REJOIN: Duration = Duration::from_secs(30);

pub fn run() {
    let heard = Mutex::new(Heard::default());
    thread::scope(|s| {
        let v4 = s.spawn(|| serve(Family::V4, &heard));
        let v6 = s.spawn(|| serve(Family::V6, &heard));
        for (family, handle) in [("v4", v4), ("v6", v6)] {
            if let Ok(Err(e)) = handle.join() {
                eprintln!("herald: respond: {family}: {e}");
            }
        }
    });
}

#[derive(Clone, Copy)]
enum Family {
    V4,
    V6,
}

fn bind(family: Family) -> io::Result<Socket> {
    let (domain, addr): (Domain, SocketAddr) = match family {
        Family::V4 => (
            Domain::IPV4,
            SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, PORT).into(),
        ),
        Family::V6 => (
            Domain::IPV6,
            SocketAddrV6::new(Ipv6Addr::UNSPECIFIED, PORT, 0, 0).into(),
        ),
    };
    let socket = Socket::new(domain, Type::DGRAM, Some(Protocol::UDP))?;
    // the os responder holds 5353 too
    socket.set_reuse_address(true)?;
    #[cfg(unix)]
    socket.set_reuse_port(true)?;
    if let Family::V6 = family {
        socket.set_only_v6(true)?;
    }
    socket.bind(&addr.into())?;
    socket.set_read_timeout(Some(REJOIN))?;
    Ok(socket)
}

fn join(socket: &Socket, family: Family, ifaces: &[addr::Iface]) {
    for i in ifaces {
        // joining a group already joined fails, and is what every pass after the first does
        let _ = match family {
            Family::V4 => match i.v4.first() {
                Some((ip, _)) => socket.join_multicast_v4(&GROUP_V4, ip),
                None => continue,
            },
            Family::V6 if !i.v6.is_empty() => socket.join_multicast_v6(&GROUP_V6, i.index),
            Family::V6 => continue,
        };
    }
}

fn serve(family: Family, heard: &Mutex<Heard>) -> io::Result<()> {
    let socket = bind(family)?;
    let host = host();
    let mut ifaces = addr::ifaces();
    join(&socket, family, &ifaces);
    let mut joined = Instant::now();
    let mut buf = [MaybeUninit::<u8>::uninit(); 9000];
    loop {
        if joined.elapsed() >= REJOIN {
            ifaces = addr::ifaces();
            join(&socket, family, &ifaces);
            joined = Instant::now();
        }
        let (len, from) = match socket.recv_from(&mut buf) {
            Ok(got) => got,
            Err(e)
                if matches!(
                    e.kind(),
                    io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
                ) =>
            {
                continue;
            }
            // windows reports an earlier send's icmp port unreachable on the next receive
            Err(e) if e.kind() == io::ErrorKind::ConnectionReset => continue,
            Err(e) => return Err(e),
        };
        let Some((ip, port, scope)) = source(&from) else {
            continue;
        };
        // SAFETY: recv_from wrote the first len bytes
        let packet = unsafe { std::slice::from_raw_parts(buf.as_ptr().cast::<u8>(), len) };
        if port == PORT {
            if let Some(iface) = addr::on(&ifaces, ip, scope) {
                overhear(packet, iface, ip, &host, heard);
            }
            continue;
        }
        let Some(query) = dns::parse(packet) else {
            continue;
        };
        let (v4, v6) = addr::answers(&ifaces, ip, scope);
        if let Some(reply) = dns::reply(&query, &host, &v4, &v6) {
            let _ = socket.send_to(&reply, &from);
        }
    }
}

fn overhear(packet: &[u8], iface: &addr::Iface, from: IpAddr, host: &str, heard: &Mutex<Heard>) {
    let mut heard = heard.lock().unwrap_or_else(PoisonError::into_inner);
    let now = Instant::now();
    if !addr::is_own(iface, from) {
        if let Some(response) = dns::parse_response(packet) {
            for again in heard.learn(iface.index, &response, host, now) {
                // waits for an answer, which this thread is to give
                thread::spawn(move || look_up(&again));
            }
        }
        return;
    }
    // windows asks over v6 too, and one answer is enough
    if let IpAddr::V4(ip) = from
        && let Some(query) = dns::parse(packet)
        && let Some(answer) = heard.answer(iface.index, &query, now)
    {
        let _ = tell_this_host(ip, &answer);
    }
}

// a lookup past windows' cache puts what it finds in the cache
#[cfg(windows)]
fn look_up(again: &Again) {
    use windows_sys::Win32::NetworkManagement::Dns::{
        DNS_QUERY_BYPASS_CACHE, DnsFree, DnsFreeRecordList, DnsQuery_W,
    };
    let name: Vec<u16> = again.name.encode_utf16().chain([0]).collect();
    for &rtype in &again.rtypes {
        let mut records = std::ptr::null_mut();
        // SAFETY: name ends in a nul and outlives the call, and the records it gives are freed once
        unsafe {
            DnsQuery_W(
                name.as_ptr(),
                rtype,
                DNS_QUERY_BYPASS_CACHE,
                std::ptr::null_mut(),
                &mut records,
                std::ptr::null_mut(),
            );
            if !records.is_null() {
                DnsFree(records.cast(), DnsFreeRecordList);
            }
        }
    }
}

#[cfg(not(windows))]
fn look_up(_: &Again) {}

// a ttl of 0 keeps it off the network, where these names are other hosts' to answer for
fn tell_this_host(ip: Ipv4Addr, packet: &[u8]) -> io::Result<()> {
    let socket = Socket::new(Domain::IPV4, Type::DGRAM, Some(Protocol::UDP))?;
    socket.set_reuse_address(true)?;
    #[cfg(unix)]
    socket.set_reuse_port(true)?;
    socket.bind(&SocketAddrV4::new(ip, PORT).into())?;
    socket.set_multicast_if_v4(&ip)?;
    socket.set_multicast_ttl_v4(0)?;
    socket.set_multicast_loop_v4(true)?;
    socket.send_to(packet, &SocketAddrV4::new(GROUP_V4, PORT).into())?;
    Ok(())
}

fn source(from: &SockAddr) -> Option<(IpAddr, u16, u32)> {
    match from.as_socket()? {
        SocketAddr::V4(a) => Some((IpAddr::V4(*a.ip()), a.port(), 0)),
        SocketAddr::V6(a) => Some((IpAddr::V6(*a.ip()), a.port(), a.scope_id())),
    }
}

// the name the os responder answers to: the hostname's first label
fn host() -> String {
    let name = gethostname::gethostname().to_string_lossy().into_owned();
    name.split('.')
        .next()
        .unwrap_or_default()
        .to_ascii_lowercase()
}
