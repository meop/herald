// answers a one-shot mdns query to the querier's own port, as RFC 6762 §6.7 asks: windows' own responder answers it
// only by multicast, which such a querier never hears
//
// and, given an address to listen on, answers plain dns for the names of others. windows' own mdns stores an address
// from an additional section, where a mac puts it, in a form that fails every lookup of that type until the ttl is out,
// even after a good answer, so its lookups have to go around it
use crate::plain::{self, Server};
use crate::resolve::Resolver;
use crate::{addr, dns};
use socket2::{Domain, Protocol, SockAddr, Socket, Type};
use std::io;
use std::mem::MaybeUninit;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4, SocketAddrV6};
use std::sync::Arc;
use std::thread;
use std::time::{Duration, Instant};

const PORT: u16 = 5353;
const GROUP_V4: Ipv4Addr = Ipv4Addr::new(224, 0, 0, 251);
const GROUP_V6: Ipv6Addr = Ipv6Addr::new(0xff02, 0, 0, 0, 0, 0, 0, 0xfb);
// interfaces come and go (dhcp, vpns, a cable): their groups are joined again this often
const REJOIN: Duration = Duration::from_secs(30);

pub fn run(listen: Option<&str>) -> io::Result<()> {
    let resolver = Arc::new(Resolver::default());
    let server = listen.map(Server::bind).transpose()?;
    thread::scope(|s| {
        let v4 = s.spawn(|| serve(Family::V4, &resolver));
        let v6 = s.spawn(|| serve(Family::V6, &resolver));
        if let Some(server) = server {
            let resolver = Arc::clone(&resolver);
            if let Err(e) = server.run(move |packet| reply(packet, &resolver)) {
                eprintln!("herald: respond: dns: {e}");
            }
        }
        for (family, handle) in [("v4", v4), ("v6", v6)] {
            if let Ok(Err(e)) = handle.join() {
                eprintln!("herald: respond: {family}: {e}");
            }
        }
        Ok(())
    })
}

fn reply(packet: &[u8], resolver: &Resolver) -> Option<Vec<u8>> {
    let rtypes = [dns::TYPE_A, dns::TYPE_AAAA];
    plain::reply(packet, "local", &rtypes, |name, rtype| {
        let (ifaces, v6) = (addr::ifaces(), rtype == dns::TYPE_AAAA);
        let found = if name == host() {
            let mut own = addr::all(&ifaces);
            own.retain(|ip| ip.is_ipv6() == v6);
            Some(own)
        } else {
            let on: Vec<u32> = ifaces.iter().map(|i| i.index).collect();
            resolver.lookup(name, v6, &on, || ask(&ifaces, name))
        };
        // plain::reply shortens it
        Ok(found.map(|found| found.into_iter().map(|ip| (ip, u32::MAX)).collect()))
    })
}

// over both families: systemd-resolved gives only the addresses of the one it was asked over
fn ask(ifaces: &[addr::Iface], name: &str) {
    let question = dns::ask_group(name);
    for i in ifaces {
        if let Some(&(ip, _)) = i.v4.first() {
            let _ = ask_v4(ip, &question);
        }
        if !i.v6.is_empty() {
            let _ = ask_v6(i.index, &question);
        }
    }
}

// from 5353, so the answer is multicast and serve hears it
fn ask_v4(ip: Ipv4Addr, question: &[u8]) -> io::Result<()> {
    let socket = shared(Domain::IPV4)?;
    socket.bind(&SocketAddrV4::new(ip, PORT).into())?;
    socket.set_multicast_if_v4(&ip)?;
    socket.set_multicast_ttl_v4(255)?;
    socket.send_to(question, &SocketAddrV4::new(GROUP_V4, PORT).into())?;
    Ok(())
}

fn ask_v6(index: u32, question: &[u8]) -> io::Result<()> {
    let socket = shared(Domain::IPV6)?;
    socket.set_only_v6(true)?;
    socket.bind(&SocketAddrV6::new(Ipv6Addr::UNSPECIFIED, PORT, 0, 0).into())?;
    socket.set_multicast_if_v6(index)?;
    socket.set_multicast_hops_v6(255)?;
    socket.send_to(
        question,
        &SocketAddrV6::new(GROUP_V6, PORT, 0, index).into(),
    )?;
    Ok(())
}

// the os responder holds 5353 too
fn shared(domain: Domain) -> io::Result<Socket> {
    let socket = Socket::new(domain, Type::DGRAM, Some(Protocol::UDP))?;
    socket.set_reuse_address(true)?;
    #[cfg(unix)]
    socket.set_reuse_port(true)?;
    Ok(socket)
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
    let socket = shared(domain)?;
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

fn serve(family: Family, resolver: &Resolver) -> io::Result<()> {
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
            if let Some(iface) = addr::on(&ifaces, ip, scope)
                && let Some(response) = dns::parse_response(packet)
            {
                resolver.learn(iface.index, &response);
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
