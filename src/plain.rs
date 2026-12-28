//! A plain dns server for the hosts of one domain, over UDP and TCP.

use crate::dns;
use std::io::{self, Read, Write};
use std::net::{IpAddr, TcpListener, TcpStream, UdpSocket};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::thread;
use std::time::Duration;

// a network's addresses come from dhcp, so a client asks again soon
const TTL: u32 = 10;
const TCP_IDLE: Duration = Duration::from_secs(10);
// queries answered at once, each a thread that may wait on mdns; one past these is dropped, and its client asks again
const LOOKUPS: usize = 64;
const CONNECTIONS: usize = 16;

// a place among at most `max` taken at once, given back when dropped
struct Slot(&'static AtomicUsize);

impl Slot {
    fn take(count: &'static AtomicUsize, max: usize) -> Option<Slot> {
        count
            .try_update(Ordering::AcqRel, Ordering::Acquire, |n| {
                (n < max).then_some(n + 1)
            })
            .ok()
            .map(|_| Slot(count))
    }
}

impl Drop for Slot {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::AcqRel);
    }
}

static LOOKING: AtomicUsize = AtomicUsize::new(0);
static CONNECTED: AtomicUsize = AtomicUsize::new(0);

pub struct Server {
    udp: UdpSocket,
    tcp: TcpListener,
}

impl Server {
    pub fn bind(listen: &str) -> io::Result<Server> {
        Ok(Server {
            udp: UdpSocket::bind(listen)?,
            tcp: TcpListener::bind(listen)?,
        })
    }

    pub fn run(
        self,
        reply: impl Fn(&[u8]) -> Option<Vec<u8>> + Send + Sync + 'static,
    ) -> io::Result<()> {
        let (udp, reply) = (Arc::new(self.udp), Arc::new(reply));
        let tcp_reply = Arc::clone(&reply);
        thread::spawn(move || {
            for stream in self.tcp.incoming().flatten() {
                let Some(slot) = Slot::take(&CONNECTED, CONNECTIONS) else {
                    continue;
                };
                let reply = Arc::clone(&tcp_reply);
                thread::spawn(move || {
                    let _ = serve_tcp(stream, &*reply);
                    drop(slot);
                });
            }
        });
        let mut buf = [0u8; 4096];
        loop {
            let (len, from) = match udp.recv_from(&mut buf) {
                Ok(got) => got,
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                // windows reports an earlier send's icmp port unreachable on the next receive
                Err(e) if e.kind() == io::ErrorKind::ConnectionReset => continue,
                Err(e) => return Err(e),
            };
            let Some(slot) = Slot::take(&LOOKING, LOOKUPS) else {
                continue;
            };
            let packet = buf[..len].to_vec();
            let (udp, reply) = (Arc::clone(&udp), Arc::clone(&reply));
            thread::spawn(move || {
                if let Some(out) = reply(&packet) {
                    let _ = udp.send_to(&out, from);
                }
                drop(slot);
            });
        }
    }
}

fn serve_tcp(mut stream: TcpStream, reply: impl Fn(&[u8]) -> Option<Vec<u8>>) -> io::Result<()> {
    stream.set_read_timeout(Some(TCP_IDLE))?;
    stream.set_write_timeout(Some(TCP_IDLE))?;
    loop {
        let mut len = [0u8; 2];
        stream.read_exact(&mut len)?;
        let mut packet = vec![0u8; u16::from_be_bytes(len) as usize];
        stream.read_exact(&mut packet)?;
        let Some(out) = reply(&packet) else {
            return Ok(());
        };
        stream.write_all(&(out.len() as u16).to_be_bytes())?;
        stream.write_all(&out)?;
    }
}

/// The reply to a plain dns query, none for what is not a query. `lookup` gives a host's addresses of one of `rtypes`,
/// none of them when it has only others, and `None` when there is no such host.
pub fn reply(
    packet: &[u8],
    domain: &str,
    rtypes: &[u16],
    lookup: impl Fn(&str, u16) -> io::Result<Option<Vec<(IpAddr, u32)>>>,
) -> Option<Vec<u8>> {
    let query = dns::parse(packet)?;
    let [q] = &query.questions[..] else {
        return Some(dns::answer(&query, dns::FORMERR, &[]));
    };
    let domain: Vec<&str> = domain.trim_end_matches('.').split('.').collect();
    let host = match &q.labels[..] {
        [host, rest @ ..]
            if rest.len() == domain.len()
                && rest
                    .iter()
                    .zip(&domain)
                    .all(|(a, b)| a.eq_ignore_ascii_case(b))
                && is_label(host)
                && q.qclass == 1 =>
        {
            host
        }
        _ => return Some(dns::answer(&query, dns::REFUSED, &[])),
    };
    if !rtypes.contains(&q.qtype) {
        return Some(dns::answer(&query, dns::NOERROR, &[]));
    }
    let out = match lookup(&host.to_ascii_lowercase(), q.qtype) {
        Ok(None) => dns::answer(&query, dns::NXDOMAIN, &[]),
        Ok(Some(found)) => {
            let found: Vec<_> = found
                .into_iter()
                .map(|(ip, ttl)| (ip, ttl.min(TTL)))
                .collect();
            dns::answer(&query, dns::NOERROR, &found)
        }
        Err(_) => dns::answer(&query, dns::SERVFAIL, &[]),
    };
    Some(out)
}

// a hostname's label, as RFC 1123 has it
fn is_label(label: &str) -> bool {
    (1..=63).contains(&label.len())
        && label
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-')
        && !label.starts_with('-')
        && !label.ends_with('-')
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::dns::{TYPE_A, TYPE_AAAA};

    fn asked(rtype: u16, found: Option<Vec<(IpAddr, u32)>>) -> (u16, Vec<dns::Record>) {
        let mut query = b"\x12\x34\0\0\0\x01\0\0\0\0\0\0\x05metal\x05local\0".to_vec();
        query.extend(rtype.to_be_bytes());
        query.extend([0, 1]);
        let out = reply(&query, "local", &[TYPE_A, TYPE_AAAA], |host, asked| {
            assert_eq!((host, asked), ("metal", rtype));
            Ok(found.clone())
        })
        .unwrap();
        let rcode = u16::from_be_bytes([out[2], out[3]]) & 0xf;
        (rcode, dns::parse_response(&out).unwrap().records)
    }

    #[test]
    fn gives_v6_addresses_as_aaaa_records() {
        let ip: IpAddr = "fd36::49".parse().unwrap();
        let (rcode, records) = asked(TYPE_AAAA, Some(vec![(ip, 4500)]));
        assert_eq!((rcode, records.len()), (dns::NOERROR, 1));
        assert_eq!((records[0].rtype, records[0].ttl), (TYPE_AAAA, 10));
        assert_eq!(
            dns::address_of(&records[0]),
            Some(("metal.local".into(), ip))
        );
    }

    #[test]
    fn tells_a_host_without_the_type_from_no_host() {
        assert_eq!(asked(TYPE_AAAA, Some(vec![])), (dns::NOERROR, vec![]));
        assert_eq!(asked(TYPE_AAAA, None), (dns::NXDOMAIN, vec![]));
    }

    #[test]
    fn gives_up_a_slot_when_done_and_none_past_the_limit() {
        static COUNT: AtomicUsize = AtomicUsize::new(0);
        let a = Slot::take(&COUNT, 2).unwrap();
        let b = Slot::take(&COUNT, 2).unwrap();
        assert!(Slot::take(&COUNT, 2).is_none());
        drop(a);
        assert!(Slot::take(&COUNT, 2).is_some());
        drop(b);
        assert_eq!(COUNT.load(Ordering::Acquire), 0);
    }
}
