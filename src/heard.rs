//! The addresses other hosts gave for their names, for as long as they said to keep them.

use crate::dns::{self, Response};
use std::collections::HashMap;
use std::net::IpAddr;
use std::time::{Duration, Instant};

// more names than a home network has, so a flood of them cannot grow this without end
const NAMES: usize = 1024;
// RFC 6762 §10.2: a cache-flush record replaces those older than this, so one answer may span several packets
const FLUSH_AFTER: Duration = Duration::from_secs(1);

struct Address {
    ip: IpAddr,
    at: Instant,
    until: Instant,
}

// interface index and `.local` name
#[derive(Default)]
pub struct Heard(HashMap<(u32, String), Vec<Address>>);

impl Heard {
    /// Keeps the addresses in `response`, heard on `iface`.
    pub fn learn(&mut self, iface: u32, response: &Response, now: Instant) {
        self.0.retain(|_, addresses| {
            addresses.retain(|a| a.until > now);
            !addresses.is_empty()
        });
        for r in &response.records {
            let Some((name, ip)) = dns::address_of(r) else {
                continue;
            };
            let key = (iface, name);
            if !self.0.contains_key(&key) && self.0.len() >= NAMES {
                continue;
            }
            let addresses = self.0.entry(key).or_default();
            addresses.retain(|a| {
                a.ip.is_ipv4() != ip.is_ipv4()
                    || a.ip != ip && !(r.flush && now.duration_since(a.at) > FLUSH_AFTER)
            });
            // a ttl of 0 takes the record back
            if r.ttl > 0 {
                addresses.push(Address {
                    ip,
                    at: now,
                    until: now + Duration::from_secs(r.ttl.into()),
                });
            }
        }
    }

    /// The addresses heard for `host`.local on any of `ifaces`.
    pub fn addresses(&self, host: &str, ifaces: &[u32], now: Instant) -> Vec<IpAddr> {
        let mut out = Vec::new();
        for &iface in ifaces {
            for a in self
                .0
                .get(&(iface, format!("{host}.local")))
                .into_iter()
                .flatten()
            {
                if a.until > now && !out.contains(&a.ip) {
                    out.push(a.ip);
                }
            }
        }
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::dns::{Record, TYPE_A, TYPE_AAAA};

    const V4: [u8; 4] = [192, 168, 0, 49];
    const V6: [u8; 16] = [0xfd, 0x36, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x49];

    fn record(name: &str, rtype: u16, data: &[u8], ttl: u32, flush: bool) -> Record {
        Record {
            labels: name.split('.').map(String::from).collect(),
            rtype,
            rclass: 1,
            flush,
            ttl,
            data: data.to_vec(),
        }
    }

    fn said(records: Vec<Record>) -> Response {
        Response { id: 0, records }
    }

    fn metal(ttl: u32) -> Response {
        said(vec![
            record("Metal.local", TYPE_A, &V4, ttl, true),
            record("Metal.local", TYPE_AAAA, &V6, ttl, true),
        ])
    }

    #[test]
    fn gives_what_was_heard_on_the_interfaces_asked_about() {
        let (mut heard, now) = (Heard::default(), Instant::now());
        heard.learn(7, &metal(120), now);
        heard.learn(9, &metal(120), now);
        let both = [IpAddr::from(V4), IpAddr::from(V6)];
        assert_eq!(heard.addresses("metal", &[7], now), both);
        assert_eq!(heard.addresses("metal", &[7, 9], now), both);
        assert!(heard.addresses("metal", &[8], now).is_empty());
        assert!(heard.addresses("felt", &[7], now).is_empty());
    }

    #[test]
    fn leaves_out_link_local_addresses() {
        let (mut heard, now) = (Heard::default(), Instant::now());
        let mut link_local = V6;
        link_local[..2].copy_from_slice(&[0xfe, 0x80]);
        let response = said(vec![record(
            "metal.local",
            TYPE_AAAA,
            &link_local,
            120,
            true,
        )]);
        heard.learn(7, &response, now);
        assert!(heard.addresses("metal", &[7], now).is_empty());
    }

    #[test]
    fn forgets_at_the_ttl_and_at_a_goodbye() {
        let (mut heard, now) = (Heard::default(), Instant::now());
        heard.learn(7, &metal(120), now);
        let late = now + Duration::from_secs(120);
        assert!(heard.addresses("metal", &[7], late).is_empty());
        heard.learn(7, &metal(0), now);
        assert!(heard.addresses("metal", &[7], now).is_empty());
    }

    #[test]
    fn a_flush_replaces_an_old_address_but_not_one_just_heard() {
        let (mut heard, now) = (Heard::default(), Instant::now());
        let at = |ip: u8, flush| {
            let data = [192, 168, 0, ip];
            said(vec![record("metal.local", TYPE_A, &data, 120, flush)])
        };
        heard.learn(7, &at(49, true), now);
        heard.learn(7, &at(50, true), now);
        assert_eq!(heard.addresses("metal", &[7], now).len(), 2);
        let later = now + Duration::from_secs(5);
        heard.learn(7, &at(51, false), later);
        assert_eq!(heard.addresses("metal", &[7], later).len(), 3);
        let last = later + Duration::from_secs(5);
        heard.learn(7, &at(52, true), last);
        let only = [IpAddr::from([192, 168, 0, 52])];
        assert_eq!(heard.addresses("metal", &[7], last), only);
    }
}
