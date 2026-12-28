//! Finds other hosts' addresses for this host: what they were heard to say, and what they answer when asked.

use crate::dns::Response;
use crate::heard::Heard;
use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::{Condvar, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

// when a question goes out. a mac that has just multicast a record is silent about it for a second (RFC 6762 §6)
const ASK_AT: [Duration; 3] = [
    Duration::ZERO,
    Duration::from_millis(250),
    Duration::from_millis(1100),
];
const WAIT: Duration = Duration::from_millis(1500);
// a host that has given its other addresses would have given these with them, or soon after
const WAIT_FOR_REST: Duration = Duration::from_millis(500);
// how long a lookup that found nothing stands. an address heard in the meantime comes first
const NO_HOST: Duration = Duration::from_secs(2);
const NO_ADDRESS: Duration = Duration::from_secs(60);

#[derive(Default)]
struct State {
    heard: Heard,
    // until when a host is taken to have no v4, or v6, address
    missing: HashMap<(String, bool), Instant>,
}

#[derive(Default)]
pub struct Resolver {
    state: Mutex<State>,
    news: Condvar,
}

impl Resolver {
    fn state(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    pub fn learn(&self, iface: u32, response: &Response) {
        self.state().heard.learn(iface, response, Instant::now());
        self.news.notify_all();
    }

    /// The v4 or v6 addresses of `host`.local on `ifaces`, `None` when it has none of either. `ask` puts the question
    /// to the network, whose answers come in through `learn`.
    pub fn lookup(
        &self,
        host: &str,
        v6: bool,
        ifaces: &[u32],
        ask: impl Fn(),
    ) -> Option<Vec<IpAddr>> {
        let start = Instant::now();
        let mut asks = ASK_AT.iter().peekable();
        let mut state = self.state();
        loop {
            let now = Instant::now();
            let all = state.heard.addresses(host, ifaces, now);
            let known = !all.is_empty();
            let found: Vec<_> = all.into_iter().filter(|ip| ip.is_ipv6() == v6).collect();
            if !found.is_empty() {
                return Some(found);
            }
            let key = (host.to_string(), v6);
            if state.missing.get(&key).is_some_and(|until| *until > now) {
                return known.then(Vec::new);
            }
            let end = start + if known { WAIT_FOR_REST } else { WAIT };
            if now >= end {
                state.missing.retain(|_, until| *until > now);
                let stands = if known { NO_ADDRESS } else { NO_HOST };
                state.missing.insert(key, now + stands);
                return known.then(Vec::new);
            }
            if asks.next_if(|at| start + **at <= now).is_some() {
                drop(state);
                ask();
                state = self.state();
                continue;
            }
            let next = asks.peek().map_or(end, |at| end.min(start + **at));
            state = self
                .news
                .wait_timeout(state, next.saturating_duration_since(now))
                .unwrap_or_else(PoisonError::into_inner)
                .0;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::dns::{Record, TYPE_A, TYPE_AAAA};
    use std::cell::Cell;

    const V4: [u8; 4] = [192, 168, 0, 49];
    const V6: [u8; 16] = [0xfd, 0x36, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x49];

    fn metal(rtype: u16, data: &[u8]) -> Response {
        let record = Record {
            labels: vec!["metal".into(), "local".into()],
            rtype,
            rclass: 1,
            flush: true,
            ttl: 120,
            data: data.to_vec(),
        };
        Response {
            id: 0,
            records: vec![record],
        }
    }

    #[test]
    fn asks_once_and_then_answers_from_what_it_heard() {
        let (resolver, asked) = (Resolver::default(), Cell::new(0));
        for _ in 0..2 {
            let found = resolver.lookup("metal", false, &[7], || {
                asked.set(asked.get() + 1);
                resolver.learn(7, &metal(TYPE_A, &V4));
            });
            assert_eq!(found, Some(vec![V4.into()]));
        }
        assert_eq!(asked.get(), 1);
    }

    #[test]
    fn waits_for_an_answer_that_comes_after_the_other_type() {
        let resolver = Resolver::default();
        std::thread::scope(|s| {
            s.spawn(|| {
                resolver.learn(7, &metal(TYPE_A, &V4));
                std::thread::sleep(Duration::from_millis(50));
                resolver.learn(7, &metal(TYPE_AAAA, &V6));
            });
            assert_eq!(
                resolver.lookup("metal", true, &[7], || ()),
                Some(vec![V6.into()])
            );
        });
    }

    #[test]
    fn tells_a_host_without_the_type_from_no_host_and_does_not_wait_twice() {
        let (resolver, asked) = (Resolver::default(), Cell::new(0));
        let ask = || asked.set(asked.get() + 1);
        resolver.learn(7, &metal(TYPE_A, &V4));
        assert_eq!(resolver.lookup("metal", true, &[7], ask), Some(vec![]));
        assert_eq!(resolver.lookup("ghost", true, &[7], ask), None);
        assert_eq!(asked.replace(0), 5);
        assert_eq!(resolver.lookup("metal", true, &[7], ask), Some(vec![]));
        assert_eq!(resolver.lookup("ghost", true, &[7], ask), None);
        assert_eq!(asked.get(), 0);
        resolver.learn(7, &metal(TYPE_AAAA, &V6));
        assert_eq!(
            resolver.lookup("metal", true, &[7], ask),
            Some(vec![V6.into()])
        );
    }
}
