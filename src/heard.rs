//! The addresses other hosts gave for their names, for as long as they said to keep them.

use crate::dns::{self, Query, Response};
use std::collections::HashMap;
use std::time::{Duration, Instant};

// more names than a home network has, so a flood of them cannot grow this without end
const NAMES: usize = 1024;
// RFC 6762 §10.2: a cache-flush record replaces those older than this, so one answer may span several packets
const FLUSH_AFTER: Duration = Duration::from_secs(1);

struct Address {
    rtype: u16,
    data: Vec<u8>,
    at: Instant,
    until: Instant,
}

// how long after a question an answer is still taken for its answer
const ANSWERED_WITHIN: Duration = Duration::from_secs(3);

// interface index and `.local` name: a name means what it does on the network it was heard on
type Key = (u32, String);

#[derive(Default)]
pub struct Heard {
    names: HashMap<Key, Vec<Address>>,
    // questions this could not answer, so the network's answer is the one this host took
    unanswered: HashMap<Key, Instant>,
}

/// A name this host should look up again, and the types to ask for, all of which `answer` has.
#[derive(Debug, PartialEq)]
pub struct Again {
    pub name: String,
    pub rtypes: Vec<u16>,
}

impl Heard {
    /// Keeps the addresses in `response`, and gives the names this host has just taken in the form it stores wrongly:
    /// an address in the additional section.
    pub fn learn(
        &mut self,
        iface: u32,
        response: &Response,
        own: &str,
        now: Instant,
    ) -> Vec<Again> {
        self.unanswered
            .retain(|_, at| now.duration_since(*at) < ANSWERED_WITHIN);
        self.names.retain(|_, addresses| {
            addresses.retain(|a| a.until > now);
            !addresses.is_empty()
        });
        let own = format!("{own}.local");
        let mut wrong = Vec::new();
        for r in &response.records {
            let Some(name) = dns::address_of(r).filter(|name| *name != own) else {
                continue;
            };
            let key = (iface, name);
            if r.additional && self.unanswered.remove(&key).is_some() {
                wrong.push(key.clone());
            }
            if !self.names.contains_key(&key) && self.names.len() >= NAMES {
                continue;
            }
            let addresses = self.names.entry(key).or_default();
            addresses.retain(|a| {
                a.rtype != r.rtype
                    || a.data != r.data && !(r.flush && now.duration_since(a.at) > FLUSH_AFTER)
            });
            // a ttl of 0 takes the record back
            if r.ttl > 0 {
                addresses.push(Address {
                    rtype: r.rtype,
                    data: r.data.clone(),
                    at: now,
                    until: now + Duration::from_secs(r.ttl.into()),
                });
            }
        }
        wrong
            .into_iter()
            .filter_map(|key| {
                let mut rtypes: Vec<u16> = self.names.get(&key)?.iter().map(|a| a.rtype).collect();
                rtypes.sort_unstable();
                rtypes.dedup();
                (!rtypes.is_empty()).then_some(Again {
                    name: key.1,
                    rtypes,
                })
            })
            .collect()
    }

    /// An answer to `query` holding what was heard of the types it asks for, none when that is nothing.
    pub fn answer(&mut self, iface: u32, query: &Query, now: Instant) -> Option<Vec<u8>> {
        let answer = dns::repeated(query, |name| {
            self.names
                .get(&(iface, name.to_string()))
                .into_iter()
                .flatten()
                .filter(|a| a.until > now)
                .map(|a| (a.rtype, a.data.clone()))
                .collect()
        });
        if answer.is_none() && self.unanswered.len() < NAMES {
            for name in dns::hosts_asked(query) {
                self.unanswered.insert((iface, name), now);
            }
        }
        answer
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::dns::{Question, Record, TYPE_A, TYPE_AAAA, TYPE_ANY, parse_response};

    const V6: [u8; 16] = [0xfd, 0x36, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x49];

    fn record(name: &str, rtype: u16, data: &[u8], ttl: u32, flush: bool) -> Record {
        Record {
            labels: name.split('.').map(String::from).collect(),
            rtype,
            rclass: 1,
            flush,
            additional: false,
            ttl,
            data: data.to_vec(),
        }
    }

    fn said(records: Vec<Record>) -> Response {
        Response { id: 0, records }
    }

    fn asked(name: &str, qtypes: &[u16]) -> Query {
        Query {
            id: 0,
            rd: false,
            questions: qtypes
                .iter()
                .map(|&qtype| Question {
                    labels: name.split('.').map(String::from).collect(),
                    qtype,
                    qclass: 1,
                })
                .collect(),
        }
    }

    fn given(heard: &mut Heard, iface: u32, query: &Query, now: Instant) -> Vec<Vec<u8>> {
        heard.answer(iface, query, now).map_or(vec![], |packet| {
            // everything is in the answer section, which is the point
            assert_eq!(&packet[8..12], &[0, 0, 0, 0]);
            let records = parse_response(&packet).unwrap().records;
            assert_eq!(packet[7] as usize, records.len());
            records.into_iter().map(|r| r.data).collect()
        })
    }

    fn metal(ttl: u32) -> Response {
        said(vec![
            record("metal.local", TYPE_A, &[192, 168, 0, 49], ttl, true),
            record("metal.local", TYPE_AAAA, &V6, ttl, true),
        ])
    }

    #[test]
    fn gives_only_the_type_asked_for() {
        let (mut heard, now) = (Heard::default(), Instant::now());
        heard.learn(7, &metal(120), "glass", now);
        let v4 = vec![192, 168, 0, 49];
        assert_eq!(
            given(&mut heard, 7, &asked("metal.local", &[TYPE_A]), now),
            [v4]
        );
        assert_eq!(
            given(&mut heard, 7, &asked("METAL.local", &[TYPE_AAAA]), now),
            [V6.to_vec()]
        );
        for both in [&[TYPE_ANY][..], &[TYPE_A, TYPE_AAAA]] {
            assert_eq!(
                given(&mut heard, 7, &asked("metal.local", both), now).len(),
                2,
                "{both:?}"
            );
        }
    }

    // as a mac answers a question for its v4 address
    fn with_additional() -> Response {
        let mut response = metal(120);
        response.records[1].additional = true;
        response
    }

    #[test]
    fn a_name_answered_by_the_network_with_an_additional_address_is_looked_up_again_once() {
        let (mut heard, now) = (Heard::default(), Instant::now());
        let query = asked("metal.local", &[TYPE_A]);
        assert!(given(&mut heard, 7, &query, now).is_empty());
        assert_eq!(
            heard.learn(7, &with_additional(), "glass", now),
            [Again {
                name: "metal.local".into(),
                rtypes: vec![TYPE_A, TYPE_AAAA]
            }]
        );
        // the questions that come of it are answered here, so the network's answers to them start nothing
        for rtype in [TYPE_A, TYPE_AAAA] {
            let query = asked("metal.local", &[rtype]);
            assert_eq!(given(&mut heard, 7, &query, now).len(), 1);
            assert!(heard.learn(7, &with_additional(), "glass", now).is_empty());
        }
    }

    #[test]
    fn other_answers_are_not_looked_up_again() {
        let (mut heard, now) = (Heard::default(), Instant::now());
        // nobody here asked
        assert!(heard.learn(7, &with_additional(), "glass", now).is_empty());
        // asked too long ago
        let mut heard = Heard::default();
        heard.answer(7, &asked("metal.local", &[TYPE_A]), now);
        let late = now + ANSWERED_WITHIN;
        assert!(heard.learn(7, &with_additional(), "glass", late).is_empty());
        // all in the answer section
        let mut heard = Heard::default();
        heard.answer(7, &asked("metal.local", &[TYPE_A]), now);
        assert!(heard.learn(7, &metal(120), "glass", now).is_empty());
    }

    #[test]
    fn a_type_the_host_lacks_is_never_asked_for_again() {
        let (mut heard, now) = (Heard::default(), Instant::now());
        let mut v4_only = said(vec![record("metal.local", TYPE_A, &[1; 4], 120, true)]);
        v4_only.records[0].additional = true;
        heard.answer(7, &asked("metal.local", &[TYPE_AAAA]), now);
        let again = heard.learn(7, &v4_only, "glass", now);
        assert_eq!(again[0].rtypes, [TYPE_A]);
    }

    #[test]
    fn says_nothing_it_has_not_heard() {
        let (mut heard, now) = (Heard::default(), Instant::now());
        heard.learn(
            7,
            &said(vec![record("metal.local", TYPE_A, &[1; 4], 120, true)]),
            "glass",
            now,
        );
        assert!(given(&mut heard, 7, &asked("metal.local", &[TYPE_AAAA]), now).is_empty());
        assert!(given(&mut heard, 7, &asked("felt.local", &[TYPE_A]), now).is_empty());
        assert!(given(&mut heard, 9, &asked("metal.local", &[TYPE_A]), now).is_empty());
    }

    #[test]
    fn leaves_out_its_own_name_and_link_local_addresses() {
        let (mut heard, now) = (Heard::default(), Instant::now());
        let mut link_local = V6;
        link_local[..2].copy_from_slice(&[0xfe, 0x80]);
        heard.learn(
            7,
            &said(vec![
                record("glass.local", TYPE_A, &[1; 4], 120, true),
                record("metal.local", TYPE_AAAA, &link_local, 120, true),
            ]),
            "glass",
            now,
        );
        assert!(given(&mut heard, 7, &asked("glass.local", &[TYPE_ANY]), now).is_empty());
        assert!(given(&mut heard, 7, &asked("metal.local", &[TYPE_ANY]), now).is_empty());
    }

    #[test]
    fn forgets_at_the_ttl_and_at_a_goodbye() {
        let (mut heard, now) = (Heard::default(), Instant::now());
        let query = asked("metal.local", &[TYPE_ANY]);
        heard.learn(7, &metal(120), "glass", now);
        assert!(given(&mut heard, 7, &query, now + Duration::from_secs(120)).is_empty());
        heard.learn(7, &metal(0), "glass", now);
        assert!(given(&mut heard, 7, &query, now).is_empty());
    }

    #[test]
    fn a_flush_replaces_an_old_address_but_not_one_just_heard() {
        let (mut heard, now) = (Heard::default(), Instant::now());
        let query = asked("metal.local", &[TYPE_A]);
        let at = |ip: u8, flush| {
            said(vec![record(
                "metal.local",
                TYPE_A,
                &[192, 168, 0, ip],
                120,
                flush,
            )])
        };
        heard.learn(7, &at(49, true), "glass", now);
        heard.learn(7, &at(50, true), "glass", now);
        assert_eq!(given(&mut heard, 7, &query, now).len(), 2);
        let later = now + Duration::from_secs(5);
        heard.learn(7, &at(51, false), "glass", later);
        assert_eq!(given(&mut heard, 7, &query, later).len(), 3);
        let last = later + Duration::from_secs(5);
        heard.learn(7, &at(52, true), "glass", last);
        assert_eq!(given(&mut heard, 7, &query, last), [vec![192, 168, 0, 52]]);
    }
}
