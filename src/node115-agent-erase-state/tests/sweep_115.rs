#![cfg(feature = "tracker")]
//! Node #115 agent maintenance sweep `0x3be7fc0`, executed end to end on the target bytes
//! (research/work-items/RE-001-i3914-l1-shared-agent-sweep-exec), replayed through
//! `sweep_agents`. Each row holds the input state and the state #115 left behind.
use node115_agent_erase_state::{Moment, sweep_agents};
use node115_nonce_key_decode::{
    sequence::pending::{
        Words,
        main_agent::{ExtraAgent, MainAgent},
        main_map::read_agent_tracker,
    },
    tuple::Record,
};
use std::collections::BTreeSet;
use std::num::NonZeroI32;

type Address = [u8; 20];
type Pending = Vec<(Address, BTreeSet<(Address, Words)>)>;

const VECTORS: &str = include_str!("sweep_vectors.tsv");

fn addr(s: &str) -> Address {
    assert_eq!(s.len(), 40, "address {s}");
    core::array::from_fn(|i| u8::from_str_radix(&s[2 * i..2 * i + 2], 16).unwrap())
}

fn items(s: &str, sep: char) -> Vec<&str> {
    if s == "-" {
        vec![]
    } else {
        s.split(sep).filter(|x| !x.is_empty()).collect()
    }
}

fn words(s: &str) -> Words {
    let v: Vec<i64> = s.split('.').map(|x| x.parse().unwrap()).collect();
    (
        NonZeroI32::new(v[0] as i32).unwrap(),
        v[1] as u32,
        v[2] as u32,
    )
}

fn pending(s: &str) -> Pending {
    items(s, ';')
        .into_iter()
        .map(|o| {
            let (owner, rows) = o.split_once(':').unwrap();
            let rows = items(rows, ',').into_iter().map(|r| {
                let (k, t) = r.split_once('/').unwrap();
                (addr(k), words(t))
            });
            (addr(owner), rows.collect())
        })
        .collect()
}

fn links(s: &str) -> Vec<(Address, Address)> {
    items(s, ',')
        .into_iter()
        .map(|r| {
            let (a, u) = r.split_once('/').unwrap();
            (addr(a), addr(u))
        })
        .collect()
}

fn nonces(s: &str) -> Vec<Record> {
    items(s, ',')
        .into_iter()
        .map(|r| {
            let (k, v) = r.split_once('/').unwrap();
            let values = items(v, '.')
                .into_iter()
                .map(|x| x.parse().unwrap())
                .collect();
            Record {
                key: addr(k),
                values,
            }
        })
        .collect()
}

fn until(s: &str) -> Option<Words> {
    (s != "-").then(|| words(s))
}

fn primary(s: &str) -> Vec<(Address, MainAgent)> {
    items(s, ',')
        .into_iter()
        .map(|r| {
            let f: Vec<&str> = r.split('/').collect();
            let agent = MainAgent {
                address: addr(f[1]),
                valid_until: until(f[2]),
            };
            (addr(f[0]), agent)
        })
        .collect()
}

fn named(s: &str) -> Vec<(Address, Vec<ExtraAgent>)> {
    items(s, ';')
        .into_iter()
        .map(|o| {
            let (owner, rows) = o.split_once(':').unwrap();
            let rows = items(rows, ',').into_iter().map(|r| {
                let f: Vec<&str> = r.split('/').collect();
                let raw: Vec<u8> = if f[0] == "_" {
                    vec![]
                } else {
                    (0..f[0].len() / 2)
                        .map(|i| u8::from_str_radix(&f[0][2 * i..2 * i + 2], 16).unwrap())
                        .collect()
                };
                let agent = MainAgent {
                    address: addr(f[1]),
                    valid_until: until(f[2]),
                };
                ExtraAgent {
                    name: String::from_utf8(raw).unwrap(),
                    agent,
                }
            });
            (addr(owner), rows.collect())
        })
        .collect()
}

#[test]
fn sweep_agents_matches_115_sweep_runs() {
    let mut count = 0;
    for line in VECTORS.lines().filter(|l| !l.starts_with('#')) {
        let f: Vec<&str> = line.split('\t').collect();
        assert_eq!(f.len(), 13, "row {line}");
        let n: Vec<i64> = f[1].split('.').map(|x| x.parse().unwrap()).collect();
        let now = Moment::new(n[0] as i32, n[1] as u32, n[2] as u32).expect("valid now");
        let owners: BTreeSet<Address> = items(f[3], ',').into_iter().map(addr).collect();
        let (mut t, _) =
            read_agent_tracker(b"[[],[],[]]", 0, 9, &mut vec![], |_, _, _| None).unwrap();
        t.agents.user_to_main_agent = primary(f[4]);
        t.user_to_extra_agents = named(f[5]);
        t.agents.linked.agent_to_user = links(f[6]);
        t.agents.linked.state.nonces = nonces(f[7]);
        t.agents.linked.state.pending = pending(f[8]);
        sweep_agents(&mut t, &owners, now, words(f[2]));
        let id = f[0];
        assert_eq!(
            t.agents.user_to_main_agent,
            primary(f[9]),
            "primary, case {id}"
        );
        assert_eq!(t.user_to_extra_agents, named(f[10]), "named, case {id}");
        assert_eq!(
            t.agents.linked.agent_to_user,
            links(f[6]),
            "agent_to_user, case {id}"
        );
        assert_eq!(
            t.agents.linked.state.nonces,
            nonces(f[11]),
            "nonces, case {id}"
        );
        assert_eq!(
            t.agents.linked.state.pending,
            pending(f[12]),
            "pending, case {id}"
        );
        count += 1;
    }
    assert_eq!(count, 508);
}
