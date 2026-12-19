#![cfg(feature = "tracker")]
//! Node #115 named-agent erase `0x3be79a0`, executed end to end on the target bytes
//! (research/work-items/RE-001-i3914-l1-shared-agent-erase-exec), replayed through
//! `erase_decoded`. Each row holds the input state, the erased owner and name, the status
//! #115 wrote and the state it left behind.
use node115_agent_erase_state::{Moment, erase_decoded};
use node115_nonce_key_decode::sequence::pending::{
    Words,
    main_agent::{ExtraAgent, MainAgent},
    main_map::read_agent_tracker,
};
use std::collections::BTreeSet;
use std::num::NonZeroI32;

type Address = [u8; 20];
type Pending = Vec<(Address, BTreeSet<(Address, Words)>)>;

const VECTORS: &str = include_str!("erase_vectors.tsv");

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

fn until(s: &str) -> Option<Words> {
    (s != "-").then(|| words(s))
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

fn name(s: &str) -> String {
    if s == "_" {
        return String::new();
    }
    let raw = (0..s.len() / 2)
        .map(|i| u8::from_str_radix(&s[2 * i..2 * i + 2], 16).unwrap())
        .collect();
    String::from_utf8(raw).unwrap()
}

#[test]
fn erase_decoded_matches_115_erase_runs() {
    let (mut hits, mut misses) = (0, 0);
    for line in VECTORS.lines().filter(|l| !l.starts_with('#')) {
        let f: Vec<&str> = line.split('\t').collect();
        assert_eq!(f.len(), 9, "row {line}");
        let n: Vec<i64> = f[1].split('.').map(|x| x.parse().unwrap()).collect();
        let now = Moment::new(n[0] as i32, n[1] as u32, n[2] as u32).expect("valid now");
        let (mut t, _) =
            read_agent_tracker(b"[[],[],[]]", 0, 9, &mut vec![], |_, _, _| None).unwrap();
        t.user_to_extra_agents = named(f[4]);
        t.agents.linked.state.pending = pending(f[5]);
        let status = erase_decoded(&mut t, addr(f[2]), &name(f[3]), now);
        let id = f[0];
        let expected = u16::from_str_radix(f[6].trim_start_matches("0x"), 16).unwrap();
        assert_eq!(status, expected, "status, case {id}");
        assert_eq!(t.user_to_extra_agents, named(f[7]), "named, case {id}");
        assert_eq!(
            t.agents.linked.state.pending,
            pending(f[8]),
            "pending, case {id}"
        );
        assert!(t.agents.user_to_main_agent.is_empty(), "primary, case {id}");
        assert!(
            t.agents.linked.agent_to_user.is_empty(),
            "agent_to_user, case {id}"
        );
        assert!(t.agents.linked.state.nonces.is_empty(), "nonces, case {id}");
        if status == 0x1a2 {
            hits += 1
        } else {
            misses += 1
        }
    }
    assert_eq!((hits, misses), (226, 394));
}
