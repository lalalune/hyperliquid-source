#![cfg(feature = "tracker")]
//! Node #115 primary-agent approval write `0x3be8990`, executed end to end on the target bytes
//! (research/work-items/RE-001-i3914-l1-shared-agent-approve-exec), replayed through
//! `approve_primary`. Each row holds the input state, the owner and approved agent, the status
//! #115 wrote and the state it left behind.
use node115_agent_erase_state::{Moment, approve_primary};
use node115_nonce_key_decode::sequence::pending::{
    Words, main_agent::MainAgent, main_map::read_agent_tracker,
};
use std::collections::BTreeSet;
use std::num::NonZeroI32;

type Address = [u8; 20];
type Pending = Vec<(Address, BTreeSet<(Address, Words)>)>;

const VECTORS: &str = include_str!("approve_vectors.tsv");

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

#[test]
fn approve_primary_matches_115_write_runs() {
    let mut statuses = std::collections::BTreeMap::new();
    for line in VECTORS.lines().filter(|l| !l.starts_with('#')) {
        let f: Vec<&str> = line.split('\t').collect();
        assert_eq!(f.len(), 12, "row {line}");
        let n: Vec<i64> = f[1].split('.').map(|x| x.parse().unwrap()).collect();
        let now = Moment::new(n[0] as i32, n[1] as u32, n[2] as u32).expect("valid now");
        let (mut t, _) =
            read_agent_tracker(b"[[],[],[]]", 0, 9, &mut vec![], |_, _, _| None).unwrap();
        t.agents.user_to_main_agent = primary(f[5]);
        t.agents.linked.agent_to_user = links(f[6]);
        t.agents.linked.state.pending = pending(f[7]);
        let next = MainAgent {
            address: addr(f[3]),
            valid_until: until(f[4]),
        };
        let status = approve_primary(&mut t, addr(f[2]), next, now);
        let id = f[0];
        let expected = u16::from_str_radix(f[8].trim_start_matches("0x"), 16).unwrap();
        assert_eq!(status, expected, "status, case {id}");
        assert_eq!(
            t.agents.user_to_main_agent,
            primary(f[9]),
            "primary, case {id}"
        );
        assert_eq!(
            t.agents.linked.agent_to_user,
            links(f[10]),
            "agent_to_user, case {id}"
        );
        assert_eq!(
            t.agents.linked.state.pending,
            pending(f[11]),
            "pending, case {id}"
        );
        assert!(t.user_to_extra_agents.is_empty(), "named, case {id}");
        assert!(t.agents.linked.state.nonces.is_empty(), "nonces, case {id}");
        *statuses.entry(status).or_insert(0) += 1;
    }
    assert_eq!(
        statuses.into_iter().collect::<Vec<_>>(),
        vec![(0x54, 144), (0x1a2, 488)]
    );
}
