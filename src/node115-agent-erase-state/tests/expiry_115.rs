#![cfg(feature = "tracker")]
//! Node #115 pending-agent expiry `0x3be8660`, executed end to end on the target bytes
//! (research/work-items/RE-001-i3914-l1-shared-pending-expiry-exec), replayed through
//! `consume_pending`. Each row holds the input state and the state #115 left behind.
use node115_agent_erase_state::{Moment, consume_pending};
use node115_nonce_key_decode::{
    sequence::pending::{Words, main_map::read_agent_tracker},
    tuple::Record,
};
use std::collections::BTreeSet;
use std::num::NonZeroI32;

type Address = [u8; 20];
type Pending = Vec<(Address, BTreeSet<(Address, Words)>)>;

const VECTORS: &str = include_str!("expiry_vectors.tsv");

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

struct Case<'a> {
    id: &'a str,
    now: (i32, u32, u32),
    fields: Vec<&'a str>,
}

fn cases() -> Vec<Case<'static>> {
    VECTORS
        .lines()
        .filter(|l| !l.starts_with('#'))
        .map(|line| {
            let fields: Vec<&str> = line.split('\t').collect();
            assert_eq!(fields.len(), 9, "row {line}");
            let n: Vec<i64> = fields[1].split('.').map(|x| x.parse().unwrap()).collect();
            Case {
                id: fields[0],
                now: (n[0] as i32, n[1] as u32, n[2] as u32),
                fields,
            }
        })
        .collect()
}

/// Run consume_pending on a case's input; return (pending, agent_to_user, nonces).
fn run(c: &Case, now: Moment) -> (Pending, Vec<(Address, Address)>, Vec<Record>) {
    let (mut t, _) = read_agent_tracker(b"[[],[],[]]", 0, 9, &mut vec![], |_, _, _| None).unwrap();
    t.agents.linked.state.pending = pending(c.fields[2]);
    t.agents.linked.agent_to_user = links(c.fields[3]);
    t.agents.linked.state.nonces = nonces(c.fields[4]);
    let protected: BTreeSet<Address> = items(c.fields[5], ',').into_iter().map(addr).collect();
    consume_pending(&mut t, now, &protected);
    assert!(t.agents.user_to_main_agent.is_empty() && t.user_to_extra_agents.is_empty());
    let l = t.agents.linked;
    (l.state.pending, l.agent_to_user, l.state.nonces)
}

#[test]
fn consume_pending_matches_115_expiry_runs() {
    let all = cases();
    assert_eq!(all.len(), 604);
    for c in &all {
        let now = Moment::new(c.now.0, c.now.1, c.now.2).expect("valid now");
        let (p, a, n) = run(c, now);
        assert_eq!(p, pending(c.fields[6]), "pending, case {}", c.id);
        assert_eq!(a, links(c.fields[7]), "agent_to_user, case {}", c.id);
        assert_eq!(n, nonces(c.fields[8]), "nonces, case {}", c.id);
    }
}

/// Control: one nanosecond earlier must change some #115 result, so the vectors pin the
/// inclusive boundary (an entry whose time equals now is due).
#[test]
fn one_nanosecond_earlier_changes_results() {
    let mut changed = 0;
    for c in cases().iter().filter(|c| c.now.2 % 1_000_000_000 > 0) {
        let now = Moment::new(c.now.0, c.now.1, c.now.2 - 1).unwrap();
        let (p, a, n) = run(c, now);
        if (p, a, n)
            != (
                pending(c.fields[6]),
                links(c.fields[7]),
                nonces(c.fields[8]),
            )
        {
            changed += 1;
        }
    }
    assert!(changed > 0);
}
