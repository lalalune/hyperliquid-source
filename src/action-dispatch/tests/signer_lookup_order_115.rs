//! RE-010 #3924. The signer lookup 0x3c3d240 (slot 0x64e4f18) behind arm 21's `voter`, against the interpreted
//! node #115 function.
//!
//! Reads `research/work-items/RE-010-node115-signer-lookup-order/cases.tsv`. Each row was derived by interpreting
//! 0x3c3d240 and its B-tree step 0x37c8560 of node #115
//! (`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`) in `tools/x86_115.py` on a validator map
//! at state +0xd0 in compact-row or B-tree storage. For the rows in key order (all reachable L1Map states),
//! `l1_vote::voter` on the dataful O word must name the same validator, or the user when the lookup is None.
//! The storage-order probes (rows not in key order) are checked against a scan of the rows as stored.
use action_dispatch::{action_wire::Address, l1_vote::voter};
use std::collections::BTreeMap;

const CASES: &str =
    include_str!("../../../research/work-items/RE-010-node115-signer-lookup-order/cases.tsv");

fn user() -> Address {
    std::array::from_fn(|i| 0x31 + i as u8)
}

fn flip(i: usize) -> Address {
    let mut a = user();
    a[i] ^= 1;
    a
}

/// Same addresses as verify.py: V01..V99 sort numerically under byte order.
fn key(name: &str) -> Address {
    if name == "USER" {
        return user();
    }
    let i: u8 = name[1..].parse().unwrap();
    std::array::from_fn(|j| {
        if j == 0 {
            0x10 + i
        } else {
            0xB0 + (j as u8 - 1)
        }
    })
}

fn signer(name: &str) -> Address {
    match name {
        "user" => user(),
        "other" => std::array::from_fn(|i| 0x51 + i as u8),
        _ => flip(name.strip_prefix("user^").unwrap().parse().unwrap()),
    }
}

struct Row {
    name: String,
    sorted: bool,
    entries: Vec<(Address, Address)>,
    expected: Address,
}

fn rows() -> Vec<Row> {
    let mut lines = CASES.lines();
    assert_eq!(
        lines.next().unwrap(),
        "scenario\tsorted\tform\tshape\tentries\tresult\tout_tail"
    );
    lines
        .map(|line| {
            let c: Vec<&str> = line.split('\t').collect();
            assert_eq!(c.len(), 7, "{line}");
            // Only byte 0 and, on a hit, the 20 key bytes are written.
            assert_eq!(c[6], "untouched", "{line}");
            let entries: Vec<(Address, Address)> = if c[4] == "-" {
                Vec::new()
            } else {
                c[4].split(',')
                    .map(|e| {
                        let (k, s) = e.split_once('=').unwrap();
                        (key(k), signer(s))
                    })
                    .collect()
            };
            let expected = match c[5] {
                "none" => user(),
                r => key(r.strip_prefix("some:").unwrap()),
            };
            Row {
                name: format!("{}/{}/{}", c[0], c[2], c[3]),
                sorted: c[1] == "1",
                entries,
                expected,
            }
        })
        .collect()
}

/// A model of the lookup: validator→signer map in key order, caller, result (user on a miss).
type Model = fn(&BTreeMap<Address, Address>, Address) -> Address;

fn agrees(model: Model) -> Result<usize, String> {
    let mut n = 0;
    for row in rows().iter().filter(|r| r.sorted) {
        let map: BTreeMap<Address, Address> = row.entries.iter().copied().collect();
        assert_eq!(map.len(), row.entries.len(), "{}", row.name);
        let got = model(&map, user());
        if got != row.expected {
            return Err(row.name.clone());
        }
        n += 1;
    }
    Ok(n)
}

#[test]
fn voter_matches_interpreted_signer_lookup() {
    // Word 0 is a dataful O word, the only kind the handler looks up.
    let n = agrees(|m, u| voter(0, u, m)).unwrap();
    assert_eq!(n, 56);
}

#[test]
fn lookup_is_first_match_in_storage_order() {
    let all = rows();
    assert_eq!(all.len(), 60);
    for row in &all {
        let first = row
            .entries
            .iter()
            .find(|(_, s)| *s == user())
            .map_or(user(), |(k, _)| *k);
        assert_eq!(first, row.expected, "{}", row.name);
    }
    // The probes are what separate "first in storage order" from "smallest matching key".
    let probes: Vec<&Row> = all.iter().filter(|r| !r.sorted).collect();
    assert_eq!(probes.len(), 4);
    for row in probes {
        let smallest = row
            .entries
            .iter()
            .filter(|(_, s)| *s == user())
            .map(|(k, _)| *k)
            .min()
            .unwrap();
        assert_ne!(smallest, row.expected, "{}", row.name);
    }
}

#[test]
fn model_controls_are_detected() {
    let controls: [(&str, Model); 4] = [
        ("last match", |m, u| {
            m.iter()
                .rev()
                .find_map(|(&k, &s)| (s == u).then_some(k))
                .unwrap_or(u)
        }),
        ("key compared instead of signer", |m, u| {
            m.keys().find(|&&k| k == u).copied().unwrap_or(u)
        }),
        ("only the first 16 signer bytes", |m, u| {
            m.iter()
                .find_map(|(&k, &s)| (s[..16] == u[..16]).then_some(k))
                .unwrap_or(u)
        }),
        ("signer returned instead of the key", |m, u| {
            m.iter()
                .find_map(|(_, &s)| (s == u).then_some(s))
                .unwrap_or(u)
        }),
    ];
    for (label, model) in controls {
        assert!(agrees(model).is_err(), "control not detected: {label}");
    }
}
