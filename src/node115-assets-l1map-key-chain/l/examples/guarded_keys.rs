// SPDX-License-Identifier: MIT
//! RE-004 #3908. The key-gathering stage reached after the 0x1a2 check.
//! Key and value are the existing collector's layout stand-ins.
use assets_key_chain::{
    keys::{ck_b, V40},
    l1map::L1Map,
};
use std::collections::VecDeque;

type Map = L1Map<u64, V40>;

/// Only the two output stores common to these size exits.
#[derive(Debug, PartialEq)]
pub struct SizeExit {
    pub tag: u8,
    pub word_at_16: u16,
}

fn check(n: usize) -> Result<(), SizeExit> {
    if n > 10_000 {
        Err(SizeExit {
            tag: 15,
            word_at_16: 0x158,
        })
    } else {
        Ok(())
    }
}

pub fn gather<'a>(a: &'a Map, b: &'a Map, rest: &'a [Map]) -> Result<Vec<&'a u64>, SizeExit> {
    check(a.iter().size_hint().0)?;
    check(b.iter().size_hint().0)?;
    let mut keys = ck_b(a, b);
    check(rest.len())?;
    for map in rest {
        check(map.iter().size_hint().0)?;
        keys.extend(map.iter().map(|(key, _)| key));
    }
    Ok(keys)
}

// Offline fixtures. Each line specifies first, second, tail count, first tail
// length and last tail length. Intervening maps are empty.
fn fixture(n: usize, tree: bool) -> Map {
    let rows = (0..n as u64).map(|k| (k, V40([k; 5])));
    if tree {
        Map::Tree(rows.collect())
    } else {
        let mut ring: VecDeque<_> = rows.collect();
        if n > 1 {
            let row = ring.pop_front().unwrap();
            ring.push_back(row);
            assert!(!ring.as_slices().1.is_empty());
        }
        Map::Ring(ring)
    }
}

fn main() {
    for line in std::io::stdin().lines() {
        let [a, b, count, first, last]: [usize; 5] = line
            .unwrap()
            .split_whitespace()
            .map(|s| s.parse().unwrap())
            .collect::<Vec<_>>()
            .try_into()
            .unwrap();
        let a = fixture(a, false);
        let b = fixture(b, true);
        let tail: Vec<_> = (0..count)
            .map(|i| {
                let n = if i == 0 {
                    first
                } else if i + 1 == count {
                    last
                } else {
                    0
                };
                fixture(n, i % 2 == 0)
            })
            .collect();
        match gather(&a, &b, &tail) {
            Err(e) => println!("exit {} {}", e.tag, e.word_at_16),
            Ok(keys) => {
                // Check provenance and ordering even for equal-valued keys.
                let mut got = keys.iter();
                for map in [&a, &b].into_iter().chain(&tail) {
                    let mut verify = |key: &u64| assert!(std::ptr::eq(*got.next().unwrap(), key));
                    match map {
                        Map::Ring(r) => r.iter().for_each(|row| verify(&row.0)),
                        Map::Tree(t) => t.keys().for_each(verify),
                    }
                }
                assert!(got.next().is_none());
                println!("continue {}", keys.len());
            }
        }
    }
}
