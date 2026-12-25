// SPDX-License-Identifier: MIT
//! Replay collector output and error classes recorded from #115.
use super::*;
use std::mem::{offset_of, size_of};
use std::panic::{AssertUnwindSafe, catch_unwind};
pub(super) fn resolve(m: &Meta, id: u32) -> View<'_> {
    // Only these 50 slots are reachable through the built-in branch.
    static BUILTINS: std::sync::LazyLock<[L1Map<u64, Tier>; 50]> =
        std::sync::LazyLock::new(|| {
            std::array::from_fn(|i| {
                let mut rows = VecDeque::new();
                if i != 0 {
                    rows.push_back((0, Tier([0; 3], i as u8)));
                }
                L1Map::Small(rows)
            })
        });
    if id < 50 {
        return View("", &BUILTINS[id as usize], 0);
    }
    let Table(name, tiers, deduction) = m.tables.get(&id).expect("custom table");
    View(name, tiers, *deduction)
}

fn map<K: Ord, V>(tree: bool, items: Vec<(K, V)>) -> L1Map<K, V> {
    if tree {
        return L1Map::Large(items.into_iter().collect());
    }
    let mut d = VecDeque::with_capacity(12);
    if !items.is_empty() {
        let mut it = items.into_iter();
        d.push_front(it.next().unwrap());
        d.extend(it);
    }
    L1Map::Small(d)
}
fn number(s: &str) -> f64 {
    f64::from_bits(u64::from_str_radix(s, 16).unwrap())
}
fn parse(s: &str) -> impl Iterator<Item = Vec<&str>> {
    s.split(';')
        .filter(|r| *r != "-")
        .map(|r| r.split(',').collect())
}

#[test]
fn layout() {
    assert_eq!(size_of::<Pair>(), 32);
    assert_eq!(size_of::<Asset>(), 32);
    assert_eq!(size_of::<Table>(), 64);
    assert_eq!(size_of::<Tier>(), 32);
    assert_eq!(offset_of!(Tier, 1), 24);
    assert_eq!(offset_of!(Meta, tables), 0x30);
    assert_eq!(offset_of!(Meta, dex), 0x50);
    assert_eq!(offset_of!(State, amounts), 0xf0);
    assert_eq!(offset_of!(State, rows), 0x148);
    assert_eq!(offset_of!(State, ordinary), 0x318);
    assert_eq!(offset_of!(State, special), 0x338);
    assert_eq!(offset_of!(State, selector), 0x378);
    assert_eq!(offset_of!(State, skip), 0x4c8);
    assert_eq!(offset_of!(View<'_>, 1), 16);
}
#[test]
fn replay_collector() {
    let mut count = 0;
    for line in include_str!("producer.tsv").lines().skip(1) {
        let f: Vec<_> = line.split('\t').collect();
        assert_eq!(f.len(), 15);
        let table_id = f[14].parse().unwrap();
        let tree = f[1] == "tree";
        let factor = number(f[2]);
        let dex: usize = f[4].parse().unwrap();
        let mut rows = vec![];
        let mut list = vec![];
        let mut amounts = vec![];
        let mut ordinary = vec![];
        let mut special = vec![];
        let mut skip = BTreeSet::new();
        let tiers = if f[3] == "-" {
            vec![]
        } else {
            vec![
                (0, Tier([0; 3], f[3].parse().unwrap())),
                (5000, Tier([0; 3], 17)),
            ]
        };
        let tabs = if f[7] == "1" {
            vec![]
        } else {
            vec![(50, Table(String::new(), map(tree, tiers), 0))]
        };
        for (i, asset) in parse(f[10]).enumerate() {
            let k = dex.wrapping_mul(10000).wrapping_add(i);
            list.push(Asset([0; 3], table_id, asset[2].parse().unwrap(), 0, [0; 2]));
            rows.push([[0; 4], [asset[0].parse().unwrap(), 0, 0, 0], [0; 4]]);
            if asset[1] != "-" {
                amounts.push((k, asset[1].parse().unwrap()));
            }
            if asset[3] != "-" {
                ordinary.push((k, number(asset[3])));
            }
            if asset[4] != "-" {
                special.push((k, number(asset[4])));
            }
            if asset[5] == "1" {
                skip.insert(k);
            }
        }
        if f[6] == "1" {
            rows.pop().unwrap();
        }
        let state = State {
            meta: Meta {
                list,
                rest: [0; 3],
                tables: map(tree, tabs),
                dex,
            },
            gap: [0; 19],
            amounts: map(tree, amounts),
            other: [0; 7],
            rows,
            gap2: [0; 55],
            ordinary: map(tree, ordinary),
            special: map(tree, special),
            gap3: [0; 4],
            selector: map(f[5] == "1", vec![]),
            tail: [0; 38],
            skip,
        };
        let range = f[8].parse().unwrap()..f[9].parse().unwrap();
        let result = catch_unwind(AssertUnwindSafe(|| {
            if range == (0..state.meta.list.len()) {
                build(&state, factor)
            } else {
                selected(&state, factor, range)
            }
        }));
        match result {
            Ok(v) => {
                assert_eq!(f[11], "ok", "{line}");
                assert_eq!(v.capacity(), f[12].parse::<usize>().unwrap(), "{line}");
                let got: Vec<_> = v
                    .into_iter()
                    .map(|(k, (a, m))| (k, a, m.to_bits()))
                    .collect();
                let expected: Vec<_> = parse(f[13])
                    .map(|r| {
                        (
                            r[0].parse().unwrap(),
                            (r[1] != "-").then(|| r[1].parse().unwrap()),
                            number(r[2]).to_bits(),
                        )
                    })
                    .collect();
                assert_eq!(got, expected, "{line}");
            }
            Err(p) => {
                let msg = p
                    .downcast_ref::<&str>()
                    .copied()
                    .or_else(|| p.downcast_ref::<String>().map(String::as_str))
                    .unwrap();
                let status = if msg.contains("unwrap") {
                    "meta"
                } else if msg.contains("custom table") {
                    "table"
                } else if msg.contains("index out of bounds") {
                    "bounds"
                } else if msg.contains("multiply with overflow") {
                    "mul"
                } else if msg.contains("add with overflow") {
                    "add"
                } else {
                    panic!("{line}: {msg}")
                };
                assert_eq!(status, f[11], "{line}");
            }
        }
        count += 1;
    }
    assert_eq!(count, 302);
}
