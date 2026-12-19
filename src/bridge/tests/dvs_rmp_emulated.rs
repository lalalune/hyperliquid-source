//! The Bridge2 `dvs` member against the interpreted #115 writer `0x3c6f090`
//! (`RE-011-i3917-bridge-dvs-rmp`).
//!
//! Each row of `oracle.tsv` is one run of `0x3c6f090` through `tools/x86_115.py` on the target bytes:
//! a deque or B-tree of address-keyed values, the serializer's struct-map flag, and the MessagePack
//! bytes #115 wrote. The Rust encoder must give the same bytes for every row.

use std::collections::{BTreeMap, VecDeque};

use bridge::dvs::{encode_dvs_msgpack, DvsValue};
use bridge::small_map::SmallMap;
use bridge::BridgeTime;

const ORACLE: &str = include_str!("../../../research/work-items/RE-011-i3917-bridge-dvs-rmp/oracle.tsv");

type Map = SmallMap<[u8; 20], DvsValue>;

struct Row {
    name: String,
    tree: bool,
    shape: (usize, usize),
    named: bool,
    rows: Vec<([u8; 20], DvsValue)>,
    msgpack: Vec<u8>,
}

fn hex(text: &str) -> Vec<u8> {
    (0..text.len()).step_by(2).map(|at| u8::from_str_radix(&text[at..at + 2], 16).unwrap()).collect()
}

fn entry(cell: &str) -> ([u8; 20], DvsValue) {
    let f: Vec<&str> = cell.split('|').collect();
    let ms = (f[3] != "-").then(|| {
        let (calendar, packed) = f[3].split_once('=').unwrap();
        let c: Vec<i64> = calendar.split('/').map(|part| part.parse().unwrap()).collect();
        BridgeTime::new(u32::from_str_radix(packed, 16).unwrap() as i32, c[3] as u32, c[4] as u32)
    });
    (hex(f[0]).try_into().unwrap(), DvsValue { nv: f[1].parse().unwrap(), ne: f[2].parse().unwrap(), ms })
}

fn rows() -> Vec<Row> {
    ORACLE
        .lines()
        .filter(|line| !line.starts_with('#'))
        .map(|line| {
            let f: Vec<&str> = line.split('\t').collect();
            assert_eq!(f.len(), 7, "{line}");
            let tree = f[1] == "tree";
            let shape = if tree {
                (0, 0)
            } else {
                let (cap, head) = f[2].split_once('/').unwrap();
                (cap.parse().unwrap(), head.parse().unwrap())
            };
            Row {
                name: f[0].to_string(),
                tree,
                shape,
                named: f[3] == "1",
                rows: if f[4] == "-" { Vec::new() } else { f[4].split(',').map(entry).collect() },
                msgpack: hex(f[6]),
            }
        })
        .collect()
}

fn map(row: &Row) -> Map {
    if row.tree {
        let tree: BTreeMap<_, _> = row.rows.iter().copied().collect();
        assert_eq!(tree.len(), row.rows.len(), "{}", row.name);
        SmallMap::Tree(tree)
    } else {
        SmallMap::Flat(row.rows.iter().copied().collect())
    }
}

/// The same rows in a deque whose storage wraps at the native head.
fn wrapped(row: &Row) -> Map {
    let mut deque = VecDeque::with_capacity(row.shape.0.max(1));
    if let Some(first) = row.rows.first() {
        for _ in 0..row.shape.1 {
            deque.push_back(*first);
        }
        for _ in 0..row.shape.1 {
            deque.pop_front();
        }
    }
    deque.extend(row.rows.iter().copied());
    SmallMap::Flat(deque)
}

fn encode(map: &Map, named: bool) -> Vec<u8> {
    let mut out = Vec::new();
    encode_dvs_msgpack(map, named, &mut out).unwrap();
    out
}

#[test]
fn every_row_matches_interpreted_115_bytes() {
    let rows = rows();
    assert_eq!(rows.len(), 132);
    for row in &rows {
        assert_eq!(encode(&map(row), row.named), row.msgpack, "{}", row.name);
        if !row.tree {
            assert_eq!(encode(&wrapped(row), row.named), row.msgpack, "{} (wrapped storage)", row.name);
        }
    }
    assert_eq!(rows.iter().filter(|row| row.tree && row.rows.len() >= 12).count(), 12);
}

#[test]
fn every_omission_combination_is_in_the_oracle() {
    let mut seen = [false; 8];
    for row in rows() {
        for (_, value) in &row.rows {
            seen[usize::from(value.ms.is_some()) | usize::from(value.nv != 0) << 1 | usize::from(value.ne != 0) << 2] =
                true;
        }
    }
    assert_eq!(seen, [true; 8]);
}

#[test]
fn controls_are_told_apart_by_the_oracle() {
    let rows = rows();
    let nonempty: Vec<&Row> = rows.iter().filter(|row| !row.rows.is_empty()).collect();
    // The other serializer mode: every value with a kept field changes the bytes.
    let mode = nonempty.iter().filter(|row| encode(&map(row), !row.named) != row.msgpack).count();
    assert!(mode >= nonempty.len() - 2, "{mode} of {}", nonempty.len());
    // Reverse iteration order (a deque read from the back) differs on every multi-row map.
    let reversed = nonempty
        .iter()
        .filter(|row| row.rows.len() > 1)
        .filter(|row| {
            let back: VecDeque<_> = row.rows.iter().rev().copied().collect();
            encode(&SmallMap::Flat(back), row.named) != row.msgpack
        })
        .count();
    assert_eq!(reversed, nonempty.iter().filter(|row| row.rows.len() > 1).count());
    // Writing zero fields instead of leaving them out changes every row that has one.
    let dense = nonempty
        .iter()
        .filter(|row| row.rows.iter().any(|(_, value)| value.nv == 0 || value.ne == 0))
        .filter(|row| {
            let filled: VecDeque<_> = row
                .rows
                .iter()
                .map(|(key, value)| (*key, DvsValue { nv: value.nv.max(1), ne: value.ne.max(1), ms: value.ms }))
                .collect();
            encode(&SmallMap::Flat(filled), row.named) != row.msgpack
        })
        .count();
    assert!(dense > 50, "{dense}");
}

#[test]
fn a_time_without_text_is_refused() {
    let mut out = vec![0xaa];
    let bad = DvsValue { nv: 1, ne: 0, ms: Some(BridgeTime::new(2024 << 13, 0, 0)) };
    let map: Map = SmallMap::Flat(VecDeque::from([([7; 20], bad)]));
    assert_eq!(encode_dvs_msgpack(&map, true, &mut out), None);
    assert_eq!(out, [0xaa]);
}
