// SPDX-License-Identifier: MIT
// Positions in desk order. Treat the four-byte margin mode as the Option niche.
#[derive(Clone, Copy, Debug, PartialEq)]
#[repr(u32)]
pub enum MarginKind {
    Cross,
    Isolated,
}
#[derive(Clone, Copy, Debug, PartialEq)]
#[repr(C)]
pub struct Header {
    mode: MarginKind,
    words: [u8; 12],
}
#[derive(Clone, Copy, Debug, PartialEq)]
#[repr(C)]
pub struct PairRow {
    leverage: Header,
    size: i64,
    adjustments: [i64; 3],
    extra: u64,
    tail: [u8; 8],
}
mod pair;
use std::collections::{btree_map, vec_deque};
pub enum Owned<K, V> {
    Small(vec_deque::IntoIter<(K, V)>),
    Large(btree_map::IntoIter<K, V>),
}
impl<K, V> Iterator for Owned<K, V> {
    type Item = (K, V);
    fn next(&mut self) -> Option<Self::Item> {
        match self {
            Self::Small(q) => q.next(),
            Self::Large(t) => t.next(),
        }
    }
}
impl<K, V> IntoIterator for L1Map<K, V> {
    type Item = (K, V);
    type IntoIter = Owned<K, V>;
    fn into_iter(self) -> Self::IntoIter {
        match self {
            Self::Large(t) => Owned::Large(t.into_iter()),
            Self::Small(q) => Owned::Small(q.into_iter()),
        }
    }
}
#[repr(C)]
pub struct Account {
    pub rows: L1Map<usize, PairRow>,
    pub count: u64,
}
mod size;
use size::mark_size;
pub fn combine(mut dst: Account, mut src: Account, flag: bool) -> Account {
    for (key, mut p) in dst.rows.clone() {
        if let Some(v) = src.rows.remove(&key) {
            let old = p.size;
            pair::merge(&mut p, key, &v, flag);
            dst.rows.insert(key, p);
            mark_size(old, p.size, &mut dst.count);
        }
    }
    for (key, p) in src.rows {
        dst.rows.insert(key, p);
        mark_size(0, p.size, &mut dst.count);
    }
    dst
}

pub fn insert_position(m: &mut L1Map<usize, PairRow>, k: usize, p: PairRow) -> Option<PairRow> {
    m.insert(k, p)
}
pub fn remove_position(m: &mut L1Map<usize, PairRow>, k: &usize) -> Option<PairRow> {
    m.remove(k)
}
