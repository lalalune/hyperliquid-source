// SPDX-License-Identifier: MIT
//! Node 0x22b2a70 and its copy 0x5aca580 (assets callers 0x2c47660, 0x55aca20,
//! 0x55b2720): ck_b collects the keys of two L1Map<u64, _> with 40-byte values,
//! chained, as Vec<&u64>. V40 is a size stand-in; the real value type is not
//! recovered. Every other function here (keys, keys_where_set, kw_*, kv_*, ck_a and
//! the exercise functions) is a build device: other users of the same iterator
//! and Vec helpers so the code generator splits and inlines as in the node.
use super::*;
use super::l1map::L1Map;
use std::collections::{BTreeMap, VecDeque};

pub struct Big(pub [u64; 22]);

#[inline(never)]
pub fn keys(m: &L1Map<u64, Big>) -> Vec<u64> {
    m.iter().map(|(k, _)| *k).collect()
}

#[inline(never)]
pub fn keys_where_set(m: &L1Map<u64, Big>) -> Vec<u64> {
    m.iter().filter(|(_, v)| v.0[9] != 0).map(|(k, _)| *k).collect()
}

pub fn exercise(b: &[u8]) {
    let mut r = VecDeque::new();
    r.push_back((b.len() as u64, Big([1; 22])));
    let m = if b.len() > 2 { L1Map::Ring(r) } else { L1Map::Tree(BTreeMap::new()) };
    black_box(keys(&m));
    black_box(keys_where_set(&m));
    if let L1Map::Tree(t) = &m {
        black_box(t.iter().map(|(k, v)| k ^ v.0[1]).sum::<u64>());
        black_box(t.iter().filter(|(k, _)| **k > 3).count());
        black_box(t.iter().find(|(_, v)| v.0[2] == 9).map(|(k, _)| *k));
    }
}

pub struct V2 { pub a: [u64; 9], pub opt: Option<std::num::NonZeroU64>, pub b: [u64; 12] }
#[inline(never)]
pub fn kw_opt(m: &L1Map<u64, V2>) -> Vec<u64> {
    m.iter().filter(|(_, v)| v.opt.is_some()).map(|(k, _)| *k).collect()
}
#[inline(never)]
pub fn kw_fm(m: &L1Map<u64, V2>) -> Vec<u64> {
    m.iter().filter_map(|(k, v)| v.opt.map(|_| *k)).collect()
}
#[inline(never)]
pub fn kw_gt(m: &L1Map<u64, Big>) -> Vec<u64> {
    m.iter().filter(|(_, v)| v.0[9] > 0).map(|(k, _)| *k).collect()
}
#[inline(never)]
pub fn kw_fm2(m: &L1Map<u64, Big>) -> Vec<u64> {
    m.iter().filter_map(|(k, v)| if v.0[9] != 0 { Some(*k) } else { None }).collect()
}
pub fn exercise3(b: &[u8]) {
    let mut r = VecDeque::new();
    r.push_back((b.len() as u64, V2 { a: [1; 9], opt: std::num::NonZeroU64::new(b.len() as u64), b: [2; 12] }));
    let m = if b.len() > 2 { L1Map::Ring(r) } else { L1Map::Tree(BTreeMap::new()) };
    black_box(kw_opt(&m));
    black_box(kw_fm(&m));
    let mut r = VecDeque::new();
    r.push_back((b.len() as u64, Big([1; 22])));
    let m = if b.len() > 2 { L1Map::Ring(r) } else { L1Map::Tree(BTreeMap::new()) };
    black_box(kw_gt(&m));
    black_box(kw_fm2(&m));
    exercise4(&m);
    exercise5(b.len());
}

#[inline(never)]
pub fn kv_a(m: &L1Map<u64, Big>) -> Vec<u64> {
    m.iter().filter_map(|(k, v)| (v.0[9] != 0).then_some(*k)).collect()
}
#[inline(never)]
pub fn kv_b(m: &L1Map<u64, Big>) -> Vec<u64> {
    m.iter().map(|(k, v)| (*k, v)).filter(|(_, v)| v.0[9] != 0).map(|(k, _)| k).collect()
}
#[inline(never)]
pub fn kv_c(m: &L1Map<u64, Big>) -> Vec<u64> {
    m.iter().filter(|row| row.1 .0[9] != 0).map(|row| *row.0).collect()
}
#[inline(never)]
pub fn kv_d(m: &L1Map<u64, Big>) -> Vec<u64> {
    let mut out = Vec::new();
    for (k, v) in m.iter() {
        if v.0[9] != 0 {
            out.push(*k);
        }
    }
    out
}
pub fn exercise4(m: &L1Map<u64, Big>) {
    black_box(kv_a(m)); black_box(kv_b(m)); black_box(kv_c(m)); black_box(kv_d(m));
}

pub struct V40(pub [u64; 5]);
#[inline(never)]
pub fn ck_a<'a>(a: &'a L1Map<u64, V40>, b: &'a L1Map<u64, V40>) -> Vec<&'a u64> {
    a.iter().chain(b.iter()).map(|(k, _)| k).collect()
}
#[inline(never)]
pub fn ck_b<'a>(a: &'a L1Map<u64, V40>, b: &'a L1Map<u64, V40>) -> Vec<&'a u64> {
    a.iter().map(|(k, _)| k).chain(b.iter().map(|(k, _)| k)).collect()
}
pub fn exercise5(n: usize) {
    let mut r = VecDeque::new();
    r.push_back((n as u64, V40([1; 5])));
    let a = if n > 2 { L1Map::Ring(r) } else { L1Map::Tree(BTreeMap::new()) };
    let mut t = BTreeMap::new();
    t.insert(n as u64, V40([2; 5]));
    let b = if n > 3 { L1Map::Tree(t) } else { L1Map::Ring(VecDeque::new()) };
    black_box(ck_a(&a, &b));
    black_box(ck_b(&a, &b));
}
