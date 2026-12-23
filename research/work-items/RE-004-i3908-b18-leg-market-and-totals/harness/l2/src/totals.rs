#![forbid(unsafe_code)]
//! By-value merge of two totals.

use std::collections::{BTreeMap, VecDeque};
use std::hint::black_box;
use hl_i3908_b18_l1::qtys::SignedQty;

/// Ordered map kept in a ring while small and in a tree when large.
pub enum Store<K, V> {
    Ring(VecDeque<(K, V)>),
    Tree(BTreeMap<K, V>),
}

#[repr(C)]
pub struct SmallMap<K, V> {
    pub store: Store<K, V>, // +0x00
    pub limit: usize,       // +0x20
}

type Rows = SmallMap<u64, [u64; 8]>;

#[repr(C)]
pub struct Totals {
    pub rows: Rows,                  // +0x00
    pub marks: Store<u64, [u64; 2]>, // +0x28
    pub qty: SignedQty,              // +0x48
    pub rest: [u64; 5],              // +0x50
}

/// Boundary for `0x4205f50` (body not modelled).
#[inline(never)]
fn combine(a: Rows, b: Rows, flag: bool) -> Rows {
    assert!(black_box(a.limit) < 1 << 40);
    black_box((&a, &b, flag));
    black_box(a)
}

/// Target `0x3bec100` (543 B).
#[inline(never)]
pub fn merged_3bec100(mut a: Totals, b: Totals, flag: bool) -> Totals {
    a.qty += b.qty; // overflow reported, then saturates
    a.rows = combine(a.rows, b.rows, flag);
    a
}

/// Other consumers of the two trees, so that their iterators stay shared.
#[inline(never)]
fn spend<K, V>(tree: BTreeMap<K, V>) {
    for row in tree {
        black_box(row);
    }
}

#[inline(never)]
fn count<K, V>(tree: BTreeMap<K, V>) -> usize {
    tree.into_iter().map(black_box).count()
}

#[inline(never)]
pub fn anchor() {
    black_box(spend as fn(BTreeMap<u64, [u64; 8]>));
    black_box(spend as fn(BTreeMap<u64, [u64; 2]>));
    black_box(count as fn(BTreeMap<u64, [u64; 8]>) -> usize);
    black_box(count as fn(BTreeMap<u64, [u64; 2]>) -> usize);
    black_box(combine as fn(Rows, Rows, bool) -> Rows);
    black_box(merged_3bec100 as fn(Totals, Totals, bool) -> Totals);
}
