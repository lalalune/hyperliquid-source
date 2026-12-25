//! Clean-room `#![forbid(unsafe_code)]` reconstruction of node #115 FDE
//! `0x3bee3a0..0x3bee48d` (237 B, GOT slot `0x64e7eb0`, part of #3924
//! `action-dispatch` / #3919 `exchange`).
//!
//! Dispatches an ordered two-representation `L1Map<[u64; 2], Val24>` (either
//! a `BTreeMap` tagged by `i64::MIN` in word 0 via the `VecDeque` capacity
//! niche, or a flat `VecDeque<([u64; 2], Val24)>` with 40-byte element stride)
//! into a 72-byte `L1Values` iterator wrapper at `[rsp+0x20..rsp+0x68]`, packs
//! the 24-byte fold context `{ a, b, &c_val }` at `[rsp+0x08..rsp+0x20]`, and
//! invokes the out-of-line fold accumulator (`0x37c0340..0x37c0738`) with
//! initial accumulator `0u64`.
//!
//! Type, field, and function names are descriptive placeholders grounded in
//! observed offsets, strides, and caller sites (`0x2c70a01`, `0x5600521`,
//! `0x5601391`), not recovered private identifiers.

#![forbid(unsafe_code)]

use std::collections::{btree_map, vec_deque, BTreeMap, VecDeque};

/// 24-byte value row stored alongside a 16-byte key (`40 B` combined entry).
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Val24 {
    pub words: [u64; 3],
}

/// Two-representation ordered map: sorted `VecDeque` while small, `BTreeMap`
/// when promoted (niche discriminant `0x8000_0000_0000_0000` in word 0).
#[derive(Debug, Clone)]
pub enum L1Map<K, V> {
    Flat(VecDeque<(K, V)>),
    Tree(BTreeMap<K, V>),
}

/// 72-byte iterator enum over either `L1Map` representation (`Tree` uses
/// discriminants `0`/`1` via `btree_map::Iter` niche; `Flat` uses `2`).
pub enum L1MapIter<'a, K, V> {
    Tree(btree_map::Iter<'a, K, V>),
    Flat(vec_deque::Iter<'a, (K, V)>),
}

impl<'a, K, V> Iterator for L1MapIter<'a, K, V> {
    type Item = (&'a K, &'a V);

    fn next(&mut self) -> Option<Self::Item> {
        match self {
            L1MapIter::Tree(it) => it.next(),
            L1MapIter::Flat(it) => it.next().map(|(k, v)| (k, v)),
        }
    }
}

/// Newtype wrapper passed by value to the fold accumulator boundary.
pub struct L1Values<'a, K, V>(pub L1MapIter<'a, K, V>);

/// 24-byte borrowed context captured by the fold closure (`[rsp+0x08..0x20]`).
pub struct FoldCtx<'a> {
    pub a: &'a u64,
    pub b: &'a u64,
    pub c: &'a u64,
}

/// Out-of-line accumulator boundary matching direct call `+0xe3 -> 0x37c0340`.
#[inline(never)]
fn fold_values_boundary<'a>(
    iter: L1Values<'a, [u64; 2], Val24>,
    init: u64,
    ctx: FoldCtx<'a>,
) -> u64 {
    std::hint::black_box((iter, ctx));
    std::hint::black_box(init)
}

/// Auxiliary caller preventing interprocedural constant elimination of `init`
/// on `fold_values_boundary` during single-TU object emission.
#[inline(never)]
pub fn fold_values_with_init(
    map: &L1Map<[u64; 2], Val24>,
    init: u64,
    a: &u64,
    c_val: u64,
    b: &u64,
) -> u64 {
    let it = match map {
        L1Map::Tree(m) => L1MapIter::Tree(m.iter()),
        L1Map::Flat(d) => L1MapIter::Flat(d.iter()),
    };
    fold_values_boundary(L1Values(it), init, FoldCtx { a, b, c: &c_val })
}

/// Reconstructed node #115 FDE `0x3bee3a0..0x3bee48d` (237 B).
#[inline(never)]
pub fn map_values_fold(
    map: &L1Map<[u64; 2], Val24>,
    a: &u64,
    c_val: u64,
    b: &u64,
) -> u64 {
    let it = match map {
        L1Map::Tree(m) => L1MapIter::Tree(m.iter()),
        L1Map::Flat(d) => L1MapIter::Flat(d.iter()),
    };
    let ctx = FoldCtx { a, b, c: &c_val };
    fold_values_boundary(L1Values(it), 0, ctx)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::mem::{offset_of, size_of};

    fn val(w0: u64, w1: u64, w2: u64) -> Val24 {
        Val24 { words: [w0, w1, w2] }
    }

    #[test]
    fn native_layouts_match_observed_sizes_and_strides() {
        assert_eq!(size_of::<Val24>(), 24);
        assert_eq!(offset_of!(Val24, words), 0);
        assert_eq!(size_of::<([u64; 2], Val24)>(), 40);
        assert_eq!(size_of::<L1Map<[u64; 2], Val24>>(), 32);
        assert_eq!(size_of::<L1MapIter<'_, [u64; 2], Val24>>(), 72);
        assert_eq!(size_of::<L1Values<'_, [u64; 2], Val24>>(), 72);
        assert_eq!(size_of::<FoldCtx<'_>>(), 24);
    }

    #[test]
    fn wrapped_flat_deque_iterates_all_elements_in_logical_order() {
        let mut d = VecDeque::with_capacity(4);
        for i in 0u64..4 {
            d.push_back(([i, 0], val(i, i * 10, i * 100)));
        }
        d.pop_front();
        d.pop_front();
        d.push_back(([4, 0], val(4, 40, 400)));
        d.push_back(([5, 0], val(5, 50, 500)));
        assert!(!d.as_slices().1.is_empty());

        let m = L1Map::Flat(d);
        let it = match &m {
            L1Map::Flat(dq) => L1MapIter::Flat(dq.iter()),
            L1Map::Tree(tm) => L1MapIter::Tree(tm.iter()),
        };
        let collected: Vec<u64> = it.map(|(_, v)| v.words[2]).collect();
        assert_eq!(collected, vec![200, 300, 400, 500]);
    }

    #[test]
    fn multilevel_btree_iterates_in_sorted_key_order() {
        let mut bt = BTreeMap::new();
        for i in (1u64..=120).rev() {
            bt.insert([i, i ^ 0xff], val(i, 0, i * 3));
        }
        let m = L1Map::Tree(bt);
        let it = match &m {
            L1Map::Flat(dq) => L1MapIter::Flat(dq.iter()),
            L1Map::Tree(tm) => L1MapIter::Tree(tm.iter()),
        };
        let sum: u64 = it.map(|(_, v)| v.words[2]).sum();
        assert_eq!(sum, 3 * (120 * 121 / 2));
    }

    #[test]
    fn empty_flat_and_tree_maps_yield_empty_iterators() {
        let m_flat: L1Map<[u64; 2], Val24> = L1Map::Flat(VecDeque::new());
        let m_tree: L1Map<[u64; 2], Val24> = L1Map::Tree(BTreeMap::new());
        for m in [&m_flat, &m_tree] {
            let mut it = match m {
                L1Map::Flat(dq) => L1MapIter::Flat(dq.iter()),
                L1Map::Tree(tm) => L1MapIter::Tree(tm.iter()),
            };
            assert!(it.next().is_none());
        }
    }

    #[test]
    fn entry_points_dispatch_without_panicking() {
        let m_flat: L1Map<[u64; 2], Val24> = L1Map::Flat(VecDeque::new());
        let m_tree: L1Map<[u64; 2], Val24> = L1Map::Tree(BTreeMap::new());
        let a = 11u64;
        let b = 22u64;
        assert_eq!(map_values_fold(&m_flat, &a, 0, &b), 0);
        assert_eq!(map_values_fold(&m_tree, &a, 0, &b), 0);
        assert_eq!(fold_values_with_init(&m_flat, 7, &a, 3, &b), 7);
    }
}
