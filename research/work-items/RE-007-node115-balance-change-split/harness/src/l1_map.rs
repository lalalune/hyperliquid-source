// SPDX-License-Identifier: MIT
//! Ordered map: a sorted ring for few rows, a tree for many, with entries (after src/node115-base of this repository).
use std::collections::{btree_map, vec_deque, BTreeMap, VecDeque};

/// The ring variant is declared first.
pub enum L1Map<K, V> { Small(VecDeque<(K, V)>), Large(BTreeMap<K, V>) }
pub enum Iter<'a, K, V> { Small(vec_deque::Iter<'a, (K, V)>), Large(btree_map::Iter<'a, K, V>) }
pub enum Entry<'a, K, V> { Vacant(VacantEntry<'a, K, V>), Occupied(OccupiedEntry<'a, K, V>) }
pub enum VacantEntry<'a, K, V> { Small { map: &'a mut VecDeque<(K, V)>, idx: usize, key: K }, Large(btree_map::VacantEntry<'a, K, V>) }
pub enum OccupiedEntry<'a, K, V> { Small { map: &'a mut VecDeque<(K, V)>, idx: usize }, Large(btree_map::OccupiedEntry<'a, K, V>) }

/// Binary search of a ring by key; a call in the node.
#[inline(never)]
fn find<K: Ord, V>(rows: &VecDeque<(K, V)>, key: &K) -> Result<usize, usize> { rows.binary_search_by(|r| r.0.cmp(key)) }

impl<K, V> Default for L1Map<K, V> { fn default() -> Self { Self::Small(VecDeque::new()) } }
impl<K: Ord, V> L1Map<K, V> {
    pub fn get(&self, key: &K) -> Option<&V> {
        match self {
            Self::Small(rows) => { let i = find(rows, key).ok()?; rows.get(i).map(|r| &r.1) }
            Self::Large(tree) => tree.get(key),
        }
    }
    #[inline(never)]
    pub fn entry(&mut self, key: K) -> Entry<'_, K, V> {
        let position = if let Self::Small(rows) = self {
            let position = find(rows, &key);
            if position.is_err() && rows.len() >= 64 { *self = Self::Large(std::mem::take(rows).into_iter().collect()); }
            Some(position)
        } else { None };
        match self {
            Self::Small(rows) => match position.expect("compact map was searched") {
                Ok(idx) => Entry::Occupied(OccupiedEntry::Small { map: rows, idx }),
                Err(idx) => Entry::Vacant(VacantEntry::Small { map: rows, idx, key }),
            },
            Self::Large(tree) => match tree.entry(key) {
                btree_map::Entry::Vacant(entry) => Entry::Vacant(VacantEntry::Large(entry)),
                btree_map::Entry::Occupied(entry) => Entry::Occupied(OccupiedEntry::Large(entry)),
            },
        }
    }
    #[inline(never)]
    pub fn insert(&mut self, key: K, value: V) {
        match self.entry(key) {
            Entry::Occupied(mut entry) => { entry.insert(value); }
            Entry::Vacant(entry) => { entry.insert(value); }
        }
    }
    /// Build device: takes the address of `find`, so that it keeps its key argument by reference.
    #[inline(never)]
    pub fn keep() { std::hint::black_box(find::<K, V> as fn(&VecDeque<(K, V)>, &K) -> Result<usize, usize>); }
}
impl<'a, K: Ord, V> OccupiedEntry<'a, K, V> {
    #[inline(never)]
    pub fn get(&self) -> &V {
        match self { Self::Small { map, idx } => &map.get(*idx).expect("Out of bounds access").1, Self::Large(entry) => entry.get() }
    }
    pub fn into_mut(self) -> &'a mut V {
        match self { Self::Small { map, idx } => &mut map.get_mut(idx).expect("Out of bounds access").1, Self::Large(entry) => entry.into_mut() }
    }
    #[inline(never)]
    pub fn insert(&mut self, value: V) -> V {
        let slot = match self { Self::Small { map, idx } => &mut map.get_mut(*idx).expect("Out of bounds access").1, Self::Large(entry) => entry.get_mut() };
        std::mem::replace(slot, value)
    }
}
impl<'a, K: Ord, V> VacantEntry<'a, K, V> {
    #[inline]
    pub fn insert(self, value: V) { let entry = self.insert_entry(value); entry.get(); }
    #[inline(never)]
    pub fn insert_entry(self, value: V) -> OccupiedEntry<'a, K, V> {
        match self {
            Self::Small { map, idx, key } => { map.insert(idx, (key, value)); OccupiedEntry::Small { map, idx } }
            Self::Large(entry) => OccupiedEntry::Large(entry.insert_entry(value)),
        }
    }
}
impl<'a, K: Ord, V: Default> Entry<'a, K, V> {
    #[inline(never)]
    pub fn or_default(self) -> &'a mut V {
        match self { Self::Occupied(entry) => entry.into_mut(), Self::Vacant(entry) => entry.insert_entry(V::default()).into_mut() }
    }
}
impl<K, V> L1Map<K, V> {
    /// The rows in key order. The adapter makes the iterator a value that is built first and then moved, as in the node.
    pub fn iter(&self) -> impl Iterator<Item = (&K, &V)> {
        let rows = match self { Self::Small(rows) => Iter::Small(rows.iter()), Self::Large(tree) => Iter::Large(tree.iter()) };
        rows.map(|(k, v)| (k, v))
    }
}
impl<K, V> L1Map<K, V> {
    #[allow(dead_code)]
    pub fn rows(&self) -> Iter<'_, K, V> { match self { Self::Small(rows) => Iter::Small(rows.iter()), Self::Large(tree) => Iter::Large(tree.iter()) } }
}
impl<'a, K, V> IntoIterator for &'a L1Map<K, V> {
    type Item = (&'a K, &'a V);
    type IntoIter = Iter<'a, K, V>;
    fn into_iter(self) -> Iter<'a, K, V> { self.rows() }
}
impl<'a, K, V> Iterator for Iter<'a, K, V> {
    type Item = (&'a K, &'a V);
    fn next(&mut self) -> Option<(&'a K, &'a V)> {
        match self { Self::Small(rows) => rows.next().map(|(k, v)| (k, v)), Self::Large(tree) => tree.next() }
    }
    fn size_hint(&self) -> (usize, Option<usize>) {
        match self { Self::Small(rows) => rows.size_hint(), Self::Large(tree) => tree.size_hint() }
    }
}
/// Build device: direct users of the tree iterator beside the map's own.
#[inline(never)]
pub fn tree_rows<K: Copy, V: Copy>(tree: &BTreeMap<K, V>) -> Vec<(K, V)> { tree.iter().map(|(k, v)| (*k, *v)).collect() }
#[inline(never)]
pub fn tree_pairs<K: Copy + Ord, V: Copy + Ord>(tree: &BTreeMap<K, V>) -> Option<(K, V)> { let mut rows = tree.iter(); let a = rows.next()?; let b = rows.next()?; Some(if a > b { (*a.0, *b.1) } else { (*b.0, *a.1) }) }
macro_rules! w { ($x:ident: $($i:literal)*) => { $(black_box($x + $i);)* } }
macro_rules! w8 { ($x:ident: $($i:literal)*) => { $(w!($x: 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18 19 20 21 22 23 24 25 26 27 28 29 30 31 32); black_box($i);)* } }
use std::hint::black_box;
/// Extra code that only gives a codegen unit weight (build device).
pub trait Filler { fn fill(x: u64); }
impl Filler for L1Map<u8, u8> { #[inline(never)] fn fill(x: u64) { w8!(x: 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18 19 20 21 22 23 24 25 26 27 28 29 30 31 32); } }
impl Filler for BTreeMap<u8, u8> { #[inline(never)] fn fill(x: u64) { w8!(x: 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18 19 20 21 22 23 24 25 26 27 28 29 30 31 32); } }
impl Filler for Vec<super::Wei> { #[inline(never)] fn fill(x: u64) { w8!(x: 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18 19 20 21 22 23 24 25 26 27 28 29 30 31 32); } }

impl Filler for super::Changes { #[inline(never)] fn fill(x: u64) { w8!(x: 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18 19 20 21 22 23 24 25 26 27 28 29 30 31 32); } }
