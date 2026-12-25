//! States behind the profiled reader-writer lock. Names are stand-ins for size, offsets, niche and ownership.
use crate::l1_map::L1Map;
use std::{
    collections::{VecDeque, btree_map, vec_deque},
    hint::black_box,
};

pub type Key = [u8; 20];
/// 16 bytes per key; only the four bytes at +8 are read here.
pub type Values = (u64, [u8; 4], [u8; 4]);

/// 0x38-byte state: the byte behind it in the lock is at +0x38.
#[repr(C)]
pub struct Table {
    pub map: L1Map<Key, Values>,
    pub rest: [u64; 3],
}

/// Borrowing iterator over both representations. The tree arm comes first: with the ring first, or through
/// `L1Map::iter`, each arm sets the tree tag directly and the reader is 2,162 bytes long.
pub enum Rows<'a> {
    Small(vec_deque::Iter<'a, (Key, Values)>),
    Large(btree_map::Iter<'a, Key, Values>),
}
#[inline]
fn rows(map: &L1Map<Key, Values>) -> Rows<'_> {
    match map {
        L1Map::Large(tree) => Rows::Large(tree.iter()),
        L1Map::Small(ring) => Rows::Small(ring.iter()),
    }
}
impl<'a> Iterator for Rows<'a> {
    type Item = (&'a Key, &'a Values);
    #[inline]
    fn next(&mut self) -> Option<Self::Item> {
        match self {
            Self::Small(ring) => ring.next().map(|(k, v)| (k, v)),
            Self::Large(tree) => tree.next(),
        }
    }
}

/// Every key with its four-byte field, as a new map.
pub fn project(map: &L1Map<Key, Values>) -> L1Map<Key, [u8; 4]> {
    rows(map).map(|(k, v)| (*k, v.1)).collect()
}
impl FromIterator<(Key, [u8; 4])> for L1Map<Key, [u8; 4]> {
    fn from_iter<I: IntoIterator<Item = (Key, [u8; 4])>>(entries: I) -> Self {
        build(entries.into_iter().collect())
    }
}
/// Placeholder body for the ordered rebuild at 0x4dbfa80.
#[inline(never)]
fn build(entries: Vec<(Key, [u8; 4])>) -> L1Map<Key, [u8; 4]> {
    assert!(black_box(true));
    L1Map::Small(VecDeque::from(entries))
}

/// 0x40-byte state copied as a whole. The clone reads `word` before the map and the other two after it.
#[repr(C)]
pub struct Snapshot {
    pub first: Option<f64>,
    pub map: L1Map<Key, Key>,
    pub last: f64,
    pub word: u64,
}
impl Clone for Snapshot {
    #[inline]
    fn clone(&self) -> Self {
        let word = self.word;
        let map = self.map.clone();
        Self { last: self.last, first: self.first, map, word }
    }
}
