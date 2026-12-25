//! Members of one L1Map that another L1Map also holds, collected into a BTreeSet.
//! Built to compare the out-of-line Map::try_fold step behind Filter::next with node #115
//! 0x294d600 (caller BTreeSet::from_iter 0x22bce50, RE-001-node115-filtered-row-sets).
//! L1Map is the hybrid map used across l1: a sorted VecDeque of rows while small,
//! a BTreeMap when large. Value types are layout stand-ins (248-byte rows, u64).
#![allow(dead_code)]
#[cfg(not(test))]
extern crate base;
use std::collections::{BTreeMap, BTreeSet, VecDeque};
pub type Address = [u8; 20];
pub enum L1Map<K, V> {
    Small(VecDeque<(K, V)>),
    Large(BTreeMap<K, V>),
}
pub enum Either<L, R> {
    Left(L),
    Right(R),
}
impl<L: Iterator, R: Iterator<Item = L::Item>> Iterator for Either<L, R> {
    type Item = L::Item;
    fn next(&mut self) -> Option<Self::Item> {
        match self {
            Self::Left(left) => left.next(),
            Self::Right(right) => right.next(),
        }
    }
}
impl<K: Ord, V> L1Map<K, V> {
    pub fn iter(&self) -> impl Iterator<Item = (&K, &V)> {
        match self {
            Self::Small(rows) => Either::Left(rows.iter().map(|(k, v)| (k, v))),
            Self::Large(rows) => Either::Right(rows.iter()),
        }
    }
    #[inline]
    pub fn contains_key(&self, key: &K) -> bool {
        match self {
            Self::Small(rows) => rows.binary_search_by(|(k, _)| k.cmp(key)).is_ok(),
            Self::Large(tree) => tree.contains_key(key),
        }
    }
}
pub struct Votes {
    pub seen: L1Map<Address, u64>,
    pub owners: L1Map<Address, [u64; 28]>,
}
#[inline(never)]
#[unsafe(no_mangle)]
pub fn members(v: &Votes) -> BTreeSet<Address> {
    v.owners.iter().map(|(k, _)| *k).filter(|&k| v.seen.contains_key(&k)).collect()
}
