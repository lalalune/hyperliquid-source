//! Probe for two node #115 alloc Vec<Address>::from_iter instantiations (SpecFromIterNested), MIT.
//! keys_of_map: L1Map<Address, u64>::into_iter().map(|(k, _)| k) collected into a BTreeSet<Address> (0x5ba1dd0).
//! addresses_of_set: BTreeSet<Key48>::into_iter().map(|k| k.addr) collected into a BTreeSet<Address> (0x5b885c0).
//! Key48 is a stand-in: node #115 shows only a 48-byte Copy key with an Option-like tag at +0 and the address at +0x18.
#![forbid(unsafe_code)]
use std::collections::{btree_map, vec_deque, BTreeMap, BTreeSet, VecDeque};
use std::hint::black_box;
use tikv_jemallocator::Jemalloc;

#[global_allocator]
static ALLOC: Jemalloc = Jemalloc;

pub type Address = [u8; 20];

pub enum L1Map<K, V> {
    Small(VecDeque<(K, V)>),
    Large(BTreeMap<K, V>),
}

pub enum IntoIter<K, V> {
    Small(vec_deque::IntoIter<(K, V)>),
    Large(btree_map::IntoIter<K, V>),
}

impl<K, V> Iterator for IntoIter<K, V> {
    type Item = (K, V);
    fn next(&mut self) -> Option<(K, V)> {
        match self {
            Self::Small(rows) => rows.next(),
            Self::Large(tree) => tree.next(),
        }
    }
    fn size_hint(&self) -> (usize, Option<usize>) {
        match self {
            Self::Small(rows) => rows.size_hint(),
            Self::Large(tree) => tree.size_hint(),
        }
    }
}

impl<K, V> IntoIterator for L1Map<K, V> {
    type Item = (K, V);
    type IntoIter = IntoIter<K, V>;
    fn into_iter(self) -> IntoIter<K, V> {
        match self {
            Self::Small(rows) => IntoIter::Small(rows.into_iter()),
            Self::Large(tree) => IntoIter::Large(tree.into_iter()),
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct Key48 {
    pub a: Option<u64>,
    pub b: u64,
    pub addr: Address,
    pub n: u32,
}

#[inline(never)]
pub fn keys_of_map(map: L1Map<Address, u64>) -> BTreeSet<Address> {
    map.into_iter().map(|(k, _)| k).collect()
}

#[inline(never)]
pub fn addresses_of_set(set: BTreeSet<Key48>) -> BTreeSet<Address> {
    set.into_iter().map(|k| k.addr).collect()
}

fn main() {
    let mut rows = VecDeque::new();
    rows.push_back(([9u8; 20], 1u64));
    rows.push_back(([3u8; 20], 2u64));
    rows.push_back(([9u8; 20], 3u64));
    let small = keys_of_map(black_box(L1Map::Small(rows)));
    let large = keys_of_map(black_box(L1Map::Large([([9u8; 20], 1u64), ([3u8; 20], 2u64)].into_iter().collect())));
    assert_eq!(small, large);
    assert_eq!(small.into_iter().collect::<Vec<_>>(), vec![[3u8; 20], [9u8; 20]]);
    let set: BTreeSet<Key48> = [Key48 { a: None, b: 1, addr: [7u8; 20], n: 0 }, Key48 { a: Some(1), b: 2, addr: [7u8; 20], n: 1 }]
        .into_iter()
        .collect();
    assert_eq!(addresses_of_set(black_box(set)).len(), 1);
}
