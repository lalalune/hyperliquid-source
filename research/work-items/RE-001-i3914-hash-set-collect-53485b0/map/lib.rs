//! Sorted map of the vote trackers and the collect of its keys into a set. Names are ours.
use std::collections::{btree_map, vec_deque, BTreeMap, BTreeSet, VecDeque};
/// Sorted deque while small, tree from 32 entries on.
#[derive(Clone)]
pub enum Rep<K, V> {
    Small(VecDeque<(K, V)>),
    Large(BTreeMap<K, V>),
}
#[derive(Clone)]
pub struct L1Map<K, V>(Rep<K, V>);

pub enum Entries<'a, K, V> {
    Small(vec_deque::Iter<'a, (K, V)>),
    Large(btree_map::Iter<'a, K, V>),
}

impl<'a, K, V> Iterator for Entries<'a, K, V> {
    type Item = (&'a K, &'a V);
    #[inline]
    fn next(&mut self) -> Option<Self::Item> {
        match self {
            Entries::Small(e) => e.next().map(|(k, v)| (k, v)),
            Entries::Large(e) => e.next(),
        }
    }
    #[inline]
    fn size_hint(&self) -> (usize, Option<usize>) {
        match self {
            Entries::Small(e) => e.size_hint(),
            Entries::Large(e) => e.size_hint(),
        }
    }
}

pub struct MapIter<'a, K, V> {
    entries: Entries<'a, K, V>,
}

impl<'a, K, V> Iterator for MapIter<'a, K, V> {
    type Item = (&'a K, &'a V);
    #[inline]
    fn next(&mut self) -> Option<Self::Item> {
        self.entries.next()
    }
    #[inline]
    fn size_hint(&self) -> (usize, Option<usize>) {
        self.entries.size_hint()
    }
}

pub struct Keys<'a, K, V>(MapIter<'a, K, V>);

impl<'a, K, V> Iterator for Keys<'a, K, V> {
    type Item = &'a K;
    #[inline]
    fn next(&mut self) -> Option<Self::Item> {
        self.0.next().map(|(k, _)| k)
    }
    #[inline]
    fn size_hint(&self) -> (usize, Option<usize>) {
        self.0.size_hint()
    }
}


impl<K, V> L1Map<K, V> {
    pub fn new(rep: Rep<K, V>) -> Self {
        L1Map(rep)
    }
    #[inline]
    pub fn keys(&self) -> Keys<'_, K, V> {
        let entries = match &self.0 {
            Rep::Small(e) => Entries::Small(e.iter()),
            Rep::Large(e) => Entries::Large(e.iter()),
        };
        Keys(MapIter { entries })
    }
}
pub type Hash = [u8; 32];
#[derive(Clone, Copy)]
pub struct Signature(pub [u64; 9]);
/// Makes the large sort an item of this crate, so that the collector calls it through the GOT.
pub fn sort_hashes(v: &mut Vec<Hash>) { v.sort() }
/// The set of keys of a map: `0x53485b0` for `Hash` and `Signature`.
#[inline(always)]
fn set<K: Ord + Clone, V>(m: &L1Map<K, V>) -> BTreeSet<K> { m.keys().cloned().collect() }
#[inline(never)]
pub fn push<K: Ord + Clone, V>(m: &L1Map<K, V>, o: &mut Vec<BTreeSet<K>>) { o.push(set(m)); }
#[inline(never)]
pub fn count<K: Ord + Clone, V>(m: &L1Map<K, V>) -> usize { set(m).len() }
#[inline(never)]
pub fn has<K: Ord + Clone, V>(m: &L1Map<K, V>, h: &K) -> bool { set(m).contains(h) }
