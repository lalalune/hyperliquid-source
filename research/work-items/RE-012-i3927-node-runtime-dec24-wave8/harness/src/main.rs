//! Clean-room model for the RE-012 dec24 wave 8 windows of node #115 (issue #3927).
//! Compiled and compared only; the program is never run. Type names are ours, apart from L1Map.
#![allow(dead_code)]
use std::collections::{btree_map, vec_deque, BTreeMap, BTreeSet, VecDeque};
use std::hint::black_box;

mod jem_shim;

#[global_allocator]
static ALLOC: jem_shim::Jemalloc = jem_shim::Jemalloc;

pub enum L1Map<K, V> { Small(VecDeque<(K, V)>), Large(BTreeMap<K, V>) }
pub enum Iter<'a, K, V> { Small(vec_deque::Iter<'a, (K, V)>), Large(btree_map::Iter<'a, K, V>) }
pub enum IterMut<'a, K, V> { Small(vec_deque::IterMut<'a, (K, V)>), Large(btree_map::IterMut<'a, K, V>) }
impl<'a, K, V> Iterator for Iter<'a, K, V> {
    type Item = (&'a K, &'a V);
    #[inline]
    fn next(&mut self) -> Option<Self::Item> {
        match self { Iter::Small(i) => i.next().map(|(k, v)| (k, v)), Iter::Large(i) => i.next() }
    }
}
impl<'a, K, V> Iterator for IterMut<'a, K, V> {
    type Item = (&'a K, &'a mut V);
    fn next(&mut self) -> Option<Self::Item> {
        match self { IterMut::Small(i) => i.next().map(|(k, v)| (&*k, v)), IterMut::Large(i) => i.next() }
    }
}
impl<K, V> L1Map<K, V> {
    pub fn iter(&self) -> Iter<'_, K, V> {
        match self { L1Map::Small(q) => Iter::Small(q.iter()), L1Map::Large(m) => Iter::Large(m.iter()) }
    }
    pub fn iter_mut(&mut self) -> IterMut<'_, K, V> {
        match self { L1Map::Small(q) => IterMut::Small(q.iter_mut()), L1Map::Large(m) => IterMut::Large(m.iter_mut()) }
    }
}
pub struct Peer { w: [u64; 20], n: u32, kind: u8 }
#[inline(never)]
pub fn rows<'a>(m: &'a mut L1Map<u64, Peer>, k: &'a u8) -> Vec<(&'a u64, &'a mut Peer)> { m.iter_mut().filter(|(_, v)| v.kind == *k).collect() }
/// Second user of the mutable iterator, so that its `next` stays out of line.
#[inline(never)]
pub fn all(m: &mut L1Map<u64, Peer>) -> usize { let mut n = 0; for (k, v) in m.iter_mut() { v.n = *k as u32; n += 1; } n }

pub type Addr = [u8; 20];
/// Record whose key set starts at +0x20.
pub struct Known { w: [u64; 4], set: BTreeSet<Addr> }
#[inline(never)]
pub fn keys(m: &L1Map<Addr, u32>, x: &Known) -> Vec<Addr> { m.iter().map(|(k, _)| *k).filter(move |k| !x.set.contains(k)).collect() }

fn main() {
    black_box((rows as fn(_, _) -> _, all as fn(&mut _) -> _, keys as fn(&_, &_) -> _));
}
