//! `VecDeque<(K, V)>` into `BTreeMap<K, V>`: the promotion of the node's ordered map from ring to tree, for several row layouts.
#![allow(dead_code)]
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::hint::black_box;
#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct User(pub [u8; 20]);
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct UserNonce(pub User, pub u64);
/// The node's ordered map: a ring while it is small, a tree when it is large.
pub enum Map<K, V> { Small(VecDeque<(K, V)>), Large(BTreeMap<K, V>) }
pub struct Tail<T, const N: usize>(pub T, pub [u64; N]);
type Small = Map<u64, u64>;
type Strings = Map<u64, String>;
type Users = Map<User, BTreeSet<u64>>;

/// Promotion of one ring.
#[inline(never)]
pub fn promote<K: Ord, V>(ring: VecDeque<(K, V)>) -> BTreeMap<K, V> { ring.into_iter().collect() }

/// Conversions in the other direction and other vector users: optional parts that only change what is inlined.
#[inline(never)]
pub fn demote<K, V>(tree: BTreeMap<K, V>) -> VecDeque<(K, V)> { tree.into_iter().collect() }
#[inline(never)]
pub fn other_tree(d: BTreeMap<u32, [u32; 5]>) -> Vec<(u32, [u32; 5])> { d.into_iter().collect() }
#[inline(never)]
pub fn other_words(d: &[u32]) -> Vec<u32> { d.iter().map(|x| x ^ 5).filter(|x| *x != 9).collect() }
#[inline(never)]
pub fn insert<K: Ord, V>(map: &mut Map<K, V>, k: K, v: V) {
    match map {
        Map::Large(tree) => { tree.insert(k, v); }
        Map::Small(ring) => {
            match ring.binary_search_by(|r| r.0.cmp(&k)) { Ok(i) => ring[i].1 = v, Err(i) => ring.insert(i, (k, v)) }
            if ring.len() > 64 { *map = Map::Large(promote(std::mem::take(ring))); }
        }
    }
}

type StringRow = Tail<String, 11>;
type NonceRow = Tail<Small, 7>;
macro_rules! rows { ($m:ident) => { $m!(String, StringRow); $m!(UserNonce, NonceRow); } }
macro_rules! more { ($m:ident) => {
    #[cfg(r0)] { $m!(String, Tail<Small, 10>); $m!(String, Tail<BTreeMap<u64, u64>, 11>); }
    #[cfg(r1)] { $m!(u64, Tail<(String, String), 10>); $m!(u64, Tail<Small, 12>); }
    #[cfg(r2)] { $m!(UserNonce, Tail<Strings, 7>); $m!(UserNonce, Tail<Users, 7>); }
    #[cfg(r3)] { $m!(UserNonce, Tail<Vec<String>, 8>); $m!(u64, Tail<(String, String), 8>); }
    #[cfg(r4)] { $m!(User, [u64; 4]); $m!(u64, u64); $m!(u64, [u64; 5]); $m!(User, u64); }
    #[cfg(r5)] { $m!(u64, [u64; 30]); $m!(u32, [u64; 20]); $m!(User, [u64; 9]); }
} }

fn main() {
    macro_rules! go { ($k:ty, $v:ty) => { black_box(promote(black_box(VecDeque::<($k, $v)>::new()))); } }
    rows!(go);
    more!(go);
    #[cfg(d0)] { macro_rules! m { ($k:ty, $v:ty) => { drop(black_box(VecDeque::<($k, $v)>::new())); } } rows!(m); more!(m); }
    #[cfg(d1)] { macro_rules! m { ($k:ty, $v:ty) => { drop(black_box(Vec::<($k, $v)>::new())); } } rows!(m); more!(m); }
    #[cfg(d2)] { macro_rules! m { ($k:ty, $v:ty) => { drop(black_box(BTreeMap::<$k, $v>::new())); } } rows!(m); more!(m); }
    #[cfg(d3)] { macro_rules! m { ($k:ty, $v:ty) => { black_box(insert::<$k, $v> as *const ()); } } rows!(m); more!(m); }
    #[cfg(d4)] { macro_rules! m { ($k:ty, $v:ty) => { black_box(demote::<$k, $v> as *const ()); } } rows!(m); more!(m); }
    #[cfg(d5)] { black_box(other_tree as *const ()); }
    #[cfg(d6)] { black_box(other_words as *const ()); }
    #[cfg(d7)] { macro_rules! m { ($k:ty, $v:ty) => { black_box(Vec::<($k, $v)>::with_capacity(black_box(3))); } } rows!(m); more!(m); }
    #[cfg(d8)] { black_box(Vec::<u8>::with_capacity(black_box(3))); black_box(Vec::<[u32; 3]>::with_capacity(black_box(3))); black_box(String::with_capacity(black_box(8))); }
    #[cfg(d9)] { black_box(black_box(BTreeSet::<User>::new()).into_iter().collect::<Vec<_>>()); black_box(black_box(VecDeque::<u16>::new()).into_iter().collect::<Vec<_>>()); }
    #[cfg(d10)] { black_box(black_box(vec![1u64]).clone()); black_box(black_box(vec![User([0; 20])]).clone()); }
    #[cfg(any(f0, f1, f2, f3, f4, f5, f6, f7))]
    fill::run(black_box(3));
}
#[cfg(any(f0, f1, f2, f3, f4, f5, f6, f7))]
mod fill;
