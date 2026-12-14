#![forbid(unsafe_code)]
#![allow(dead_code, clippy::type_complexity)]
//! l1deque round 6 (c, v6): S88 = (BTreeSet<u64>, VecDeque<u64>, Result<VecDeque<(K, V216)>, BTreeMap<K, V216>>, ())
//! under BTreeMap<[u8; 20], S88>; glue and map operations plus operations and drop glue callers of the inner BTreeMap<K, V216>; codegen-units 2 for this crate.
use std::collections::{btree_map, BTreeMap, BTreeSet, VecDeque};
use std::hint::black_box;
macro_rules! dp { ($($t:ty),*) => { $( black_box(core::ptr::drop_in_place::<$t> as unsafe fn(*mut $t)); )* }; }
macro_rules! nx { ($t:ty, $i:ty) => { black_box(<$t as Iterator>::next as fn(&mut $t) -> Option<$i>); }; }
macro_rules! nb { ($t:ty, $i:ty) => { black_box(<$t as DoubleEndedIterator>::next_back as fn(&mut $t) -> Option<$i>); }; }
macro_rules! inner { ($k:ty, $v:ty) => {
    dp!(BTreeMap<$k, $v>);
    nx!(btree_map::IntoIter<$k, $v>, ($k, $v));
    nb!(btree_map::IntoIter<$k, $v>, ($k, $v));
}; }
macro_rules! mapops { ($k:ty, $v:ty) => {
    black_box(BTreeMap::<$k, $v>::insert as fn(&mut BTreeMap<$k, $v>, $k, $v) -> Option<$v>);
    black_box(BTreeMap::<$k, $v>::entry as fn(&'static mut BTreeMap<$k, $v>, $k) -> btree_map::Entry<'static, $k, $v>);
    black_box(btree_map::VacantEntry::<'static, $k, $v>::insert_entry as fn(btree_map::VacantEntry<'static, $k, $v>, $v) -> btree_map::OccupiedEntry<'static, $k, $v>);
    black_box(btree_map::VacantEntry::<'static, $k, $v>::insert as fn(btree_map::VacantEntry<'static, $k, $v>, $v) -> &'static mut $v);
    black_box(BTreeMap::<$k, $v>::remove::<$k> as fn(&mut BTreeMap<$k, $v>, &$k) -> Option<$v>);
    black_box(btree_map::OccupiedEntry::<'static, $k, $v>::remove_entry as fn(btree_map::OccupiedEntry<'static, $k, $v>) -> ($k, $v));
    black_box(btree_map::OccupiedEntry::<'static, $k, $v>::remove as fn(btree_map::OccupiedEntry<'static, $k, $v>) -> $v);
    black_box(<BTreeMap<$k, $v> as FromIterator<($k, $v)>>::from_iter::<Vec<($k, $v)>> as fn(Vec<($k, $v)>) -> BTreeMap<$k, $v>);
    black_box(<BTreeMap<$k, $v> as Clone>::clone as fn(&BTreeMap<$k, $v>) -> BTreeMap<$k, $v>);
    black_box(BTreeMap::<$k, $v>::pop_first as fn(&mut BTreeMap<$k, $v>) -> Option<($k, $v)>);
    black_box(BTreeMap::<$k, $v>::pop_last as fn(&mut BTreeMap<$k, $v>) -> Option<($k, $v)>);
    black_box(BTreeMap::<$k, $v>::split_off::<$k> as fn(&mut BTreeMap<$k, $v>, &$k) -> BTreeMap<$k, $v>);
    black_box(BTreeMap::<$k, $v>::append as fn(&mut BTreeMap<$k, $v>, &mut BTreeMap<$k, $v>));
    dp!(BTreeMap<$k, $v>, btree_map::IntoIter<$k, $v>, ($k, $v), Vec<($k, $v)>);
    nx!(btree_map::IntoIter<$k, $v>, ($k, $v));
    nb!(btree_map::IntoIter<$k, $v>, ($k, $v));
}; }

pub type R<K, V> = Result<VecDeque<(K, V)>, BTreeMap<K, V>>;
pub type V200<T> = (Option<u64>, ([u64; 4], Vec<u64>), ([u64; 2], Option<Vec<[u8; 32]>>), T);
pub type V216<T> = Result<(V200<T>, [u64; 2]), V200<T>>;
/// S88 flat with a trailing zero-sized field: the BTreeSet<u64> is declared (and dropped) first, VecDeque<u64> and
/// the deque-or-map follow; the trailing () lets rustc reorder all three by niche size, which puts VecDeque<u64> at
/// +0, R at +0x20 and BTreeSet at +0x40 as #115's drop glue shows.
pub type S88<K, T> = (BTreeSet<u64>, VecDeque<u64>, R<K, V216<T>>, ());

pub mod c0 { use super::*;
    #[inline(never)] pub fn a() { dp!(VecDeque<(u64, V216<[u64; 11]>)>, R<u64, V216<[u64; 11]>>, S88<u64, [u64; 11]>, Vec<(u64, V216<[u64; 11]>)>, V216<[u64; 11]>); }
    #[inline(never)] pub fn c() { inner!(u64, V216<[u64; 11]>); dp!(btree_map::IntoIter<u64, V216<[u64; 11]>>); inner!(u64, ()); }
    #[inline(never)] pub fn e() { mapops!([u8; 20], S88<u64, [u64; 11]>); }
    #[inline(never)] pub fn x() { mapops!(u64, V216<[u64; 11]>);dp!(Vec<BTreeMap<u64, V216<[u64; 11]>>>, Option<BTreeMap<u64, V216<[u64; 11]>>>, (u64, BTreeMap<u64, V216<[u64; 11]>>), [BTreeMap<u64, V216<[u64; 11]>>; 2]); }
}
pub mod c1 { use super::*;
    #[inline(never)] pub fn a() { dp!(VecDeque<(i64, V216<[u32; 22]>)>, R<i64, V216<[u32; 22]>>, S88<i64, [u32; 22]>, Vec<(i64, V216<[u32; 22]>)>, V216<[u32; 22]>); }
    #[inline(never)] pub fn c() { inner!(i64, V216<[u32; 22]>); dp!(btree_map::IntoIter<i64, V216<[u32; 22]>>); }
    #[inline(never)] pub fn e() { mapops!(([u8; 20],), S88<i64, [u32; 22]>); }
    #[inline(never)] pub fn x() { mapops!(i64, V216<[u32; 22]>);dp!(Vec<BTreeMap<i64, V216<[u32; 22]>>>, Option<BTreeMap<i64, V216<[u32; 22]>>>, (i64, BTreeMap<i64, V216<[u32; 22]>>), [BTreeMap<i64, V216<[u32; 22]>>; 2]); }
}
pub fn run_all(_n: usize) {
    c0::a(); c0::c(); c0::e(); c0::x(); c1::a(); c1::c(); c1::e(); c1::x();
}
