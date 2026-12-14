#![forbid(unsafe_code)]
#![allow(dead_code, clippy::type_complexity)]
//! dequemap round 5 (m): capacity-niche "deque or map" values R<K, V> = Result<VecDeque<(K, V)>, BTreeMap<K, V>>
//! whose element drops are out of line in #115. T224 = (u64, V216), V216 a two-variant Result over a 200-byte
//! tuple (niche tag at +0, Vec<u64> at +0x30, Option<Vec<[u8; 32]>> at +0x58), held as
//! S88 = (BTreeSet<u64>, (VecDeque<u64>, R<u64, V216>)) in BTreeMap<[u8; 20], S88>; T96 = ([i64; 4], (R1, R2))
//! held as P72 = (u64, (R<[i64; 4], (R1, R2)>, [u64; 4])) in BTreeMap<u64, P72>. Each container drop has several
//! drop_in_place callers so VecDeque::drop and the element drops stay out of line; the inner maps get IntoIter
//! next/next_back context so dying_next stays out of line. One module per glue or caller group; 80-byte
//! (u64, (R96, [u64; 5])) deque insert_mut/insert (which drop the value on unwind) under two key
//! spellings. Fn pointers only; default codegen units.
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
pub type V200 = (Option<u64>, ([u64; 4], Vec<u64>), ([u64; 2], Option<Vec<[u8; 32]>>), [u64; 11]);
pub type V216 = Result<(V200, [u64; 2]), V200>;
pub type L224 = R<u64, V216>;
pub type S88 = (BTreeSet<u64>, (VecDeque<u64>, L224));
pub type R1 = Result<VecDeque<[u64; 13]>, BTreeMap<[u64; 4], [u64; 9]>>;
pub type R2 = Result<VecDeque<[u64; 12]>, BTreeMap<u64, [u32; 21]>>;
pub type V64 = (R1, R2);
pub type R96 = Result<VecDeque<([i64; 4], V64)>, BTreeMap<[i64; 4], V64>>;
pub type P72 = (u64, (R96, [u64; 4]));


/// T224 glue: 0x24fc7a0 VecDeque<T224>::drop, 0x24ade60, 0x1c55220, 0x2474750, 0x1c5faf0
pub mod g224 { use super::*;
    #[inline(never)] pub fn a() { dp!(VecDeque<(u64, V216)>, L224); }
    #[inline(never)] pub fn b() { dp!((VecDeque<u64>, L224), S88, Vec<(u64, V216)>, V216); }
    #[inline(never)] pub fn c() { inner!(u64, V216); dp!(btree_map::IntoIter<u64, V216>); inner!(u64, ()); }
    #[inline(never)] pub fn d() { inner!(u64, V200); dp!(V200, VecDeque<(u64, V200)>, R<u64, V200>, Vec<(u64, V200)>); }
}
/// T224 callers: BTreeMap<[u8; 20], S88> (K+V 108) under two layout-equal key spellings
pub mod m224a { use super::*; #[inline(never)] pub fn a() { mapops!([u8; 20], S88); } }
pub mod m224b { use super::*; #[inline(never)] pub fn a() { mapops!(([u8; 20],), S88); } }
/// T96 glue: 0x24fc670 VecDeque<T96>::drop, 0x24adf30 drop (R1, R2), 0x24b35b0, 0x1c57bf0, 0x1c58040
pub mod g96 { use super::*;
    #[inline(never)] pub fn a() { dp!(VecDeque<([i64; 4], V64)>, R96); }
    #[inline(never)] pub fn b() { dp!(P72, (R96, [u64; 4]), Vec<([i64; 4], V64)>); }
    #[inline(never)] pub fn c() { dp!(V64, R1, R2, ([i64; 4], V64)); }
    #[inline(never)] pub fn d() { inner!([i64; 4], V64); dp!(btree_map::IntoIter<[i64; 4], V64>); }
    #[inline(never)] pub fn e() { inner!([u64; 4], [u64; 9]); inner!(u64, [u32; 21]); }
}
/// T96 callers: BTreeMap<u64, P72> (K+V 80) under two key spellings
pub mod m96a { use super::*; #[inline(never)] pub fn a() { mapops!(u64, P72); } }
pub mod m96b { use super::*; #[inline(never)] pub fn a() { mapops!(i64, P72); } }

/// 80-byte deque elements (u64, (R96, [u64; 5])) whose drop is the P72 drop body: insert_mut/insert
pub mod vd80 { use super::*;
    pub type E80 = (u64, (R96, [u64; 5]));
    pub type F80 = (i64, (R96, [u64; 5]));
    #[inline(never)] pub fn a() {
        black_box(VecDeque::<E80>::insert_mut as for<'a> fn(&'a mut VecDeque<E80>, usize, E80) -> &'a mut E80);
        black_box(VecDeque::<E80>::insert as fn(&mut VecDeque<E80>, usize, E80));
        dp!(E80);
    }
    #[inline(never)] pub fn b() {
        black_box(VecDeque::<F80>::insert_mut as for<'a> fn(&'a mut VecDeque<F80>, usize, F80) -> &'a mut F80);
        black_box(VecDeque::<F80>::insert as fn(&mut VecDeque<F80>, usize, F80));
        dp!(F80);
    }
}
pub fn run_all(_n: usize) {
    vd80::a(); vd80::b();
    g224::a(); g224::b(); g224::c(); g224::d(); m224a::a(); m224b::a();
    g96::a(); g96::b(); g96::c(); g96::d(); g96::e(); m96a::a(); m96b::a();
}
