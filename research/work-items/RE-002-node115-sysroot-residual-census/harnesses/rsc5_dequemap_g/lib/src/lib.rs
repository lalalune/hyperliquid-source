#![forbid(unsafe_code)]
#![allow(dead_code, clippy::type_complexity)]
//! dequemap round 5 (g): capacity-niche "deque or map" values R<K, V> = Result<VecDeque<(K, V)>, BTreeMap<K, V>>
//! whose element drops are out of line in #115. T224 = (u64, V216), V216 a two-variant Result over a 200-byte
//! tuple (niche tag at +0, Vec<u64> at +0x30, Option<Vec<[u8; 32]>> at +0x58), held as
//! S88 = (BTreeSet<u64>, (VecDeque<u64>, R<u64, V216>)) in BTreeMap<[u8; 20], S88>. (Unlike rsc5_dequemap_a,
//! this harness does not instantiate the T96/P72 set.) Each container drop has several
//! drop_in_place callers so VecDeque::drop and the element drops stay out of line; the inner maps get IntoIter
//! next/next_back context so dying_next stays out of line. The T224 set is repeated in eight modules under
//! layout-equal key and tail spellings (half with a V200 context) so each copy gets its own inlining context.
//! Fn pointers only.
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
pub type S88<K, T> = (BTreeSet<u64>, (VecDeque<u64>, R<K, V216<T>>));
/// copy 0: K = u64, tail [u64; 11]
pub mod c0 { use super::*;
    #[inline(never)] pub fn a() { dp!(VecDeque<(u64, V216<[u64; 11]>)>, R<u64, V216<[u64; 11]>>); }
    #[inline(never)] pub fn b() { dp!((VecDeque<u64>, R<u64, V216<[u64; 11]>>), S88<u64, [u64; 11]>, Vec<(u64, V216<[u64; 11]>)>, V216<[u64; 11]>); }
    #[inline(never)] pub fn c() { inner!(u64, V216<[u64; 11]>); dp!(btree_map::IntoIter<u64, V216<[u64; 11]>>); }
    #[inline(never)] pub fn d() { inner!(u64, V200<[u64; 11]>); dp!(V200<[u64; 11]>, VecDeque<(u64, V200<[u64; 11]>)>, R<u64, V200<[u64; 11]>>); }
    #[inline(never)] pub fn e() { mapops!([u8; 20], S88<u64, [u64; 11]>); }
}
/// copy 1: K = i64, tail [u64; 11]
pub mod c1 { use super::*;
    #[inline(never)] pub fn a() { dp!(VecDeque<(i64, V216<[u64; 11]>)>, R<i64, V216<[u64; 11]>>); }
    #[inline(never)] pub fn b() { dp!((VecDeque<u64>, R<i64, V216<[u64; 11]>>), S88<i64, [u64; 11]>, Vec<(i64, V216<[u64; 11]>)>, V216<[u64; 11]>); }
    #[inline(never)] pub fn c() { inner!(i64, V216<[u64; 11]>); dp!(btree_map::IntoIter<i64, V216<[u64; 11]>>); }
    #[inline(never)] pub fn e() { mapops!([u8; 20], S88<i64, [u64; 11]>); }
}
/// copy 2: K = (u64,), tail [i64; 11]
pub mod c2 { use super::*;
    #[inline(never)] pub fn a() { dp!(VecDeque<((u64,), V216<[i64; 11]>)>, R<(u64,), V216<[i64; 11]>>); }
    #[inline(never)] pub fn b() { dp!((VecDeque<u64>, R<(u64,), V216<[i64; 11]>>), S88<(u64,), [i64; 11]>, Vec<((u64,), V216<[i64; 11]>)>, V216<[i64; 11]>); }
    #[inline(never)] pub fn c() { inner!((u64,), V216<[i64; 11]>); dp!(btree_map::IntoIter<(u64,), V216<[i64; 11]>>); }
    #[inline(never)] pub fn d() { inner!((u64,), V200<[i64; 11]>); dp!(V200<[i64; 11]>, VecDeque<((u64,), V200<[i64; 11]>)>, R<(u64,), V200<[i64; 11]>>); }
    #[inline(never)] pub fn e() { mapops!([u8; 20], S88<(u64,), [i64; 11]>); }
}
/// copy 3: K = [u64; 1], tail [i64; 11]
pub mod c3 { use super::*;
    #[inline(never)] pub fn a() { dp!(VecDeque<([u64; 1], V216<[i64; 11]>)>, R<[u64; 1], V216<[i64; 11]>>); }
    #[inline(never)] pub fn b() { dp!((VecDeque<u64>, R<[u64; 1], V216<[i64; 11]>>), S88<[u64; 1], [i64; 11]>, Vec<([u64; 1], V216<[i64; 11]>)>, V216<[i64; 11]>); }
    #[inline(never)] pub fn c() { inner!([u64; 1], V216<[i64; 11]>); dp!(btree_map::IntoIter<[u64; 1], V216<[i64; 11]>>); }
    #[inline(never)] pub fn e() { mapops!([u8; 20], S88<[u64; 1], [i64; 11]>); }
}
/// copy 4: K = u64, tail [u32; 22]
pub mod c4 { use super::*;
    #[inline(never)] pub fn a() { dp!(VecDeque<(u64, V216<[u32; 22]>)>, R<u64, V216<[u32; 22]>>); }
    #[inline(never)] pub fn b() { dp!((VecDeque<u64>, R<u64, V216<[u32; 22]>>), S88<u64, [u32; 22]>, Vec<(u64, V216<[u32; 22]>)>, V216<[u32; 22]>); }
    #[inline(never)] pub fn c() { inner!(u64, V216<[u32; 22]>); dp!(btree_map::IntoIter<u64, V216<[u32; 22]>>); }
    #[inline(never)] pub fn e() { mapops!([u8; 20], S88<u64, [u32; 22]>); }
}
/// copy 5: K = i64, tail [i64; 11]
pub mod c5 { use super::*;
    #[inline(never)] pub fn a() { dp!(VecDeque<(i64, V216<[i64; 11]>)>, R<i64, V216<[i64; 11]>>); }
    #[inline(never)] pub fn b() { dp!((VecDeque<u64>, R<i64, V216<[i64; 11]>>), S88<i64, [i64; 11]>, Vec<(i64, V216<[i64; 11]>)>, V216<[i64; 11]>); }
    #[inline(never)] pub fn c() { inner!(i64, V216<[i64; 11]>); dp!(btree_map::IntoIter<i64, V216<[i64; 11]>>); }
    #[inline(never)] pub fn d() { inner!(i64, V200<[i64; 11]>); dp!(V200<[i64; 11]>, VecDeque<(i64, V200<[i64; 11]>)>, R<i64, V200<[i64; 11]>>); }
    #[inline(never)] pub fn e() { mapops!([u8; 20], S88<i64, [i64; 11]>); }
}
/// copy 6: K = (i64,), tail [u64; 11]
pub mod c6 { use super::*;
    #[inline(never)] pub fn a() { dp!(VecDeque<((i64,), V216<[u64; 11]>)>, R<(i64,), V216<[u64; 11]>>); }
    #[inline(never)] pub fn b() { dp!((VecDeque<u64>, R<(i64,), V216<[u64; 11]>>), S88<(i64,), [u64; 11]>, Vec<((i64,), V216<[u64; 11]>)>, V216<[u64; 11]>); }
    #[inline(never)] pub fn c() { inner!((i64,), V216<[u64; 11]>); dp!(btree_map::IntoIter<(i64,), V216<[u64; 11]>>); }
    #[inline(never)] pub fn e() { mapops!([u8; 20], S88<(i64,), [u64; 11]>); }
}
/// copy 7: K = [i64; 1], tail [u32; 22]
pub mod c7 { use super::*;
    #[inline(never)] pub fn a() { dp!(VecDeque<([i64; 1], V216<[u32; 22]>)>, R<[i64; 1], V216<[u32; 22]>>); }
    #[inline(never)] pub fn b() { dp!((VecDeque<u64>, R<[i64; 1], V216<[u32; 22]>>), S88<[i64; 1], [u32; 22]>, Vec<([i64; 1], V216<[u32; 22]>)>, V216<[u32; 22]>); }
    #[inline(never)] pub fn c() { inner!([i64; 1], V216<[u32; 22]>); dp!(btree_map::IntoIter<[i64; 1], V216<[u32; 22]>>); }
    #[inline(never)] pub fn d() { inner!([i64; 1], V200<[u32; 22]>); dp!(V200<[u32; 22]>, VecDeque<([i64; 1], V200<[u32; 22]>)>, R<[i64; 1], V200<[u32; 22]>>); }
    #[inline(never)] pub fn e() { mapops!([u8; 20], S88<[i64; 1], [u32; 22]>); }
}
pub fn run_all(_n: usize) {
    inner!(u64, ());
    c0::a(); c0::b(); c0::c(); c0::d(); c0::e();
    c1::a(); c1::b(); c1::c(); c1::e();
    c2::a(); c2::b(); c2::c(); c2::d(); c2::e();
    c3::a(); c3::b(); c3::c(); c3::e();
    c4::a(); c4::b(); c4::c(); c4::e();
    c5::a(); c5::b(); c5::c(); c5::d(); c5::e();
    c6::a(); c6::b(); c6::c(); c6::e();
    c7::a(); c7::b(); c7::c(); c7::d(); c7::e();
}
