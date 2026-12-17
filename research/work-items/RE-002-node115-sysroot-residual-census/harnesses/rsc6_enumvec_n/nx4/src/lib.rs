#![forbid(unsafe_code)]
#![allow(dead_code)]
//! mapdrop-d context + IntoIter<[i64; 4], Ec> context + ['tx', 'vx']; cgu 4
use std::collections::{btree_map, btree_set, BTreeMap, VecDeque};
use std::hint::black_box;
macro_rules! dp { ($($t:ty),*) => { $( black_box(core::ptr::drop_in_place::<$t> as unsafe fn(*mut $t)); )* }; }
macro_rules! nx { ($t:ty, $i:ty) => { black_box(<$t as Iterator>::next as fn(&mut $t) -> Option<$i>); }; }
macro_rules! nb { ($t:ty, $i:ty) => { black_box(<$t as DoubleEndedIterator>::next_back as fn(&mut $t) -> Option<$i>); }; }
#[inline(never)]
pub fn push<T>(d: &mut VecDeque<T>, v: T) {
    d.push_back(v);
}
macro_rules! dq { ($t:ty) => {
    black_box(VecDeque::<$t>::insert as fn(&mut VecDeque<$t>, usize, $t));
    black_box(VecDeque::<$t>::insert_mut as for<'a> fn(&'a mut VecDeque<$t>, usize, $t) -> &'a mut $t);
    black_box(push::<$t> as fn(&mut VecDeque<$t>, $t));
}; }
pub type Eb = (Result<VecDeque<[u64; 13]>, BTreeMap<[u64; 4], [u64; 9]>>, Result<VecDeque<[u64; 9]>, BTreeMap<[u64; 9], ()>>);
pub type Ec = (Result<VecDeque<[u64; 4]>, BTreeMap<[u64; 4], ()>>, Result<VecDeque<()>, BTreeMap<(), ()>>);
pub type Ebx = (Result<VecDeque<[i64; 13]>, BTreeMap<[i64; 4], [u64; 9]>>, Result<VecDeque<[i64; 9]>, BTreeMap<[i64; 9], ()>>);
pub type Ecx = (Result<VecDeque<[i64; 4]>, BTreeMap<[i64; 4], ()>>, Result<VecDeque<((),)>, BTreeMap<((),), ()>>);
/// 0x24829f0
#[inline(never)] pub fn v0() {
    dp!(btree_map::IntoIter<[u64; 4], (Result<VecDeque<[u64; 13]>, BTreeMap<[u64; 4], [u64; 9]>>, Result<VecDeque<[u64; 12]>, BTreeMap<u64, [u32; 21]>>)>);
    nx!(btree_map::IntoIter<[u64; 4], (Result<VecDeque<[u64; 13]>, BTreeMap<[u64; 4], [u64; 9]>>, Result<VecDeque<[u64; 12]>, BTreeMap<u64, [u32; 21]>>)>, ([u64; 4], (Result<VecDeque<[u64; 13]>, BTreeMap<[u64; 4], [u64; 9]>>, Result<VecDeque<[u64; 12]>, BTreeMap<u64, [u32; 21]>>)));
    nb!(btree_map::IntoIter<[u64; 4], (Result<VecDeque<[u64; 13]>, BTreeMap<[u64; 4], [u64; 9]>>, Result<VecDeque<[u64; 12]>, BTreeMap<u64, [u32; 21]>>)>, ([u64; 4], (Result<VecDeque<[u64; 13]>, BTreeMap<[u64; 4], [u64; 9]>>, Result<VecDeque<[u64; 12]>, BTreeMap<u64, [u32; 21]>>)));
    dp!(BTreeMap<[u64; 4], [u64; 9]>);
    nx!(btree_map::IntoIter<[u64; 4], [u64; 9]>, ([u64; 4], [u64; 9]));
    nb!(btree_map::IntoIter<[u64; 4], [u64; 9]>, ([u64; 4], [u64; 9]));
    dp!(BTreeMap<u64, [u32; 21]>);
    nx!(btree_map::IntoIter<u64, [u32; 21]>, (u64, [u32; 21]));
    nb!(btree_map::IntoIter<u64, [u32; 21]>, (u64, [u32; 21]));
}
/// 0x24829f0
#[inline(never)] pub fn v1() {
    dp!(btree_map::IntoIter<[i64; 4], (Result<VecDeque<[u64; 13]>, BTreeMap<[u64; 4], [u64; 9]>>, Result<VecDeque<[u64; 12]>, BTreeMap<u64, [u32; 21]>>)>);
    nx!(btree_map::IntoIter<[i64; 4], (Result<VecDeque<[u64; 13]>, BTreeMap<[u64; 4], [u64; 9]>>, Result<VecDeque<[u64; 12]>, BTreeMap<u64, [u32; 21]>>)>, ([i64; 4], (Result<VecDeque<[u64; 13]>, BTreeMap<[u64; 4], [u64; 9]>>, Result<VecDeque<[u64; 12]>, BTreeMap<u64, [u32; 21]>>)));
    nb!(btree_map::IntoIter<[i64; 4], (Result<VecDeque<[u64; 13]>, BTreeMap<[u64; 4], [u64; 9]>>, Result<VecDeque<[u64; 12]>, BTreeMap<u64, [u32; 21]>>)>, ([i64; 4], (Result<VecDeque<[u64; 13]>, BTreeMap<[u64; 4], [u64; 9]>>, Result<VecDeque<[u64; 12]>, BTreeMap<u64, [u32; 21]>>)));
    dp!(BTreeMap<[u64; 4], [u64; 9]>);
    nx!(btree_map::IntoIter<[u64; 4], [u64; 9]>, ([u64; 4], [u64; 9]));
    nb!(btree_map::IntoIter<[u64; 4], [u64; 9]>, ([u64; 4], [u64; 9]));
    dp!(BTreeMap<u64, [u32; 21]>);
    nx!(btree_map::IntoIter<u64, [u32; 21]>, (u64, [u32; 21]));
    nb!(btree_map::IntoIter<u64, [u32; 21]>, (u64, [u32; 21]));
}
/// 0x393a200
#[inline(never)] pub fn v2() {
    dp!(btree_map::IntoIter<[u64; 4], (Result<VecDeque<[u64; 4]>, BTreeMap<[u64; 4], ()>>, Result<VecDeque<[u32; 5]>, BTreeMap<u64, [u32; 3]>>)>);
    nx!(btree_map::IntoIter<[u64; 4], (Result<VecDeque<[u64; 4]>, BTreeMap<[u64; 4], ()>>, Result<VecDeque<[u32; 5]>, BTreeMap<u64, [u32; 3]>>)>, ([u64; 4], (Result<VecDeque<[u64; 4]>, BTreeMap<[u64; 4], ()>>, Result<VecDeque<[u32; 5]>, BTreeMap<u64, [u32; 3]>>)));
    nb!(btree_map::IntoIter<[u64; 4], (Result<VecDeque<[u64; 4]>, BTreeMap<[u64; 4], ()>>, Result<VecDeque<[u32; 5]>, BTreeMap<u64, [u32; 3]>>)>, ([u64; 4], (Result<VecDeque<[u64; 4]>, BTreeMap<[u64; 4], ()>>, Result<VecDeque<[u32; 5]>, BTreeMap<u64, [u32; 3]>>)));
    dp!(BTreeMap<[u64; 4], ()>);
    nx!(btree_map::IntoIter<[u64; 4], ()>, ([u64; 4], ()));
    nb!(btree_map::IntoIter<[u64; 4], ()>, ([u64; 4], ()));
    dp!(BTreeMap<u64, [u32; 3]>);
    nx!(btree_map::IntoIter<u64, [u32; 3]>, (u64, [u32; 3]));
    nb!(btree_map::IntoIter<u64, [u32; 3]>, (u64, [u32; 3]));
}
/// 0x393a200
#[inline(never)] pub fn v3() {
    dp!(btree_map::IntoIter<[i64; 4], (Result<VecDeque<[u64; 4]>, BTreeMap<[u64; 4], ()>>, Result<VecDeque<[u32; 5]>, BTreeMap<u64, [u32; 3]>>)>);
    nx!(btree_map::IntoIter<[i64; 4], (Result<VecDeque<[u64; 4]>, BTreeMap<[u64; 4], ()>>, Result<VecDeque<[u32; 5]>, BTreeMap<u64, [u32; 3]>>)>, ([i64; 4], (Result<VecDeque<[u64; 4]>, BTreeMap<[u64; 4], ()>>, Result<VecDeque<[u32; 5]>, BTreeMap<u64, [u32; 3]>>)));
    nb!(btree_map::IntoIter<[i64; 4], (Result<VecDeque<[u64; 4]>, BTreeMap<[u64; 4], ()>>, Result<VecDeque<[u32; 5]>, BTreeMap<u64, [u32; 3]>>)>, ([i64; 4], (Result<VecDeque<[u64; 4]>, BTreeMap<[u64; 4], ()>>, Result<VecDeque<[u32; 5]>, BTreeMap<u64, [u32; 3]>>)));
    dp!(BTreeMap<[u64; 4], ()>);
    nx!(btree_map::IntoIter<[u64; 4], ()>, ([u64; 4], ()));
    nb!(btree_map::IntoIter<[u64; 4], ()>, ([u64; 4], ()));
    dp!(BTreeMap<u64, [u32; 3]>);
    nx!(btree_map::IntoIter<u64, [u32; 3]>, (u64, [u32; 3]));
    nb!(btree_map::IntoIter<u64, [u32; 3]>, (u64, [u32; 3]));
}
/// 0x393a980
#[inline(never)] pub fn v4() {
    dp!(btree_set::IntoIter<(Result<VecDeque<[u64; 13]>, BTreeMap<[u64; 4], [u64; 9]>>, Result<VecDeque<[u64; 9]>, BTreeMap<[u64; 9], ()>>)>);
    nx!(btree_set::IntoIter<(Result<VecDeque<[u64; 13]>, BTreeMap<[u64; 4], [u64; 9]>>, Result<VecDeque<[u64; 9]>, BTreeMap<[u64; 9], ()>>)>, (Result<VecDeque<[u64; 13]>, BTreeMap<[u64; 4], [u64; 9]>>, Result<VecDeque<[u64; 9]>, BTreeMap<[u64; 9], ()>>));
    nb!(btree_set::IntoIter<(Result<VecDeque<[u64; 13]>, BTreeMap<[u64; 4], [u64; 9]>>, Result<VecDeque<[u64; 9]>, BTreeMap<[u64; 9], ()>>)>, (Result<VecDeque<[u64; 13]>, BTreeMap<[u64; 4], [u64; 9]>>, Result<VecDeque<[u64; 9]>, BTreeMap<[u64; 9], ()>>));
    dp!(BTreeMap<[u64; 4], [u64; 9]>);
    nx!(btree_map::IntoIter<[u64; 4], [u64; 9]>, ([u64; 4], [u64; 9]));
    nb!(btree_map::IntoIter<[u64; 4], [u64; 9]>, ([u64; 4], [u64; 9]));
    dp!(BTreeMap<[u64; 9], ()>);
    nx!(btree_map::IntoIter<[u64; 9], ()>, ([u64; 9], ()));
    nb!(btree_map::IntoIter<[u64; 9], ()>, ([u64; 9], ()));
}
/// 0x393a980
#[inline(never)] pub fn v5() {
    dp!(btree_map::IntoIter<(), (Result<VecDeque<[u64; 13]>, BTreeMap<[u64; 4], [u64; 9]>>, Result<VecDeque<[u64; 9]>, BTreeMap<[u64; 9], ()>>)>);
    nx!(btree_map::IntoIter<(), (Result<VecDeque<[u64; 13]>, BTreeMap<[u64; 4], [u64; 9]>>, Result<VecDeque<[u64; 9]>, BTreeMap<[u64; 9], ()>>)>, ((), (Result<VecDeque<[u64; 13]>, BTreeMap<[u64; 4], [u64; 9]>>, Result<VecDeque<[u64; 9]>, BTreeMap<[u64; 9], ()>>)));
    nb!(btree_map::IntoIter<(), (Result<VecDeque<[u64; 13]>, BTreeMap<[u64; 4], [u64; 9]>>, Result<VecDeque<[u64; 9]>, BTreeMap<[u64; 9], ()>>)>, ((), (Result<VecDeque<[u64; 13]>, BTreeMap<[u64; 4], [u64; 9]>>, Result<VecDeque<[u64; 9]>, BTreeMap<[u64; 9], ()>>)));
    dp!(BTreeMap<[u64; 4], [u64; 9]>);
    nx!(btree_map::IntoIter<[u64; 4], [u64; 9]>, ([u64; 4], [u64; 9]));
    nb!(btree_map::IntoIter<[u64; 4], [u64; 9]>, ([u64; 4], [u64; 9]));
    dp!(BTreeMap<[u64; 9], ()>);
    nx!(btree_map::IntoIter<[u64; 9], ()>, ([u64; 9], ()));
    nb!(btree_map::IntoIter<[u64; 9], ()>, ([u64; 9], ()));
}
/// 0x5255470
#[inline(never)] pub fn v6() {
    dp!(btree_map::IntoIter<u64, (Result<VecDeque<[u64; 2]>, BTreeMap<u64, u32>>, Result<VecDeque<[u64; 5]>, BTreeMap<[u64; 4], u32>>, [u64; 12])>);
    nx!(btree_map::IntoIter<u64, (Result<VecDeque<[u64; 2]>, BTreeMap<u64, u32>>, Result<VecDeque<[u64; 5]>, BTreeMap<[u64; 4], u32>>, [u64; 12])>, (u64, (Result<VecDeque<[u64; 2]>, BTreeMap<u64, u32>>, Result<VecDeque<[u64; 5]>, BTreeMap<[u64; 4], u32>>, [u64; 12])));
    nb!(btree_map::IntoIter<u64, (Result<VecDeque<[u64; 2]>, BTreeMap<u64, u32>>, Result<VecDeque<[u64; 5]>, BTreeMap<[u64; 4], u32>>, [u64; 12])>, (u64, (Result<VecDeque<[u64; 2]>, BTreeMap<u64, u32>>, Result<VecDeque<[u64; 5]>, BTreeMap<[u64; 4], u32>>, [u64; 12])));
    dp!(BTreeMap<u64, u32>);
    nx!(btree_map::IntoIter<u64, u32>, (u64, u32));
    nb!(btree_map::IntoIter<u64, u32>, (u64, u32));
    dp!(BTreeMap<[u64; 4], u32>);
    nx!(btree_map::IntoIter<[u64; 4], u32>, ([u64; 4], u32));
    nb!(btree_map::IntoIter<[u64; 4], u32>, ([u64; 4], u32));
}
/// 0x5255470
#[inline(never)] pub fn v7() {
    dp!(btree_map::IntoIter<i64, (Result<VecDeque<[u64; 2]>, BTreeMap<u64, u32>>, Result<VecDeque<[u64; 5]>, BTreeMap<[u64; 4], u32>>, [u64; 12])>);
    nx!(btree_map::IntoIter<i64, (Result<VecDeque<[u64; 2]>, BTreeMap<u64, u32>>, Result<VecDeque<[u64; 5]>, BTreeMap<[u64; 4], u32>>, [u64; 12])>, (i64, (Result<VecDeque<[u64; 2]>, BTreeMap<u64, u32>>, Result<VecDeque<[u64; 5]>, BTreeMap<[u64; 4], u32>>, [u64; 12])));
    nb!(btree_map::IntoIter<i64, (Result<VecDeque<[u64; 2]>, BTreeMap<u64, u32>>, Result<VecDeque<[u64; 5]>, BTreeMap<[u64; 4], u32>>, [u64; 12])>, (i64, (Result<VecDeque<[u64; 2]>, BTreeMap<u64, u32>>, Result<VecDeque<[u64; 5]>, BTreeMap<[u64; 4], u32>>, [u64; 12])));
    dp!(BTreeMap<u64, u32>);
    nx!(btree_map::IntoIter<u64, u32>, (u64, u32));
    nb!(btree_map::IntoIter<u64, u32>, (u64, u32));
    dp!(BTreeMap<[u64; 4], u32>);
    nx!(btree_map::IntoIter<[u64; 4], u32>, ([u64; 4], u32));
    nb!(btree_map::IntoIter<[u64; 4], u32>, ([u64; 4], u32));
}
/// 0x3939710
#[inline(never)] pub fn v8() {
    dp!(btree_set::IntoIter<(Result<VecDeque<[u64; 4]>, BTreeMap<[u64; 4], ()>>, Result<VecDeque<()>, BTreeMap<(), ()>>)>);
    nx!(btree_set::IntoIter<(Result<VecDeque<[u64; 4]>, BTreeMap<[u64; 4], ()>>, Result<VecDeque<()>, BTreeMap<(), ()>>)>, (Result<VecDeque<[u64; 4]>, BTreeMap<[u64; 4], ()>>, Result<VecDeque<()>, BTreeMap<(), ()>>));
    nb!(btree_set::IntoIter<(Result<VecDeque<[u64; 4]>, BTreeMap<[u64; 4], ()>>, Result<VecDeque<()>, BTreeMap<(), ()>>)>, (Result<VecDeque<[u64; 4]>, BTreeMap<[u64; 4], ()>>, Result<VecDeque<()>, BTreeMap<(), ()>>));
    dp!(BTreeMap<[u64; 4], ()>);
    nx!(btree_map::IntoIter<[u64; 4], ()>, ([u64; 4], ()));
    nb!(btree_map::IntoIter<[u64; 4], ()>, ([u64; 4], ()));
    dp!(BTreeMap<(), ()>);
    nx!(btree_map::IntoIter<(), ()>, ((), ()));
    nb!(btree_map::IntoIter<(), ()>, ((), ()));
}
/// 0x3939710
#[inline(never)] pub fn v9() {
    dp!(btree_map::IntoIter<(), (Result<VecDeque<[u64; 4]>, BTreeMap<[u64; 4], ()>>, Result<VecDeque<()>, BTreeMap<(), ()>>)>);
    nx!(btree_map::IntoIter<(), (Result<VecDeque<[u64; 4]>, BTreeMap<[u64; 4], ()>>, Result<VecDeque<()>, BTreeMap<(), ()>>)>, ((), (Result<VecDeque<[u64; 4]>, BTreeMap<[u64; 4], ()>>, Result<VecDeque<()>, BTreeMap<(), ()>>)));
    nb!(btree_map::IntoIter<(), (Result<VecDeque<[u64; 4]>, BTreeMap<[u64; 4], ()>>, Result<VecDeque<()>, BTreeMap<(), ()>>)>, ((), (Result<VecDeque<[u64; 4]>, BTreeMap<[u64; 4], ()>>, Result<VecDeque<()>, BTreeMap<(), ()>>)));
    dp!(BTreeMap<[u64; 4], ()>);
    nx!(btree_map::IntoIter<[u64; 4], ()>, ([u64; 4], ()));
    nb!(btree_map::IntoIter<[u64; 4], ()>, ([u64; 4], ()));
    dp!(BTreeMap<(), ()>);
    nx!(btree_map::IntoIter<(), ()>, ((), ()));
    nb!(btree_map::IntoIter<(), ()>, ((), ()));
}
/// 0x393eea0
#[inline(never)] pub fn v10() {
    dp!(btree_set::IntoIter<(Result<VecDeque<[u32; 5]>, BTreeMap<u64, [u32; 3]>>, Result<VecDeque<[u32; 5]>, BTreeMap<u64, [u32; 3]>>)>);
    nx!(btree_set::IntoIter<(Result<VecDeque<[u32; 5]>, BTreeMap<u64, [u32; 3]>>, Result<VecDeque<[u32; 5]>, BTreeMap<u64, [u32; 3]>>)>, (Result<VecDeque<[u32; 5]>, BTreeMap<u64, [u32; 3]>>, Result<VecDeque<[u32; 5]>, BTreeMap<u64, [u32; 3]>>));
    nb!(btree_set::IntoIter<(Result<VecDeque<[u32; 5]>, BTreeMap<u64, [u32; 3]>>, Result<VecDeque<[u32; 5]>, BTreeMap<u64, [u32; 3]>>)>, (Result<VecDeque<[u32; 5]>, BTreeMap<u64, [u32; 3]>>, Result<VecDeque<[u32; 5]>, BTreeMap<u64, [u32; 3]>>));
    dp!(BTreeMap<u64, [u32; 3]>);
    nx!(btree_map::IntoIter<u64, [u32; 3]>, (u64, [u32; 3]));
    nb!(btree_map::IntoIter<u64, [u32; 3]>, (u64, [u32; 3]));
}
/// 0x393eea0
#[inline(never)] pub fn v11() {
    dp!(btree_map::IntoIter<(), (Result<VecDeque<[u32; 5]>, BTreeMap<u64, [u32; 3]>>, Result<VecDeque<[u32; 5]>, BTreeMap<u64, [u32; 3]>>)>);
    nx!(btree_map::IntoIter<(), (Result<VecDeque<[u32; 5]>, BTreeMap<u64, [u32; 3]>>, Result<VecDeque<[u32; 5]>, BTreeMap<u64, [u32; 3]>>)>, ((), (Result<VecDeque<[u32; 5]>, BTreeMap<u64, [u32; 3]>>, Result<VecDeque<[u32; 5]>, BTreeMap<u64, [u32; 3]>>)));
    nb!(btree_map::IntoIter<(), (Result<VecDeque<[u32; 5]>, BTreeMap<u64, [u32; 3]>>, Result<VecDeque<[u32; 5]>, BTreeMap<u64, [u32; 3]>>)>, ((), (Result<VecDeque<[u32; 5]>, BTreeMap<u64, [u32; 3]>>, Result<VecDeque<[u32; 5]>, BTreeMap<u64, [u32; 3]>>)));
    dp!(BTreeMap<u64, [u32; 3]>);
    nx!(btree_map::IntoIter<u64, [u32; 3]>, (u64, [u32; 3]));
    nb!(btree_map::IntoIter<u64, [u32; 3]>, (u64, [u32; 3]));
}
/// 0x24822a0
#[inline(never)] pub fn v12() {
    dp!(btree_map::IntoIter<[u64; 6], (Result<VecDeque<[u64; 12]>, BTreeMap<u64, [u32; 21]>>, Result<VecDeque<[u64; 12]>, BTreeMap<u64, [u32; 21]>>)>);
    nx!(btree_map::IntoIter<[u64; 6], (Result<VecDeque<[u64; 12]>, BTreeMap<u64, [u32; 21]>>, Result<VecDeque<[u64; 12]>, BTreeMap<u64, [u32; 21]>>)>, ([u64; 6], (Result<VecDeque<[u64; 12]>, BTreeMap<u64, [u32; 21]>>, Result<VecDeque<[u64; 12]>, BTreeMap<u64, [u32; 21]>>)));
    nb!(btree_map::IntoIter<[u64; 6], (Result<VecDeque<[u64; 12]>, BTreeMap<u64, [u32; 21]>>, Result<VecDeque<[u64; 12]>, BTreeMap<u64, [u32; 21]>>)>, ([u64; 6], (Result<VecDeque<[u64; 12]>, BTreeMap<u64, [u32; 21]>>, Result<VecDeque<[u64; 12]>, BTreeMap<u64, [u32; 21]>>)));
    dp!(BTreeMap<u64, [u32; 21]>);
    nx!(btree_map::IntoIter<u64, [u32; 21]>, (u64, [u32; 21]));
    nb!(btree_map::IntoIter<u64, [u32; 21]>, (u64, [u32; 21]));
}
/// 0x24822a0
#[inline(never)] pub fn v13() {
    dp!(btree_map::IntoIter<[i64; 6], (Result<VecDeque<[u64; 12]>, BTreeMap<u64, [u32; 21]>>, Result<VecDeque<[u64; 12]>, BTreeMap<u64, [u32; 21]>>)>);
    nx!(btree_map::IntoIter<[i64; 6], (Result<VecDeque<[u64; 12]>, BTreeMap<u64, [u32; 21]>>, Result<VecDeque<[u64; 12]>, BTreeMap<u64, [u32; 21]>>)>, ([i64; 6], (Result<VecDeque<[u64; 12]>, BTreeMap<u64, [u32; 21]>>, Result<VecDeque<[u64; 12]>, BTreeMap<u64, [u32; 21]>>)));
    nb!(btree_map::IntoIter<[i64; 6], (Result<VecDeque<[u64; 12]>, BTreeMap<u64, [u32; 21]>>, Result<VecDeque<[u64; 12]>, BTreeMap<u64, [u32; 21]>>)>, ([i64; 6], (Result<VecDeque<[u64; 12]>, BTreeMap<u64, [u32; 21]>>, Result<VecDeque<[u64; 12]>, BTreeMap<u64, [u32; 21]>>)));
    dp!(BTreeMap<u64, [u32; 21]>);
    nx!(btree_map::IntoIter<u64, [u32; 21]>, (u64, [u32; 21]));
    nb!(btree_map::IntoIter<u64, [u32; 21]>, (u64, [u32; 21]));
}
#[inline(never)] pub fn w9() {
    dp!(btree_map::IntoIter<[i64; 4], Ec>);
    nx!(btree_map::IntoIter<[i64; 4], Ec>, ([i64; 4], Ec));
    nb!(btree_map::IntoIter<[i64; 4], Ec>, ([i64; 4], Ec));
    dp!(BTreeMap<[u64; 4], ()>);
    nx!(btree_map::IntoIter<[u64; 4], ()>, ([u64; 4], ()));
    nb!(btree_map::IntoIter<[u64; 4], ()>, ([u64; 4], ()));
    dp!(BTreeMap<(), ()>);
    nx!(btree_map::IntoIter<(), ()>, ((), ()));
    nb!(btree_map::IntoIter<(), ()>, ((), ()));
}
#[inline(never)]
pub fn tx() {
    dq!(([u64; 4], (Result<VecDeque<([i64; 4], Ecx)>, BTreeMap<[i64; 4], Ec>>, [u64; 5])));
}
#[inline(never)]
pub fn vx() {
    dp!(VecDeque<([i64; 4], Ecx)>);
}
pub fn run_all(n: usize) -> usize {
    v0();
    v1();
    v2();
    v3();
    v4();
    v5();
    v6();
    v7();
    v8();
    v9();
    v10();
    v11();
    v12();
    v13();
    w9();
    tx();
    vx();
    black_box(n)
}
