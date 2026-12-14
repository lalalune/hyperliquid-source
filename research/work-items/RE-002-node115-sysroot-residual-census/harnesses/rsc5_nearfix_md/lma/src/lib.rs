#![forbid(unsafe_code)]
#![allow(dead_code)]
//! nearfix round 5: a copy of rsc4_mapdrop_d plus IntoIter drops of its v9/v5 values under 32-byte keys ([i64; 4], [u64; 4]). mapdrop round 4 (d): drop_in_place of btree_map::IntoIter<K, (L1a, L1b[, Copy])> (and the
//! btree_set / BTreeMap<(), V> spelling) where each L1 is a Result<VecDeque<E>, BTreeMap<K2, V2>>
//! in the capacity niche, both inner walks inlined around an out-of-line dying_next; each type
//! twice under a layout-equal key spelling with IntoIter and inner-map fn-pointer context;
//! codegen-units = 2.
use std::collections::{btree_map, btree_set, BTreeMap, VecDeque};
use std::hint::black_box;
macro_rules! dp { ($($t:ty),*) => { $( black_box(core::ptr::drop_in_place::<$t> as unsafe fn(*mut $t)); )* }; }
macro_rules! nx { ($t:ty, $i:ty) => { black_box(<$t as Iterator>::next as fn(&mut $t) -> Option<$i>); }; }
macro_rules! nb { ($t:ty, $i:ty) => { black_box(<$t as DoubleEndedIterator>::next_back as fn(&mut $t) -> Option<$i>); }; }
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
#[inline(never)] pub fn w0() {
    dp!(btree_map::IntoIter<[i64; 4], (Result<VecDeque<[u64; 4]>, BTreeMap<[u64; 4], ()>>, Result<VecDeque<()>, BTreeMap<(), ()>>)>);
    nx!(btree_map::IntoIter<[i64; 4], (Result<VecDeque<[u64; 4]>, BTreeMap<[u64; 4], ()>>, Result<VecDeque<()>, BTreeMap<(), ()>>)>, ([i64; 4], (Result<VecDeque<[u64; 4]>, BTreeMap<[u64; 4], ()>>, Result<VecDeque<()>, BTreeMap<(), ()>>)));
    nb!(btree_map::IntoIter<[i64; 4], (Result<VecDeque<[u64; 4]>, BTreeMap<[u64; 4], ()>>, Result<VecDeque<()>, BTreeMap<(), ()>>)>, ([i64; 4], (Result<VecDeque<[u64; 4]>, BTreeMap<[u64; 4], ()>>, Result<VecDeque<()>, BTreeMap<(), ()>>)));
}
#[inline(never)] pub fn w1() {
    dp!(btree_map::IntoIter<[u64; 4], (Result<VecDeque<[u64; 4]>, BTreeMap<[u64; 4], ()>>, Result<VecDeque<()>, BTreeMap<(), ()>>)>);
    nx!(btree_map::IntoIter<[u64; 4], (Result<VecDeque<[u64; 4]>, BTreeMap<[u64; 4], ()>>, Result<VecDeque<()>, BTreeMap<(), ()>>)>, ([u64; 4], (Result<VecDeque<[u64; 4]>, BTreeMap<[u64; 4], ()>>, Result<VecDeque<()>, BTreeMap<(), ()>>)));
    nb!(btree_map::IntoIter<[u64; 4], (Result<VecDeque<[u64; 4]>, BTreeMap<[u64; 4], ()>>, Result<VecDeque<()>, BTreeMap<(), ()>>)>, ([u64; 4], (Result<VecDeque<[u64; 4]>, BTreeMap<[u64; 4], ()>>, Result<VecDeque<()>, BTreeMap<(), ()>>)));
}
#[inline(never)] pub fn w2() {
    dp!(btree_map::IntoIter<[i64; 4], (Result<VecDeque<[u64; 13]>, BTreeMap<[u64; 4], [u64; 9]>>, Result<VecDeque<[u64; 9]>, BTreeMap<[u64; 9], ()>>)>);
    nx!(btree_map::IntoIter<[i64; 4], (Result<VecDeque<[u64; 13]>, BTreeMap<[u64; 4], [u64; 9]>>, Result<VecDeque<[u64; 9]>, BTreeMap<[u64; 9], ()>>)>, ([i64; 4], (Result<VecDeque<[u64; 13]>, BTreeMap<[u64; 4], [u64; 9]>>, Result<VecDeque<[u64; 9]>, BTreeMap<[u64; 9], ()>>)));
    nb!(btree_map::IntoIter<[i64; 4], (Result<VecDeque<[u64; 13]>, BTreeMap<[u64; 4], [u64; 9]>>, Result<VecDeque<[u64; 9]>, BTreeMap<[u64; 9], ()>>)>, ([i64; 4], (Result<VecDeque<[u64; 13]>, BTreeMap<[u64; 4], [u64; 9]>>, Result<VecDeque<[u64; 9]>, BTreeMap<[u64; 9], ()>>)));
}
#[inline(never)] pub fn w3() {
    dp!(btree_map::IntoIter<[u64; 4], (Result<VecDeque<[u64; 13]>, BTreeMap<[u64; 4], [u64; 9]>>, Result<VecDeque<[u64; 9]>, BTreeMap<[u64; 9], ()>>)>);
    nx!(btree_map::IntoIter<[u64; 4], (Result<VecDeque<[u64; 13]>, BTreeMap<[u64; 4], [u64; 9]>>, Result<VecDeque<[u64; 9]>, BTreeMap<[u64; 9], ()>>)>, ([u64; 4], (Result<VecDeque<[u64; 13]>, BTreeMap<[u64; 4], [u64; 9]>>, Result<VecDeque<[u64; 9]>, BTreeMap<[u64; 9], ()>>)));
    nb!(btree_map::IntoIter<[u64; 4], (Result<VecDeque<[u64; 13]>, BTreeMap<[u64; 4], [u64; 9]>>, Result<VecDeque<[u64; 9]>, BTreeMap<[u64; 9], ()>>)>, ([u64; 4], (Result<VecDeque<[u64; 13]>, BTreeMap<[u64; 4], [u64; 9]>>, Result<VecDeque<[u64; 9]>, BTreeMap<[u64; 9], ()>>)));
}
pub fn run_all(_n: usize) -> usize { w0(); w1(); w2(); w3(); v0(); v1(); v2(); v3(); v4(); v5(); v6(); v7(); v8(); v9(); v10(); v11(); v12(); v13(); 0 }
