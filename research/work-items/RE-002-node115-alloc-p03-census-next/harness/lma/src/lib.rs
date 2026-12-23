#![forbid(unsafe_code)]
#![allow(dead_code)]
//! nearfix round 5: a copy of rsc4_mapdrop_d plus IntoIter drops of its v9/v5 values under 32-byte keys ([i64; 4], [u64; 4]). mapdrop round 4 (d): drop_in_place of btree_map::IntoIter<K, (L1a, L1b[, Copy])> (and the
//! btree_set / BTreeMap<(), V> spelling) where each L1 is a Result<VecDeque<E>, BTreeMap<K2, V2>>
//! in the capacity niche, both inner walks inlined around an out-of-line dying_next; each type
//! twice under a layout-equal key spelling with IntoIter and inner-map fn-pointer context;
//! codegen-units = 2.
//!
//! alloc-p03 copy (RE-002-node115-alloc-p03-census-next): the crate unchanged above, plus next_rows() at the end, built
//! at codegen-units = 16.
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
pub fn run_all(_n: usize) -> usize { next_rows(); w0(); w1(); w2(); w3(); v0(); v1(); v2(); v3(); v4(); v5(); v6(); v7(); v8(); v9(); v10(); v11(); v12(); v13(); 0 }

/// alloc-p03: a 20-byte address.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct Address([u8; 20]);
/// A word in a newtype; as a struct field it is laid out before the address (node 0x3654140 compares bytes 8..28,
/// then the word at offset 0).
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct Word(u64);
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct Key { address: Address, word: Word }
/// A word-sized tag and one word.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Either { A(u64), B(u64) }
/// Declaration order is memory order.
#[repr(C)]
pub struct Three<A, B, C>(A, B, C);
/// The v4/w2 value above, held in an L1Map-shaped map under a 32-byte key.
pub type Inner = (Result<VecDeque<[u64; 13]>, BTreeMap<[u64; 4], [u64; 9]>>, Result<VecDeque<[u64; 9]>, BTreeMap<[u64; 9], ()>>);
pub type Value = Three<Either, [u64; 3], Result<VecDeque<([i64; 4], Inner)>, BTreeMap<[i64; 4], Inner>>>;
/// BTreeMap::from_iter over sorted rows keeps DedupSortedIter::next out of line (node 0x3654140, caller bulk_push 0x356b7a0).
#[inline(never)] pub fn next_rows() {
    black_box(<BTreeMap<Key, Value> as FromIterator<(Key, Value)>>::from_iter::<Vec<(Key, Value)>> as fn(Vec<(Key, Value)>) -> BTreeMap<Key, Value>);
}
