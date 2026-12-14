#![forbid(unsafe_code)]
#![allow(dead_code)]
//! mapdrop round 4 (f): second outer-key instances of bodies reproduced by rsc4_mapdrop_a/_d whose
//! #115 duplicates call a different dying_next (outer key u64 / [u64; 4] instead of [u32; 5] / ZST);
//! same IntoIter and inner-map fn-pointer context recipe, each type under two layout-equal key
//! spellings; codegen-units = 2.
use std::collections::{btree_map, BTreeMap, VecDeque};
use std::hint::black_box;
macro_rules! dp { ($($t:ty),*) => { $( black_box(core::ptr::drop_in_place::<$t> as unsafe fn(*mut $t)); )* }; }
macro_rules! nx { ($t:ty, $i:ty) => { black_box(<$t as Iterator>::next as fn(&mut $t) -> Option<$i>); }; }
macro_rules! nb { ($t:ty, $i:ty) => { black_box(<$t as DoubleEndedIterator>::next_back as fn(&mut $t) -> Option<$i>); }; }
/// 0x393cba0
#[inline(never)] pub fn v0() {
    dp!(btree_map::IntoIter<[u64; 4], (Result<VecDeque<[u64; 13]>, BTreeMap<[u64; 4], [u64; 9]>>, Result<VecDeque<[u64; 9]>, BTreeMap<[u64; 9], ()>>)>);
    nx!(btree_map::IntoIter<[u64; 4], (Result<VecDeque<[u64; 13]>, BTreeMap<[u64; 4], [u64; 9]>>, Result<VecDeque<[u64; 9]>, BTreeMap<[u64; 9], ()>>)>, ([u64; 4], (Result<VecDeque<[u64; 13]>, BTreeMap<[u64; 4], [u64; 9]>>, Result<VecDeque<[u64; 9]>, BTreeMap<[u64; 9], ()>>)));
    nb!(btree_map::IntoIter<[u64; 4], (Result<VecDeque<[u64; 13]>, BTreeMap<[u64; 4], [u64; 9]>>, Result<VecDeque<[u64; 9]>, BTreeMap<[u64; 9], ()>>)>, ([u64; 4], (Result<VecDeque<[u64; 13]>, BTreeMap<[u64; 4], [u64; 9]>>, Result<VecDeque<[u64; 9]>, BTreeMap<[u64; 9], ()>>)));
    dp!(BTreeMap<[u64; 4], [u64; 9]>);
    nx!(btree_map::IntoIter<[u64; 4], [u64; 9]>, ([u64; 4], [u64; 9]));
    nb!(btree_map::IntoIter<[u64; 4], [u64; 9]>, ([u64; 4], [u64; 9]));
    dp!(BTreeMap<[u64; 9], ()>);
    nx!(btree_map::IntoIter<[u64; 9], ()>, ([u64; 9], ()));
    nb!(btree_map::IntoIter<[u64; 9], ()>, ([u64; 9], ()));
}
/// 0x393cba0
#[inline(never)] pub fn v1() {
    dp!(btree_map::IntoIter<[i64; 4], (Result<VecDeque<[u64; 13]>, BTreeMap<[u64; 4], [u64; 9]>>, Result<VecDeque<[u64; 9]>, BTreeMap<[u64; 9], ()>>)>);
    nx!(btree_map::IntoIter<[i64; 4], (Result<VecDeque<[u64; 13]>, BTreeMap<[u64; 4], [u64; 9]>>, Result<VecDeque<[u64; 9]>, BTreeMap<[u64; 9], ()>>)>, ([i64; 4], (Result<VecDeque<[u64; 13]>, BTreeMap<[u64; 4], [u64; 9]>>, Result<VecDeque<[u64; 9]>, BTreeMap<[u64; 9], ()>>)));
    nb!(btree_map::IntoIter<[i64; 4], (Result<VecDeque<[u64; 13]>, BTreeMap<[u64; 4], [u64; 9]>>, Result<VecDeque<[u64; 9]>, BTreeMap<[u64; 9], ()>>)>, ([i64; 4], (Result<VecDeque<[u64; 13]>, BTreeMap<[u64; 4], [u64; 9]>>, Result<VecDeque<[u64; 9]>, BTreeMap<[u64; 9], ()>>)));
    dp!(BTreeMap<[u64; 4], [u64; 9]>);
    nx!(btree_map::IntoIter<[u64; 4], [u64; 9]>, ([u64; 4], [u64; 9]));
    nb!(btree_map::IntoIter<[u64; 4], [u64; 9]>, ([u64; 4], [u64; 9]));
    dp!(BTreeMap<[u64; 9], ()>);
    nx!(btree_map::IntoIter<[u64; 9], ()>, ([u64; 9], ()));
    nb!(btree_map::IntoIter<[u64; 9], ()>, ([u64; 9], ()));
}
/// 0x393b100
#[inline(never)] pub fn v2() {
    dp!(btree_map::IntoIter<[u64; 4], (Result<VecDeque<[u64; 4]>, BTreeMap<[u64; 4], ()>>, Result<VecDeque<()>, BTreeMap<(), ()>>)>);
    nx!(btree_map::IntoIter<[u64; 4], (Result<VecDeque<[u64; 4]>, BTreeMap<[u64; 4], ()>>, Result<VecDeque<()>, BTreeMap<(), ()>>)>, ([u64; 4], (Result<VecDeque<[u64; 4]>, BTreeMap<[u64; 4], ()>>, Result<VecDeque<()>, BTreeMap<(), ()>>)));
    nb!(btree_map::IntoIter<[u64; 4], (Result<VecDeque<[u64; 4]>, BTreeMap<[u64; 4], ()>>, Result<VecDeque<()>, BTreeMap<(), ()>>)>, ([u64; 4], (Result<VecDeque<[u64; 4]>, BTreeMap<[u64; 4], ()>>, Result<VecDeque<()>, BTreeMap<(), ()>>)));
    dp!(BTreeMap<[u64; 4], ()>);
    nx!(btree_map::IntoIter<[u64; 4], ()>, ([u64; 4], ()));
    nb!(btree_map::IntoIter<[u64; 4], ()>, ([u64; 4], ()));
    dp!(BTreeMap<(), ()>);
    nx!(btree_map::IntoIter<(), ()>, ((), ()));
    nb!(btree_map::IntoIter<(), ()>, ((), ()));
}
/// 0x393b100
#[inline(never)] pub fn v3() {
    dp!(btree_map::IntoIter<[i64; 4], (Result<VecDeque<[u64; 4]>, BTreeMap<[u64; 4], ()>>, Result<VecDeque<()>, BTreeMap<(), ()>>)>);
    nx!(btree_map::IntoIter<[i64; 4], (Result<VecDeque<[u64; 4]>, BTreeMap<[u64; 4], ()>>, Result<VecDeque<()>, BTreeMap<(), ()>>)>, ([i64; 4], (Result<VecDeque<[u64; 4]>, BTreeMap<[u64; 4], ()>>, Result<VecDeque<()>, BTreeMap<(), ()>>)));
    nb!(btree_map::IntoIter<[i64; 4], (Result<VecDeque<[u64; 4]>, BTreeMap<[u64; 4], ()>>, Result<VecDeque<()>, BTreeMap<(), ()>>)>, ([i64; 4], (Result<VecDeque<[u64; 4]>, BTreeMap<[u64; 4], ()>>, Result<VecDeque<()>, BTreeMap<(), ()>>)));
    dp!(BTreeMap<[u64; 4], ()>);
    nx!(btree_map::IntoIter<[u64; 4], ()>, ([u64; 4], ()));
    nb!(btree_map::IntoIter<[u64; 4], ()>, ([u64; 4], ()));
    dp!(BTreeMap<(), ()>);
    nx!(btree_map::IntoIter<(), ()>, ((), ()));
    nb!(btree_map::IntoIter<(), ()>, ((), ()));
}
/// 0x2483430 0x38f4a20 0x393fee0 0x5253f50
#[inline(never)] pub fn v4() {
    dp!(btree_map::IntoIter<u64, Result<VecDeque<[u64; 4]>, BTreeMap<u64, [u32; 5]>>>);
    nx!(btree_map::IntoIter<u64, Result<VecDeque<[u64; 4]>, BTreeMap<u64, [u32; 5]>>>, (u64, Result<VecDeque<[u64; 4]>, BTreeMap<u64, [u32; 5]>>));
    nb!(btree_map::IntoIter<u64, Result<VecDeque<[u64; 4]>, BTreeMap<u64, [u32; 5]>>>, (u64, Result<VecDeque<[u64; 4]>, BTreeMap<u64, [u32; 5]>>));
    dp!(BTreeMap<u64, [u32; 5]>);
    nx!(btree_map::IntoIter<u64, [u32; 5]>, (u64, [u32; 5]));
    nb!(btree_map::IntoIter<u64, [u32; 5]>, (u64, [u32; 5]));
}
/// 0x2483430 0x38f4a20 0x393fee0 0x5253f50 (layout-equal key)
#[inline(never)] pub fn v5() {
    dp!(btree_map::IntoIter<i64, Result<VecDeque<[u64; 4]>, BTreeMap<u64, [u32; 5]>>>);
    nx!(btree_map::IntoIter<i64, Result<VecDeque<[u64; 4]>, BTreeMap<u64, [u32; 5]>>>, (i64, Result<VecDeque<[u64; 4]>, BTreeMap<u64, [u32; 5]>>));
    nb!(btree_map::IntoIter<i64, Result<VecDeque<[u64; 4]>, BTreeMap<u64, [u32; 5]>>>, (i64, Result<VecDeque<[u64; 4]>, BTreeMap<u64, [u32; 5]>>));
    dp!(BTreeMap<u64, [u32; 5]>);
    nx!(btree_map::IntoIter<u64, [u32; 5]>, (u64, [u32; 5]));
    nb!(btree_map::IntoIter<u64, [u32; 5]>, (u64, [u32; 5]));
}
pub fn run_all(_n: usize) -> usize { v0(); v1(); v2(); v3(); v4(); v5(); 0 }
