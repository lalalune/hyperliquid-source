#![forbid(unsafe_code)]
#![allow(dead_code)]
//! mapdrop round 4 (e): standalone drop_in_place of Result<VecDeque<E>, BTreeMap<K2, V2>> (and of
//! an array of them) with the inner dying_next inlined, under four inner-map context sets that
//! use layout-equal key spellings; codegen-units = 2.
use std::collections::{btree_map, BTreeMap, VecDeque};
use std::hint::black_box;
macro_rules! dp { ($($t:ty),*) => { $( black_box(core::ptr::drop_in_place::<$t> as unsafe fn(*mut $t)); )* }; }
macro_rules! nx { ($t:ty, $i:ty) => { black_box(<$t as Iterator>::next as fn(&mut $t) -> Option<$i>); }; }
macro_rules! nb { ($t:ty, $i:ty) => { black_box(<$t as DoubleEndedIterator>::next_back as fn(&mut $t) -> Option<$i>); }; }
/// 0x38eaae0 ctx 0
#[inline(never)] pub fn v0() {
    dp!(Result<VecDeque<[u64; 5]>, BTreeMap<u64, [u64; 4]>>);
}
/// 0x38eaae0 ctx 1
#[inline(never)] pub fn v1() {
    dp!(Result<VecDeque<[u64; 5]>, BTreeMap<i64, [u64; 4]>>);
    dp!(BTreeMap<i64, [u64; 4]>);
}
/// 0x38eaae0 ctx 2
#[inline(never)] pub fn v2() {
    dp!(Result<VecDeque<[u64; 5]>, BTreeMap<usize, [u64; 4]>>);
    nx!(btree_map::IntoIter<usize, [u64; 4]>, (usize, [u64; 4]));
    nb!(btree_map::IntoIter<usize, [u64; 4]>, (usize, [u64; 4]));
}
/// 0x38eaae0 ctx 3
#[inline(never)] pub fn v3() {
    dp!(Result<VecDeque<[u64; 5]>, BTreeMap<isize, [u64; 4]>>);
    dp!(BTreeMap<isize, [u64; 4]>);
    nx!(btree_map::IntoIter<isize, [u64; 4]>, (isize, [u64; 4]));
    nb!(btree_map::IntoIter<isize, [u64; 4]>, (isize, [u64; 4]));
}
/// 0x51b3210 ctx 0
#[inline(never)] pub fn v4() {
    dp!(Result<VecDeque<[u64; 4]>, BTreeMap<u64, [u64; 3]>>);
}
/// 0x51b3210 ctx 1
#[inline(never)] pub fn v5() {
    dp!(Result<VecDeque<[u64; 4]>, BTreeMap<i64, [u64; 3]>>);
    dp!(BTreeMap<i64, [u64; 3]>);
}
/// 0x51b3210 ctx 2
#[inline(never)] pub fn v6() {
    dp!(Result<VecDeque<[u64; 4]>, BTreeMap<usize, [u64; 3]>>);
    nx!(btree_map::IntoIter<usize, [u64; 3]>, (usize, [u64; 3]));
    nb!(btree_map::IntoIter<usize, [u64; 3]>, (usize, [u64; 3]));
}
/// 0x51b3210 ctx 3
#[inline(never)] pub fn v7() {
    dp!(Result<VecDeque<[u64; 4]>, BTreeMap<isize, [u64; 3]>>);
    dp!(BTreeMap<isize, [u64; 3]>);
    nx!(btree_map::IntoIter<isize, [u64; 3]>, (isize, [u64; 3]));
    nb!(btree_map::IntoIter<isize, [u64; 3]>, (isize, [u64; 3]));
}
/// 0x242f9d0 ctx 0
#[inline(never)] pub fn v8() {
    dp!(Result<VecDeque<[u64; 2]>, BTreeMap<u64, u64>>);
}
/// 0x242f9d0 ctx 1
#[inline(never)] pub fn v9() {
    dp!(Result<VecDeque<[u64; 2]>, BTreeMap<i64, u64>>);
    dp!(BTreeMap<i64, u64>);
}
/// 0x242f9d0 ctx 2
#[inline(never)] pub fn v10() {
    dp!(Result<VecDeque<[u64; 2]>, BTreeMap<usize, u64>>);
    nx!(btree_map::IntoIter<usize, u64>, (usize, u64));
    nb!(btree_map::IntoIter<usize, u64>, (usize, u64));
}
/// 0x242f9d0 ctx 3
#[inline(never)] pub fn v11() {
    dp!(Result<VecDeque<[u64; 2]>, BTreeMap<isize, u64>>);
    dp!(BTreeMap<isize, u64>);
    nx!(btree_map::IntoIter<isize, u64>, (isize, u64));
    nb!(btree_map::IntoIter<isize, u64>, (isize, u64));
}
/// 0x38f1390 ctx 0
#[inline(never)] pub fn v12() {
    dp!([Result<VecDeque<[u64; 5]>, BTreeMap<u64, [u64; 4]>>; 256]);
}
/// 0x38f1390 ctx 1
#[inline(never)] pub fn v13() {
    dp!([Result<VecDeque<[u64; 5]>, BTreeMap<i64, [u64; 4]>>; 256]);
    dp!(BTreeMap<i64, [u64; 4]>);
}
/// 0x38f1390 ctx 2
#[inline(never)] pub fn v14() {
    dp!([Result<VecDeque<[u64; 5]>, BTreeMap<usize, [u64; 4]>>; 256]);
    nx!(btree_map::IntoIter<usize, [u64; 4]>, (usize, [u64; 4]));
    nb!(btree_map::IntoIter<usize, [u64; 4]>, (usize, [u64; 4]));
}
/// 0x38f1390 ctx 3
#[inline(never)] pub fn v15() {
    dp!([Result<VecDeque<[u64; 5]>, BTreeMap<isize, [u64; 4]>>; 256]);
    dp!(BTreeMap<isize, [u64; 4]>);
    nx!(btree_map::IntoIter<isize, [u64; 4]>, (isize, [u64; 4]));
    nb!(btree_map::IntoIter<isize, [u64; 4]>, (isize, [u64; 4]));
}
pub fn run_all(_n: usize) -> usize { v0(); v1(); v2(); v3(); v4(); v5(); v6(); v7(); v8(); v9(); v10(); v11(); v12(); v13(); v14(); v15(); 0 }
