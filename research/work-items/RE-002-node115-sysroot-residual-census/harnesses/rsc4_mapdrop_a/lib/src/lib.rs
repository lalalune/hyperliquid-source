#![forbid(unsafe_code)]
#![allow(dead_code)]
//! mapdrop round 4 (a): out-of-line drop_in_place of btree_map::IntoIter<K, V> (and of BTreeMap<K, V>
//! where no IntoIter drop of the same K/V shares the crate) whose V is a nested BTreeMap or a
//! Result<VecDeque<E>, BTreeMap<K2, V2>> (capacity niche), with the IntoIter next/next_back and
//! the inner map drop/next/next_back as fn-pointer context so LLVM inlines drop_key_val and the
//! inner walk around an out-of-line shared dying_next. Some types appear twice under a
//! layout-equal outer key spelling so the inner helpers are shared; codegen-units = 2.
use std::collections::{btree_map, BTreeMap, VecDeque};
use std::hint::black_box;
macro_rules! dp { ($($t:ty),*) => { $( black_box(core::ptr::drop_in_place::<$t> as unsafe fn(*mut $t)); )* }; }
macro_rules! nx { ($t:ty, $i:ty) => { black_box(<$t as Iterator>::next as fn(&mut $t) -> Option<$i>); }; }
macro_rules! nb { ($t:ty, $i:ty) => { black_box(<$t as DoubleEndedIterator>::next_back as fn(&mut $t) -> Option<$i>); }; }
/// 0x1541d50 (1005 B)
#[inline(never)] pub fn v0() {
    dp!(BTreeMap<u8, BTreeMap<u128, [u32; 5]>>);
    nx!(btree_map::IntoIter<u8, BTreeMap<u128, [u32; 5]>>, (u8, BTreeMap<u128, [u32; 5]>));
    nb!(btree_map::IntoIter<u8, BTreeMap<u128, [u32; 5]>>, (u8, BTreeMap<u128, [u32; 5]>));
    dp!(BTreeMap<u128, [u32; 5]>);
    nx!(btree_map::IntoIter<u128, [u32; 5]>, (u128, [u32; 5]));
    nb!(btree_map::IntoIter<u128, [u32; 5]>, (u128, [u32; 5]));
}
/// 0x15429c0 (925 B)
#[inline(never)] pub fn v1() {
    dp!(btree_map::IntoIter<u8, BTreeMap<[u64; 2], [u64; 2]>>);
    nx!(btree_map::IntoIter<u8, BTreeMap<[u64; 2], [u64; 2]>>, (u8, BTreeMap<[u64; 2], [u64; 2]>));
    nb!(btree_map::IntoIter<u8, BTreeMap<[u64; 2], [u64; 2]>>, (u8, BTreeMap<[u64; 2], [u64; 2]>));
    dp!(BTreeMap<[u64; 2], [u64; 2]>);
    nx!(btree_map::IntoIter<[u64; 2], [u64; 2]>, ([u64; 2], [u64; 2]));
    nb!(btree_map::IntoIter<[u64; 2], [u64; 2]>, ([u64; 2], [u64; 2]));
}
/// 0x1694600 (1188 B)
#[inline(never)] pub fn v2() {
    dp!(btree_map::IntoIter<u8, BTreeMap<[u64; 2], [u64; 3]>>);
    nx!(btree_map::IntoIter<u8, BTreeMap<[u64; 2], [u64; 3]>>, (u8, BTreeMap<[u64; 2], [u64; 3]>));
    nb!(btree_map::IntoIter<u8, BTreeMap<[u64; 2], [u64; 3]>>, (u8, BTreeMap<[u64; 2], [u64; 3]>));
    dp!(BTreeMap<[u64; 2], [u64; 3]>);
    nx!(btree_map::IntoIter<[u64; 2], [u64; 3]>, ([u64; 2], [u64; 3]));
    nb!(btree_map::IntoIter<[u64; 2], [u64; 3]>, ([u64; 2], [u64; 3]));
}
/// 0x2433fc0 (1014 B)
#[inline(never)] pub fn v3() {
    dp!(btree_map::IntoIter<u64, (Result<VecDeque<[u64; 4]>, BTreeMap<u64, [u32; 3]>>, [u64; 3])>);
    nx!(btree_map::IntoIter<u64, (Result<VecDeque<[u64; 4]>, BTreeMap<u64, [u32; 3]>>, [u64; 3])>, (u64, (Result<VecDeque<[u64; 4]>, BTreeMap<u64, [u32; 3]>>, [u64; 3])));
    nb!(btree_map::IntoIter<u64, (Result<VecDeque<[u64; 4]>, BTreeMap<u64, [u32; 3]>>, [u64; 3])>, (u64, (Result<VecDeque<[u64; 4]>, BTreeMap<u64, [u32; 3]>>, [u64; 3])));
    dp!(BTreeMap<u64, [u32; 3]>);
    nx!(btree_map::IntoIter<u64, [u32; 3]>, (u64, [u32; 3]));
    nb!(btree_map::IntoIter<u64, [u32; 3]>, (u64, [u32; 3]));
}
/// 0x2437110 (1277 B)
#[inline(never)] pub fn v4() {
    dp!(BTreeMap<[u64; 4], (Result<VecDeque<u8>, BTreeMap<u64, [u32; 5]>>, [u64; 5])>);
    nx!(btree_map::IntoIter<[u64; 4], (Result<VecDeque<u8>, BTreeMap<u64, [u32; 5]>>, [u64; 5])>, ([u64; 4], (Result<VecDeque<u8>, BTreeMap<u64, [u32; 5]>>, [u64; 5])));
    nb!(btree_map::IntoIter<[u64; 4], (Result<VecDeque<u8>, BTreeMap<u64, [u32; 5]>>, [u64; 5])>, ([u64; 4], (Result<VecDeque<u8>, BTreeMap<u64, [u32; 5]>>, [u64; 5])));
    dp!(BTreeMap<u64, [u32; 5]>);
    nx!(btree_map::IntoIter<u64, [u32; 5]>, (u64, [u32; 5]));
    nb!(btree_map::IntoIter<u64, [u32; 5]>, (u64, [u32; 5]));
}
/// 0x2473ec0 (901 B)
#[inline(never)] pub fn v5() {
    dp!(BTreeMap<[u32; 5], BTreeMap<u32, ()>>);
    nx!(btree_map::IntoIter<[u32; 5], BTreeMap<u32, ()>>, ([u32; 5], BTreeMap<u32, ()>));
    nb!(btree_map::IntoIter<[u32; 5], BTreeMap<u32, ()>>, ([u32; 5], BTreeMap<u32, ()>));
    dp!(BTreeMap<u32, ()>);
    nx!(btree_map::IntoIter<u32, ()>, (u32, ()));
    nb!(btree_map::IntoIter<u32, ()>, (u32, ()));
}
/// 0x247f0c0 (985 B)
#[inline(never)] pub fn v6() {
    dp!(btree_map::IntoIter<[u32; 5], Result<VecDeque<[u64; 4]>, BTreeMap<u64, [u32; 5]>>>);
    nx!(btree_map::IntoIter<[u32; 5], Result<VecDeque<[u64; 4]>, BTreeMap<u64, [u32; 5]>>>, ([u32; 5], Result<VecDeque<[u64; 4]>, BTreeMap<u64, [u32; 5]>>));
    nb!(btree_map::IntoIter<[u32; 5], Result<VecDeque<[u64; 4]>, BTreeMap<u64, [u32; 5]>>>, ([u32; 5], Result<VecDeque<[u64; 4]>, BTreeMap<u64, [u32; 5]>>));
    dp!(BTreeMap<u64, [u32; 5]>);
    nx!(btree_map::IntoIter<u64, [u32; 5]>, (u64, [u32; 5]));
    nb!(btree_map::IntoIter<u64, [u32; 5]>, (u64, [u32; 5]));
}
/// 0x247f4a0 (985 B)
#[inline(never)] pub fn v7() {
    dp!(btree_map::IntoIter<[u32; 5], Result<VecDeque<[u64; 12]>, BTreeMap<u64, [u64; 11]>>>);
    nx!(btree_map::IntoIter<[u32; 5], Result<VecDeque<[u64; 12]>, BTreeMap<u64, [u64; 11]>>>, ([u32; 5], Result<VecDeque<[u64; 12]>, BTreeMap<u64, [u64; 11]>>));
    nb!(btree_map::IntoIter<[u32; 5], Result<VecDeque<[u64; 12]>, BTreeMap<u64, [u64; 11]>>>, ([u32; 5], Result<VecDeque<[u64; 12]>, BTreeMap<u64, [u64; 11]>>));
    dp!(BTreeMap<u64, [u64; 11]>);
    nx!(btree_map::IntoIter<u64, [u64; 11]>, (u64, [u64; 11]));
    nb!(btree_map::IntoIter<u64, [u64; 11]>, (u64, [u64; 11]));
}
/// 0x247f960 (985 B)
#[inline(never)] pub fn v8() {
    dp!(btree_map::IntoIter<[u32; 5], Result<VecDeque<[u64; 14]>, BTreeMap<u64, [u64; 13]>>>);
    nx!(btree_map::IntoIter<[u32; 5], Result<VecDeque<[u64; 14]>, BTreeMap<u64, [u64; 13]>>>, ([u32; 5], Result<VecDeque<[u64; 14]>, BTreeMap<u64, [u64; 13]>>));
    nb!(btree_map::IntoIter<[u32; 5], Result<VecDeque<[u64; 14]>, BTreeMap<u64, [u64; 13]>>>, ([u32; 5], Result<VecDeque<[u64; 14]>, BTreeMap<u64, [u64; 13]>>));
    dp!(BTreeMap<u64, [u64; 13]>);
    nx!(btree_map::IntoIter<u64, [u64; 13]>, (u64, [u64; 13]));
    nb!(btree_map::IntoIter<u64, [u64; 13]>, (u64, [u64; 13]));
}
/// 0x2480500 (985 B)
#[inline(never)] pub fn v9() {
    dp!(btree_map::IntoIter<[u32; 5], (Result<VecDeque<[u64; 12]>, BTreeMap<u64, [u32; 21]>>, [u64; 24])>);
    nx!(btree_map::IntoIter<[u32; 5], (Result<VecDeque<[u64; 12]>, BTreeMap<u64, [u32; 21]>>, [u64; 24])>, ([u32; 5], (Result<VecDeque<[u64; 12]>, BTreeMap<u64, [u32; 21]>>, [u64; 24])));
    nb!(btree_map::IntoIter<[u32; 5], (Result<VecDeque<[u64; 12]>, BTreeMap<u64, [u32; 21]>>, [u64; 24])>, ([u32; 5], (Result<VecDeque<[u64; 12]>, BTreeMap<u64, [u32; 21]>>, [u64; 24])));
    dp!(BTreeMap<u64, [u32; 21]>);
    nx!(btree_map::IntoIter<u64, [u32; 21]>, (u64, [u32; 21]));
    nb!(btree_map::IntoIter<u64, [u32; 21]>, (u64, [u32; 21]));
}
/// 0x2480ed0 (1030 B)
#[inline(never)] pub fn v10() {
    dp!(btree_map::IntoIter<u64, (Result<VecDeque<[u64; 3]>, BTreeMap<u64, [u64; 2]>>, [u64; 12])>);
    nx!(btree_map::IntoIter<u64, (Result<VecDeque<[u64; 3]>, BTreeMap<u64, [u64; 2]>>, [u64; 12])>, (u64, (Result<VecDeque<[u64; 3]>, BTreeMap<u64, [u64; 2]>>, [u64; 12])));
    nb!(btree_map::IntoIter<u64, (Result<VecDeque<[u64; 3]>, BTreeMap<u64, [u64; 2]>>, [u64; 12])>, (u64, (Result<VecDeque<[u64; 3]>, BTreeMap<u64, [u64; 2]>>, [u64; 12])));
    dp!(BTreeMap<u64, [u64; 2]>);
    nx!(btree_map::IntoIter<u64, [u64; 2]>, (u64, [u64; 2]));
    nb!(btree_map::IntoIter<u64, [u64; 2]>, (u64, [u64; 2]));
}
/// 0x2481490 (821 B)
#[inline(never)] pub fn v11() {
    dp!(btree_map::IntoIter<[u32; 5], BTreeMap<u64, ()>>);
    nx!(btree_map::IntoIter<[u32; 5], BTreeMap<u64, ()>>, ([u32; 5], BTreeMap<u64, ()>));
    nb!(btree_map::IntoIter<[u32; 5], BTreeMap<u64, ()>>, ([u32; 5], BTreeMap<u64, ()>));
    dp!(BTreeMap<u64, ()>);
    nx!(btree_map::IntoIter<u64, ()>, (u64, ()));
    nb!(btree_map::IntoIter<u64, ()>, (u64, ()));
}
/// 0x2481900 (821 B)
#[inline(never)] pub fn v12() {
    dp!(btree_map::IntoIter<u64, BTreeMap<u64, ()>>);
    nx!(btree_map::IntoIter<u64, BTreeMap<u64, ()>>, (u64, BTreeMap<u64, ()>));
    nb!(btree_map::IntoIter<u64, BTreeMap<u64, ()>>, (u64, BTreeMap<u64, ()>));
    dp!(BTreeMap<u64, ()>);
    nx!(btree_map::IntoIter<u64, ()>, (u64, ()));
    nb!(btree_map::IntoIter<u64, ()>, (u64, ()));
}
/// 0x2481f00 (925 B)
#[inline(never)] pub fn v13() {
    dp!(btree_map::IntoIter<[u32; 5], BTreeMap<[u64; 2], ()>>);
    nx!(btree_map::IntoIter<[u32; 5], BTreeMap<[u64; 2], ()>>, ([u32; 5], BTreeMap<[u64; 2], ()>));
    nb!(btree_map::IntoIter<[u32; 5], BTreeMap<[u64; 2], ()>>, ([u32; 5], BTreeMap<[u64; 2], ()>));
    dp!(BTreeMap<[u64; 2], ()>);
    nx!(btree_map::IntoIter<[u64; 2], ()>, ([u64; 2], ()));
    nb!(btree_map::IntoIter<[u64; 2], ()>, ([u64; 2], ()));
}
/// 0x2483b90 (905 B)
#[inline(never)] pub fn v14() {
    dp!(btree_map::IntoIter<u64, BTreeMap<u64, [u32; 3]>>);
    nx!(btree_map::IntoIter<u64, BTreeMap<u64, [u32; 3]>>, (u64, BTreeMap<u64, [u32; 3]>));
    nb!(btree_map::IntoIter<u64, BTreeMap<u64, [u32; 3]>>, (u64, BTreeMap<u64, [u32; 3]>));
    dp!(BTreeMap<u64, [u32; 3]>);
    nx!(btree_map::IntoIter<u64, [u32; 3]>, (u64, [u32; 3]));
    nb!(btree_map::IntoIter<u64, [u32; 3]>, (u64, [u32; 3]));
}
/// 0x2484450 (985 B)
#[inline(never)] pub fn v15() {
    dp!(btree_map::IntoIter<[u32; 5], Result<VecDeque<[u64; 2]>, BTreeMap<u64, u64>>>);
    nx!(btree_map::IntoIter<[u32; 5], Result<VecDeque<[u64; 2]>, BTreeMap<u64, u64>>>, ([u32; 5], Result<VecDeque<[u64; 2]>, BTreeMap<u64, u64>>));
    nb!(btree_map::IntoIter<[u32; 5], Result<VecDeque<[u64; 2]>, BTreeMap<u64, u64>>>, ([u32; 5], Result<VecDeque<[u64; 2]>, BTreeMap<u64, u64>>));
    dp!(BTreeMap<u64, u64>);
    nx!(btree_map::IntoIter<u64, u64>, (u64, u64));
    nb!(btree_map::IntoIter<u64, u64>, (u64, u64));
}
/// 0x3938ec0 (989 B)
#[inline(never)] pub fn v16() {
    dp!(btree_map::IntoIter<[u32; 5], (Result<VecDeque<[u64; 5]>, BTreeMap<u64, [u64; 4]>>, [u64; 3])>);
    nx!(btree_map::IntoIter<[u32; 5], (Result<VecDeque<[u64; 5]>, BTreeMap<u64, [u64; 4]>>, [u64; 3])>, ([u32; 5], (Result<VecDeque<[u64; 5]>, BTreeMap<u64, [u64; 4]>>, [u64; 3])));
    nb!(btree_map::IntoIter<[u32; 5], (Result<VecDeque<[u64; 5]>, BTreeMap<u64, [u64; 4]>>, [u64; 3])>, ([u32; 5], (Result<VecDeque<[u64; 5]>, BTreeMap<u64, [u64; 4]>>, [u64; 3])));
    dp!(BTreeMap<u64, [u64; 4]>);
    nx!(btree_map::IntoIter<u64, [u64; 4]>, (u64, [u64; 4]));
    nb!(btree_map::IntoIter<u64, [u64; 4]>, (u64, [u64; 4]));
}
/// 0x39392a0 (985 B)
#[inline(never)] pub fn v17() {
    dp!(btree_map::IntoIter<[u32; 5], (Result<VecDeque<[u64; 6]>, BTreeMap<u64, [u32; 9]>>, u64)>);
    nx!(btree_map::IntoIter<[u32; 5], (Result<VecDeque<[u64; 6]>, BTreeMap<u64, [u32; 9]>>, u64)>, ([u32; 5], (Result<VecDeque<[u64; 6]>, BTreeMap<u64, [u32; 9]>>, u64)));
    nb!(btree_map::IntoIter<[u32; 5], (Result<VecDeque<[u64; 6]>, BTreeMap<u64, [u32; 9]>>, u64)>, ([u32; 5], (Result<VecDeque<[u64; 6]>, BTreeMap<u64, [u32; 9]>>, u64)));
    dp!(BTreeMap<u64, [u32; 9]>);
    nx!(btree_map::IntoIter<u64, [u32; 9]>, (u64, [u32; 9]));
    nb!(btree_map::IntoIter<u64, [u32; 9]>, (u64, [u32; 9]));
}
/// 0x3939e20 (989 B)
#[inline(never)] pub fn v18() {
    dp!(btree_map::IntoIter<u64, Result<VecDeque<[u64; 11]>, BTreeMap<[u64; 8], [u32; 5]>>>);
    nx!(btree_map::IntoIter<u64, Result<VecDeque<[u64; 11]>, BTreeMap<[u64; 8], [u32; 5]>>>, (u64, Result<VecDeque<[u64; 11]>, BTreeMap<[u64; 8], [u32; 5]>>));
    nb!(btree_map::IntoIter<u64, Result<VecDeque<[u64; 11]>, BTreeMap<[u64; 8], [u32; 5]>>>, (u64, Result<VecDeque<[u64; 11]>, BTreeMap<[u64; 8], [u32; 5]>>));
    dp!(BTreeMap<[u64; 8], [u32; 5]>);
    nx!(btree_map::IntoIter<[u64; 8], [u32; 5]>, ([u64; 8], [u32; 5]));
    nb!(btree_map::IntoIter<[u64; 8], [u32; 5]>, ([u64; 8], [u32; 5]));
}
/// 0x393c300 (905 B)
#[inline(never)] pub fn v19() {
    dp!(btree_map::IntoIter<[u32; 5], (BTreeMap<u64, [u32; 3]>, u64)>);
    nx!(btree_map::IntoIter<[u32; 5], (BTreeMap<u64, [u32; 3]>, u64)>, ([u32; 5], (BTreeMap<u64, [u32; 3]>, u64)));
    nb!(btree_map::IntoIter<[u32; 5], (BTreeMap<u64, [u32; 3]>, u64)>, ([u32; 5], (BTreeMap<u64, [u32; 3]>, u64)));
    dp!(BTreeMap<u64, [u32; 3]>);
    nx!(btree_map::IntoIter<u64, [u32; 3]>, (u64, [u32; 3]));
    nb!(btree_map::IntoIter<u64, [u32; 3]>, (u64, [u32; 3]));
}
/// 0x393d7c0 (985 B)
#[inline(never)] pub fn v20() {
    dp!(btree_map::IntoIter<[u64; 2], (Result<VecDeque<[u64; 6]>, BTreeMap<u64, [u32; 9]>>, [u64; 3])>);
    nx!(btree_map::IntoIter<[u64; 2], (Result<VecDeque<[u64; 6]>, BTreeMap<u64, [u32; 9]>>, [u64; 3])>, ([u64; 2], (Result<VecDeque<[u64; 6]>, BTreeMap<u64, [u32; 9]>>, [u64; 3])));
    nb!(btree_map::IntoIter<[u64; 2], (Result<VecDeque<[u64; 6]>, BTreeMap<u64, [u32; 9]>>, [u64; 3])>, ([u64; 2], (Result<VecDeque<[u64; 6]>, BTreeMap<u64, [u32; 9]>>, [u64; 3])));
    dp!(BTreeMap<u64, [u32; 9]>);
    nx!(btree_map::IntoIter<u64, [u32; 9]>, (u64, [u32; 9]));
    nb!(btree_map::IntoIter<u64, [u32; 9]>, (u64, [u32; 9]));
}
/// 0x393dd50 (1005 B)
#[inline(never)] pub fn v21() {
    dp!(btree_map::IntoIter<u32, (Result<VecDeque<[u64; 5]>, BTreeMap<u64, [u64; 4]>>, [u64; 4])>);
    nx!(btree_map::IntoIter<u32, (Result<VecDeque<[u64; 5]>, BTreeMap<u64, [u64; 4]>>, [u64; 4])>, (u32, (Result<VecDeque<[u64; 5]>, BTreeMap<u64, [u64; 4]>>, [u64; 4])));
    nb!(btree_map::IntoIter<u32, (Result<VecDeque<[u64; 5]>, BTreeMap<u64, [u64; 4]>>, [u64; 4])>, (u32, (Result<VecDeque<[u64; 5]>, BTreeMap<u64, [u64; 4]>>, [u64; 4])));
    dp!(BTreeMap<u64, [u64; 4]>);
    nx!(btree_map::IntoIter<u64, [u64; 4]>, (u64, [u64; 4]));
    nb!(btree_map::IntoIter<u64, [u64; 4]>, (u64, [u64; 4]));
}
/// 0x393e450 (985 B)
#[inline(never)] pub fn v22() {
    dp!(btree_map::IntoIter<[u32; 5], Result<VecDeque<[u64; 6]>, BTreeMap<u64, [u32; 9]>>>);
    nx!(btree_map::IntoIter<[u32; 5], Result<VecDeque<[u64; 6]>, BTreeMap<u64, [u32; 9]>>>, ([u32; 5], Result<VecDeque<[u64; 6]>, BTreeMap<u64, [u32; 9]>>));
    nb!(btree_map::IntoIter<[u32; 5], Result<VecDeque<[u64; 6]>, BTreeMap<u64, [u32; 9]>>>, ([u32; 5], Result<VecDeque<[u64; 6]>, BTreeMap<u64, [u32; 9]>>));
    dp!(BTreeMap<u64, [u32; 9]>);
    nx!(btree_map::IntoIter<u64, [u32; 9]>, (u64, [u32; 9]));
    nb!(btree_map::IntoIter<u64, [u32; 9]>, (u64, [u32; 9]));
}
/// 0x393e960 (985 B)
#[inline(never)] pub fn v23() {
    dp!(btree_map::IntoIter<[u64; 4], (Result<VecDeque<[u64; 4]>, BTreeMap<u64, [u32; 5]>>, [u64; 5])>);
    nx!(btree_map::IntoIter<[u64; 4], (Result<VecDeque<[u64; 4]>, BTreeMap<u64, [u32; 5]>>, [u64; 5])>, ([u64; 4], (Result<VecDeque<[u64; 4]>, BTreeMap<u64, [u32; 5]>>, [u64; 5])));
    nb!(btree_map::IntoIter<[u64; 4], (Result<VecDeque<[u64; 4]>, BTreeMap<u64, [u32; 5]>>, [u64; 5])>, ([u64; 4], (Result<VecDeque<[u64; 4]>, BTreeMap<u64, [u32; 5]>>, [u64; 5])));
    dp!(BTreeMap<u64, [u32; 5]>);
    nx!(btree_map::IntoIter<u64, [u32; 5]>, (u64, [u32; 5]));
    nb!(btree_map::IntoIter<u64, [u32; 5]>, (u64, [u32; 5]));
}
/// 0x393fa50 (905 B)
#[inline(never)] pub fn v24() {
    dp!(btree_map::IntoIter<u8, BTreeMap<u64, [u32; 3]>>);
    nx!(btree_map::IntoIter<u8, BTreeMap<u64, [u32; 3]>>, (u8, BTreeMap<u64, [u32; 3]>));
    nb!(btree_map::IntoIter<u8, BTreeMap<u64, [u32; 3]>>, (u8, BTreeMap<u64, [u32; 3]>));
    dp!(BTreeMap<u64, [u32; 3]>);
    nx!(btree_map::IntoIter<u64, [u32; 3]>, (u64, [u32; 3]));
    nb!(btree_map::IntoIter<u64, [u32; 3]>, (u64, [u32; 3]));
}
/// 0x52522c0 (985 B)
#[inline(never)] pub fn v25() {
    dp!(btree_map::IntoIter<u64, (Result<VecDeque<[u64; 4]>, BTreeMap<u64, [u64; 3]>>, [u64; 2])>);
    nx!(btree_map::IntoIter<u64, (Result<VecDeque<[u64; 4]>, BTreeMap<u64, [u64; 3]>>, [u64; 2])>, (u64, (Result<VecDeque<[u64; 4]>, BTreeMap<u64, [u64; 3]>>, [u64; 2])));
    nb!(btree_map::IntoIter<u64, (Result<VecDeque<[u64; 4]>, BTreeMap<u64, [u64; 3]>>, [u64; 2])>, (u64, (Result<VecDeque<[u64; 4]>, BTreeMap<u64, [u64; 3]>>, [u64; 2])));
    dp!(BTreeMap<u64, [u64; 3]>);
    nx!(btree_map::IntoIter<u64, [u64; 3]>, (u64, [u64; 3]));
    nb!(btree_map::IntoIter<u64, [u64; 3]>, (u64, [u64; 3]));
}
/// 0x247f4a0 K=[i32; 5]
#[inline(never)] pub fn v26() {
    dp!(btree_map::IntoIter<[i32; 5], Result<VecDeque<[u64; 12]>, BTreeMap<u64, [u64; 11]>>>);
    nx!(btree_map::IntoIter<[i32; 5], Result<VecDeque<[u64; 12]>, BTreeMap<u64, [u64; 11]>>>, ([i32; 5], Result<VecDeque<[u64; 12]>, BTreeMap<u64, [u64; 11]>>));
    nb!(btree_map::IntoIter<[i32; 5], Result<VecDeque<[u64; 12]>, BTreeMap<u64, [u64; 11]>>>, ([i32; 5], Result<VecDeque<[u64; 12]>, BTreeMap<u64, [u64; 11]>>));
    dp!(BTreeMap<u64, [u64; 11]>);
    nx!(btree_map::IntoIter<u64, [u64; 11]>, (u64, [u64; 11]));
    nb!(btree_map::IntoIter<u64, [u64; 11]>, (u64, [u64; 11]));
}
/// 0x247f960 K=[i32; 5]
#[inline(never)] pub fn v27() {
    dp!(btree_map::IntoIter<[i32; 5], Result<VecDeque<[u64; 14]>, BTreeMap<u64, [u64; 13]>>>);
    nx!(btree_map::IntoIter<[i32; 5], Result<VecDeque<[u64; 14]>, BTreeMap<u64, [u64; 13]>>>, ([i32; 5], Result<VecDeque<[u64; 14]>, BTreeMap<u64, [u64; 13]>>));
    nb!(btree_map::IntoIter<[i32; 5], Result<VecDeque<[u64; 14]>, BTreeMap<u64, [u64; 13]>>>, ([i32; 5], Result<VecDeque<[u64; 14]>, BTreeMap<u64, [u64; 13]>>));
    dp!(BTreeMap<u64, [u64; 13]>);
    nx!(btree_map::IntoIter<u64, [u64; 13]>, (u64, [u64; 13]));
    nb!(btree_map::IntoIter<u64, [u64; 13]>, (u64, [u64; 13]));
}
/// 0x2480500 K=[i32; 5]
#[inline(never)] pub fn v28() {
    dp!(btree_map::IntoIter<[i32; 5], (Result<VecDeque<[u64; 12]>, BTreeMap<u64, [u32; 21]>>, [u64; 24])>);
    nx!(btree_map::IntoIter<[i32; 5], (Result<VecDeque<[u64; 12]>, BTreeMap<u64, [u32; 21]>>, [u64; 24])>, ([i32; 5], (Result<VecDeque<[u64; 12]>, BTreeMap<u64, [u32; 21]>>, [u64; 24])));
    nb!(btree_map::IntoIter<[i32; 5], (Result<VecDeque<[u64; 12]>, BTreeMap<u64, [u32; 21]>>, [u64; 24])>, ([i32; 5], (Result<VecDeque<[u64; 12]>, BTreeMap<u64, [u32; 21]>>, [u64; 24])));
    dp!(BTreeMap<u64, [u32; 21]>);
    nx!(btree_map::IntoIter<u64, [u32; 21]>, (u64, [u32; 21]));
    nb!(btree_map::IntoIter<u64, [u32; 21]>, (u64, [u32; 21]));
}
/// 0x2484450 K=[i32; 5]
#[inline(never)] pub fn v29() {
    dp!(btree_map::IntoIter<[i32; 5], Result<VecDeque<[u64; 2]>, BTreeMap<u64, u64>>>);
    nx!(btree_map::IntoIter<[i32; 5], Result<VecDeque<[u64; 2]>, BTreeMap<u64, u64>>>, ([i32; 5], Result<VecDeque<[u64; 2]>, BTreeMap<u64, u64>>));
    nb!(btree_map::IntoIter<[i32; 5], Result<VecDeque<[u64; 2]>, BTreeMap<u64, u64>>>, ([i32; 5], Result<VecDeque<[u64; 2]>, BTreeMap<u64, u64>>));
    dp!(BTreeMap<u64, u64>);
    nx!(btree_map::IntoIter<u64, u64>, (u64, u64));
    nb!(btree_map::IntoIter<u64, u64>, (u64, u64));
}
/// 0x3939e20 K=i64
#[inline(never)] pub fn v30() {
    dp!(btree_map::IntoIter<i64, Result<VecDeque<[u64; 11]>, BTreeMap<[u64; 8], [u32; 5]>>>);
    nx!(btree_map::IntoIter<i64, Result<VecDeque<[u64; 11]>, BTreeMap<[u64; 8], [u32; 5]>>>, (i64, Result<VecDeque<[u64; 11]>, BTreeMap<[u64; 8], [u32; 5]>>));
    nb!(btree_map::IntoIter<i64, Result<VecDeque<[u64; 11]>, BTreeMap<[u64; 8], [u32; 5]>>>, (i64, Result<VecDeque<[u64; 11]>, BTreeMap<[u64; 8], [u32; 5]>>));
    dp!(BTreeMap<[u64; 8], [u32; 5]>);
    nx!(btree_map::IntoIter<[u64; 8], [u32; 5]>, ([u64; 8], [u32; 5]));
    nb!(btree_map::IntoIter<[u64; 8], [u32; 5]>, ([u64; 8], [u32; 5]));
}
/// 0x393dd50 K=i32
#[inline(never)] pub fn v31() {
    dp!(btree_map::IntoIter<i32, (Result<VecDeque<[u64; 5]>, BTreeMap<u64, [u64; 4]>>, [u64; 4])>);
    nx!(btree_map::IntoIter<i32, (Result<VecDeque<[u64; 5]>, BTreeMap<u64, [u64; 4]>>, [u64; 4])>, (i32, (Result<VecDeque<[u64; 5]>, BTreeMap<u64, [u64; 4]>>, [u64; 4])));
    nb!(btree_map::IntoIter<i32, (Result<VecDeque<[u64; 5]>, BTreeMap<u64, [u64; 4]>>, [u64; 4])>, (i32, (Result<VecDeque<[u64; 5]>, BTreeMap<u64, [u64; 4]>>, [u64; 4])));
    dp!(BTreeMap<u64, [u64; 4]>);
    nx!(btree_map::IntoIter<u64, [u64; 4]>, (u64, [u64; 4]));
    nb!(btree_map::IntoIter<u64, [u64; 4]>, (u64, [u64; 4]));
}
/// 0x52522c0 K=i64
#[inline(never)] pub fn v32() {
    dp!(btree_map::IntoIter<i64, (Result<VecDeque<[u64; 4]>, BTreeMap<u64, [u64; 3]>>, [u64; 2])>);
    nx!(btree_map::IntoIter<i64, (Result<VecDeque<[u64; 4]>, BTreeMap<u64, [u64; 3]>>, [u64; 2])>, (i64, (Result<VecDeque<[u64; 4]>, BTreeMap<u64, [u64; 3]>>, [u64; 2])));
    nb!(btree_map::IntoIter<i64, (Result<VecDeque<[u64; 4]>, BTreeMap<u64, [u64; 3]>>, [u64; 2])>, (i64, (Result<VecDeque<[u64; 4]>, BTreeMap<u64, [u64; 3]>>, [u64; 2])));
    dp!(BTreeMap<u64, [u64; 3]>);
    nx!(btree_map::IntoIter<u64, [u64; 3]>, (u64, [u64; 3]));
    nb!(btree_map::IntoIter<u64, [u64; 3]>, (u64, [u64; 3]));
}
/// 0x2480ed0 K=i64
#[inline(never)] pub fn v33() {
    dp!(btree_map::IntoIter<i64, (Result<VecDeque<[u64; 3]>, BTreeMap<u64, [u64; 2]>>, [u64; 12])>);
    nx!(btree_map::IntoIter<i64, (Result<VecDeque<[u64; 3]>, BTreeMap<u64, [u64; 2]>>, [u64; 12])>, (i64, (Result<VecDeque<[u64; 3]>, BTreeMap<u64, [u64; 2]>>, [u64; 12])));
    nb!(btree_map::IntoIter<i64, (Result<VecDeque<[u64; 3]>, BTreeMap<u64, [u64; 2]>>, [u64; 12])>, (i64, (Result<VecDeque<[u64; 3]>, BTreeMap<u64, [u64; 2]>>, [u64; 12])));
    dp!(BTreeMap<u64, [u64; 2]>);
    nx!(btree_map::IntoIter<u64, [u64; 2]>, (u64, [u64; 2]));
    nb!(btree_map::IntoIter<u64, [u64; 2]>, (u64, [u64; 2]));
}
/// 0x2433fc0 K=i64
#[inline(never)] pub fn v34() {
    dp!(btree_map::IntoIter<i64, (Result<VecDeque<[u64; 4]>, BTreeMap<u64, [u32; 3]>>, [u64; 3])>);
    nx!(btree_map::IntoIter<i64, (Result<VecDeque<[u64; 4]>, BTreeMap<u64, [u32; 3]>>, [u64; 3])>, (i64, (Result<VecDeque<[u64; 4]>, BTreeMap<u64, [u32; 3]>>, [u64; 3])));
    nb!(btree_map::IntoIter<i64, (Result<VecDeque<[u64; 4]>, BTreeMap<u64, [u32; 3]>>, [u64; 3])>, (i64, (Result<VecDeque<[u64; 4]>, BTreeMap<u64, [u32; 3]>>, [u64; 3])));
    dp!(BTreeMap<u64, [u32; 3]>);
    nx!(btree_map::IntoIter<u64, [u32; 3]>, (u64, [u32; 3]));
    nb!(btree_map::IntoIter<u64, [u32; 3]>, (u64, [u32; 3]));
}
/// 0x393dd50 K=u32
#[inline(never)] pub fn v35() {
    dp!(btree_map::IntoIter<u32, (String, Result<VecDeque<[u64; 5]>, BTreeMap<u64, [u64; 4]>>, u64)>);
    nx!(btree_map::IntoIter<u32, (String, Result<VecDeque<[u64; 5]>, BTreeMap<u64, [u64; 4]>>, u64)>, (u32, (String, Result<VecDeque<[u64; 5]>, BTreeMap<u64, [u64; 4]>>, u64)));
    nb!(btree_map::IntoIter<u32, (String, Result<VecDeque<[u64; 5]>, BTreeMap<u64, [u64; 4]>>, u64)>, (u32, (String, Result<VecDeque<[u64; 5]>, BTreeMap<u64, [u64; 4]>>, u64)));
    dp!(BTreeMap<u64, [u64; 4]>);
    nx!(btree_map::IntoIter<u64, [u64; 4]>, (u64, [u64; 4]));
    nb!(btree_map::IntoIter<u64, [u64; 4]>, (u64, [u64; 4]));
}
/// 0x393dd50 K=i32
#[inline(never)] pub fn v36() {
    dp!(btree_map::IntoIter<i32, (String, Result<VecDeque<[u64; 5]>, BTreeMap<u64, [u64; 4]>>, u64)>);
    nx!(btree_map::IntoIter<i32, (String, Result<VecDeque<[u64; 5]>, BTreeMap<u64, [u64; 4]>>, u64)>, (i32, (String, Result<VecDeque<[u64; 5]>, BTreeMap<u64, [u64; 4]>>, u64)));
    nb!(btree_map::IntoIter<i32, (String, Result<VecDeque<[u64; 5]>, BTreeMap<u64, [u64; 4]>>, u64)>, (i32, (String, Result<VecDeque<[u64; 5]>, BTreeMap<u64, [u64; 4]>>, u64)));
    dp!(BTreeMap<u64, [u64; 4]>);
    nx!(btree_map::IntoIter<u64, [u64; 4]>, (u64, [u64; 4]));
    nb!(btree_map::IntoIter<u64, [u64; 4]>, (u64, [u64; 4]));
}
/// 0x393c690 K=[u32; 5]
#[inline(never)] pub fn v37() {
    dp!(btree_map::IntoIter<[u32; 5], (String, Result<VecDeque<[u64; 4]>, BTreeMap<u64, [u64; 3]>>, [u64; 3])>);
    nx!(btree_map::IntoIter<[u32; 5], (String, Result<VecDeque<[u64; 4]>, BTreeMap<u64, [u64; 3]>>, [u64; 3])>, ([u32; 5], (String, Result<VecDeque<[u64; 4]>, BTreeMap<u64, [u64; 3]>>, [u64; 3])));
    nb!(btree_map::IntoIter<[u32; 5], (String, Result<VecDeque<[u64; 4]>, BTreeMap<u64, [u64; 3]>>, [u64; 3])>, ([u32; 5], (String, Result<VecDeque<[u64; 4]>, BTreeMap<u64, [u64; 3]>>, [u64; 3])));
    dp!(BTreeMap<u64, [u64; 3]>);
    nx!(btree_map::IntoIter<u64, [u64; 3]>, (u64, [u64; 3]));
    nb!(btree_map::IntoIter<u64, [u64; 3]>, (u64, [u64; 3]));
}
/// 0x393c690 K=[i32; 5]
#[inline(never)] pub fn v38() {
    dp!(btree_map::IntoIter<[i32; 5], (String, Result<VecDeque<[u64; 4]>, BTreeMap<u64, [u64; 3]>>, [u64; 3])>);
    nx!(btree_map::IntoIter<[i32; 5], (String, Result<VecDeque<[u64; 4]>, BTreeMap<u64, [u64; 3]>>, [u64; 3])>, ([i32; 5], (String, Result<VecDeque<[u64; 4]>, BTreeMap<u64, [u64; 3]>>, [u64; 3])));
    nb!(btree_map::IntoIter<[i32; 5], (String, Result<VecDeque<[u64; 4]>, BTreeMap<u64, [u64; 3]>>, [u64; 3])>, ([i32; 5], (String, Result<VecDeque<[u64; 4]>, BTreeMap<u64, [u64; 3]>>, [u64; 3])));
    dp!(BTreeMap<u64, [u64; 3]>);
    nx!(btree_map::IntoIter<u64, [u64; 3]>, (u64, [u64; 3]));
    nb!(btree_map::IntoIter<u64, [u64; 3]>, (u64, [u64; 3]));
}
pub fn run_all(_n: usize) -> usize { v0(); v1(); v2(); v3(); v4(); v5(); v6(); v7(); v8(); v9(); v10(); v11(); v12(); v13(); v14(); v15(); v16(); v17(); v18(); v19(); v20(); v21(); v22(); v23(); v24(); v25(); v26(); v27(); v28(); v29(); v30(); v31(); v32(); v33(); v34(); v35(); v36(); v37(); v38(); 0 }
