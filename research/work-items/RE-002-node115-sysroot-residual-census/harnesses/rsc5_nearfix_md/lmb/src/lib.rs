#![forbid(unsafe_code)]
#![allow(dead_code)]
//! nearfix round 5: a copy of rsc4_mapdrop_b plus BTreeMap<u8, BTreeSet<[u8; 20]>> drop and clone contexts. mapdrop round 4 (b): out-of-line drop_in_place of BTreeMap<K, V> (IntoIter drop inlined) for
//! the K/V of crate (a) whose IntoIter drop is instantiated there; same fn-pointer context
//! recipe, codegen-units = 2.
use std::collections::{btree_map, btree_set, BTreeMap, BTreeSet, VecDeque};
use std::hint::black_box;
macro_rules! dp { ($($t:ty),*) => { $( black_box(core::ptr::drop_in_place::<$t> as unsafe fn(*mut $t)); )* }; }
macro_rules! nx { ($t:ty, $i:ty) => { black_box(<$t as Iterator>::next as fn(&mut $t) -> Option<$i>); }; }
macro_rules! nb { ($t:ty, $i:ty) => { black_box(<$t as DoubleEndedIterator>::next_back as fn(&mut $t) -> Option<$i>); }; }
/// 0x16957a0 (1317 B)
#[inline(never)] pub fn v0() {
    dp!(BTreeMap<u8, BTreeMap<[u64; 2], [u64; 3]>>);
    nx!(btree_map::IntoIter<u8, BTreeMap<[u64; 2], [u64; 3]>>, (u8, BTreeMap<[u64; 2], [u64; 3]>));
    nb!(btree_map::IntoIter<u8, BTreeMap<[u64; 2], [u64; 3]>>, (u8, BTreeMap<[u64; 2], [u64; 3]>));
    dp!(BTreeMap<[u64; 2], [u64; 3]>);
    nx!(btree_map::IntoIter<[u64; 2], [u64; 3]>, ([u64; 2], [u64; 3]));
    nb!(btree_map::IntoIter<[u64; 2], [u64; 3]>, ([u64; 2], [u64; 3]));
}
/// 0x2470130 (1065 B)
#[inline(never)] pub fn v1() {
    dp!(BTreeMap<[u32; 5], Result<VecDeque<[u64; 14]>, BTreeMap<u64, [u64; 13]>>>);
    nx!(btree_map::IntoIter<[u32; 5], Result<VecDeque<[u64; 14]>, BTreeMap<u64, [u64; 13]>>>, ([u32; 5], Result<VecDeque<[u64; 14]>, BTreeMap<u64, [u64; 13]>>));
    nb!(btree_map::IntoIter<[u32; 5], Result<VecDeque<[u64; 14]>, BTreeMap<u64, [u64; 13]>>>, ([u32; 5], Result<VecDeque<[u64; 14]>, BTreeMap<u64, [u64; 13]>>));
    dp!(BTreeMap<u64, [u64; 13]>);
    nx!(btree_map::IntoIter<u64, [u64; 13]>, (u64, [u64; 13]));
    nb!(btree_map::IntoIter<u64, [u64; 13]>, (u64, [u64; 13]));
}
/// 0x2472e20 (1110 B)
#[inline(never)] pub fn v2() {
    dp!(BTreeMap<u64, (Result<VecDeque<[u64; 4]>, BTreeMap<u64, [u32; 3]>>, [u64; 3])>);
    nx!(btree_map::IntoIter<u64, (Result<VecDeque<[u64; 4]>, BTreeMap<u64, [u32; 3]>>, [u64; 3])>, (u64, (Result<VecDeque<[u64; 4]>, BTreeMap<u64, [u32; 3]>>, [u64; 3])));
    nb!(btree_map::IntoIter<u64, (Result<VecDeque<[u64; 4]>, BTreeMap<u64, [u32; 3]>>, [u64; 3])>, (u64, (Result<VecDeque<[u64; 4]>, BTreeMap<u64, [u32; 3]>>, [u64; 3])));
    dp!(BTreeMap<u64, [u32; 3]>);
    nx!(btree_map::IntoIter<u64, [u32; 3]>, (u64, [u32; 3]));
    nb!(btree_map::IntoIter<u64, [u32; 3]>, (u64, [u32; 3]));
}
/// 0x2473280 (1065 B)
#[inline(never)] pub fn v3() {
    dp!(BTreeMap<[u64; 4], (Result<VecDeque<[u64; 4]>, BTreeMap<u64, [u32; 5]>>, [u64; 5])>);
    nx!(btree_map::IntoIter<[u64; 4], (Result<VecDeque<[u64; 4]>, BTreeMap<u64, [u32; 5]>>, [u64; 5])>, ([u64; 4], (Result<VecDeque<[u64; 4]>, BTreeMap<u64, [u32; 5]>>, [u64; 5])));
    nb!(btree_map::IntoIter<[u64; 4], (Result<VecDeque<[u64; 4]>, BTreeMap<u64, [u32; 5]>>, [u64; 5])>, ([u64; 4], (Result<VecDeque<[u64; 4]>, BTreeMap<u64, [u32; 5]>>, [u64; 5])));
    dp!(BTreeMap<u64, [u32; 5]>);
    nx!(btree_map::IntoIter<u64, [u32; 5]>, (u64, [u32; 5]));
    nb!(btree_map::IntoIter<u64, [u32; 5]>, (u64, [u32; 5]));
}
/// 0x2474250 (985 B)
#[inline(never)] pub fn v4() {
    dp!(BTreeMap<u8, BTreeMap<u64, [u32; 3]>>);
    nx!(btree_map::IntoIter<u8, BTreeMap<u64, [u32; 3]>>, (u8, BTreeMap<u64, [u32; 3]>));
    nb!(btree_map::IntoIter<u8, BTreeMap<u64, [u32; 3]>>, (u8, BTreeMap<u64, [u32; 3]>));
    dp!(BTreeMap<u64, [u32; 3]>);
    nx!(btree_map::IntoIter<u64, [u32; 3]>, (u64, [u32; 3]));
    nb!(btree_map::IntoIter<u64, [u32; 3]>, (u64, [u32; 3]));
}
/// 0x24762d0 (1065 B)
#[inline(never)] pub fn v5() {
    dp!(BTreeMap<[u32; 5], (Result<VecDeque<[u64; 12]>, BTreeMap<u64, [u32; 21]>>, [u64; 24])>);
    nx!(btree_map::IntoIter<[u32; 5], (Result<VecDeque<[u64; 12]>, BTreeMap<u64, [u32; 21]>>, [u64; 24])>, ([u32; 5], (Result<VecDeque<[u64; 12]>, BTreeMap<u64, [u32; 21]>>, [u64; 24])));
    nb!(btree_map::IntoIter<[u32; 5], (Result<VecDeque<[u64; 12]>, BTreeMap<u64, [u32; 21]>>, [u64; 24])>, ([u32; 5], (Result<VecDeque<[u64; 12]>, BTreeMap<u64, [u32; 21]>>, [u64; 24])));
    dp!(BTreeMap<u64, [u32; 21]>);
    nx!(btree_map::IntoIter<u64, [u32; 21]>, (u64, [u32; 21]));
    nb!(btree_map::IntoIter<u64, [u32; 21]>, (u64, [u32; 21]));
}
/// 0x2479aa0 (985 B)
#[inline(never)] pub fn v6() {
    dp!(BTreeMap<[u32; 5], (BTreeMap<u64, [u32; 3]>, u64)>);
    nx!(btree_map::IntoIter<[u32; 5], (BTreeMap<u64, [u32; 3]>, u64)>, ([u32; 5], (BTreeMap<u64, [u32; 3]>, u64)));
    nb!(btree_map::IntoIter<[u32; 5], (BTreeMap<u64, [u32; 3]>, u64)>, ([u32; 5], (BTreeMap<u64, [u32; 3]>, u64)));
    dp!(BTreeMap<u64, [u32; 3]>);
    nx!(btree_map::IntoIter<u64, [u32; 3]>, (u64, [u32; 3]));
    nb!(btree_map::IntoIter<u64, [u32; 3]>, (u64, [u32; 3]));
}
/// 0x247a9b0 (1065 B)
#[inline(never)] pub fn v7() {
    dp!(BTreeMap<[u32; 5], Result<VecDeque<[u64; 2]>, BTreeMap<u64, u64>>>);
    nx!(btree_map::IntoIter<[u32; 5], Result<VecDeque<[u64; 2]>, BTreeMap<u64, u64>>>, ([u32; 5], Result<VecDeque<[u64; 2]>, BTreeMap<u64, u64>>));
    nb!(btree_map::IntoIter<[u32; 5], Result<VecDeque<[u64; 2]>, BTreeMap<u64, u64>>>, ([u32; 5], Result<VecDeque<[u64; 2]>, BTreeMap<u64, u64>>));
    dp!(BTreeMap<u64, u64>);
    nx!(btree_map::IntoIter<u64, u64>, (u64, u64));
    nb!(btree_map::IntoIter<u64, u64>, (u64, u64));
}
/// 0x247ade0 (985 B)
#[inline(never)] pub fn v8() {
    dp!(BTreeMap<u64, BTreeMap<u64, [u32; 3]>>);
    nx!(btree_map::IntoIter<u64, BTreeMap<u64, [u32; 3]>>, (u64, BTreeMap<u64, [u32; 3]>));
    nb!(btree_map::IntoIter<u64, BTreeMap<u64, [u32; 3]>>, (u64, BTreeMap<u64, [u32; 3]>));
    dp!(BTreeMap<u64, [u32; 3]>);
    nx!(btree_map::IntoIter<u64, [u32; 3]>, (u64, [u32; 3]));
    nb!(btree_map::IntoIter<u64, [u32; 3]>, (u64, [u32; 3]));
}
/// 0x247b480 (1065 B)
#[inline(never)] pub fn v9() {
    dp!(BTreeMap<[u32; 5], Result<VecDeque<[u64; 12]>, BTreeMap<u64, [u64; 11]>>>);
    nx!(btree_map::IntoIter<[u32; 5], Result<VecDeque<[u64; 12]>, BTreeMap<u64, [u64; 11]>>>, ([u32; 5], Result<VecDeque<[u64; 12]>, BTreeMap<u64, [u64; 11]>>));
    nb!(btree_map::IntoIter<[u32; 5], Result<VecDeque<[u64; 12]>, BTreeMap<u64, [u64; 11]>>>, ([u32; 5], Result<VecDeque<[u64; 12]>, BTreeMap<u64, [u64; 11]>>));
    dp!(BTreeMap<u64, [u64; 11]>);
    nx!(btree_map::IntoIter<u64, [u64; 11]>, (u64, [u64; 11]));
    nb!(btree_map::IntoIter<u64, [u64; 11]>, (u64, [u64; 11]));
}
/// 0x247ba30 (1069 B)
#[inline(never)] pub fn v10() {
    dp!(BTreeMap<[u32; 5], (Result<VecDeque<[u64; 5]>, BTreeMap<u64, [u64; 4]>>, [u64; 3])>);
    nx!(btree_map::IntoIter<[u32; 5], (Result<VecDeque<[u64; 5]>, BTreeMap<u64, [u64; 4]>>, [u64; 3])>, ([u32; 5], (Result<VecDeque<[u64; 5]>, BTreeMap<u64, [u64; 4]>>, [u64; 3])));
    nb!(btree_map::IntoIter<[u32; 5], (Result<VecDeque<[u64; 5]>, BTreeMap<u64, [u64; 4]>>, [u64; 3])>, ([u32; 5], (Result<VecDeque<[u64; 5]>, BTreeMap<u64, [u64; 4]>>, [u64; 3])));
    dp!(BTreeMap<u64, [u64; 4]>);
    nx!(btree_map::IntoIter<u64, [u64; 4]>, (u64, [u64; 4]));
    nb!(btree_map::IntoIter<u64, [u64; 4]>, (u64, [u64; 4]));
}
/// 0x247d7d0 (1065 B)
#[inline(never)] pub fn v11() {
    dp!(BTreeMap<[u32; 5], Result<VecDeque<[u64; 4]>, BTreeMap<u64, [u32; 5]>>>);
    nx!(btree_map::IntoIter<[u32; 5], Result<VecDeque<[u64; 4]>, BTreeMap<u64, [u32; 5]>>>, ([u32; 5], Result<VecDeque<[u64; 4]>, BTreeMap<u64, [u32; 5]>>));
    nb!(btree_map::IntoIter<[u32; 5], Result<VecDeque<[u64; 4]>, BTreeMap<u64, [u32; 5]>>>, ([u32; 5], Result<VecDeque<[u64; 4]>, BTreeMap<u64, [u32; 5]>>));
    dp!(BTreeMap<u64, [u32; 5]>);
    nx!(btree_map::IntoIter<u64, [u32; 5]>, (u64, [u32; 5]));
    nb!(btree_map::IntoIter<u64, [u32; 5]>, (u64, [u32; 5]));
}
/// 0x392ee30 (1069 B)
#[inline(never)] pub fn v12() {
    dp!(BTreeMap<u64, Result<VecDeque<[u64; 11]>, BTreeMap<[u64; 8], [u32; 5]>>>);
    nx!(btree_map::IntoIter<u64, Result<VecDeque<[u64; 11]>, BTreeMap<[u64; 8], [u32; 5]>>>, (u64, Result<VecDeque<[u64; 11]>, BTreeMap<[u64; 8], [u32; 5]>>));
    nb!(btree_map::IntoIter<u64, Result<VecDeque<[u64; 11]>, BTreeMap<[u64; 8], [u32; 5]>>>, (u64, Result<VecDeque<[u64; 11]>, BTreeMap<[u64; 8], [u32; 5]>>));
    dp!(BTreeMap<[u64; 8], [u32; 5]>);
    nx!(btree_map::IntoIter<[u64; 8], [u32; 5]>, ([u64; 8], [u32; 5]));
    nb!(btree_map::IntoIter<[u64; 8], [u32; 5]>, ([u64; 8], [u32; 5]));
}
/// 0x3935a50 (1065 B)
#[inline(never)] pub fn v13() {
    dp!(BTreeMap<[u32; 5], (Result<VecDeque<[u64; 6]>, BTreeMap<u64, [u32; 9]>>, u64)>);
    nx!(btree_map::IntoIter<[u32; 5], (Result<VecDeque<[u64; 6]>, BTreeMap<u64, [u32; 9]>>, u64)>, ([u32; 5], (Result<VecDeque<[u64; 6]>, BTreeMap<u64, [u32; 9]>>, u64)));
    nb!(btree_map::IntoIter<[u32; 5], (Result<VecDeque<[u64; 6]>, BTreeMap<u64, [u32; 9]>>, u64)>, ([u32; 5], (Result<VecDeque<[u64; 6]>, BTreeMap<u64, [u32; 9]>>, u64)));
    dp!(BTreeMap<u64, [u32; 9]>);
    nx!(btree_map::IntoIter<u64, [u32; 9]>, (u64, [u32; 9]));
    nb!(btree_map::IntoIter<u64, [u32; 9]>, (u64, [u32; 9]));
}
/// 0x39362c0 (1065 B)
#[inline(never)] pub fn v14() {
    dp!(BTreeMap<[u32; 5], Result<VecDeque<[u64; 6]>, BTreeMap<u64, [u32; 9]>>>);
    nx!(btree_map::IntoIter<[u32; 5], Result<VecDeque<[u64; 6]>, BTreeMap<u64, [u32; 9]>>>, ([u32; 5], Result<VecDeque<[u64; 6]>, BTreeMap<u64, [u32; 9]>>));
    nb!(btree_map::IntoIter<[u32; 5], Result<VecDeque<[u64; 6]>, BTreeMap<u64, [u32; 9]>>>, ([u32; 5], Result<VecDeque<[u64; 6]>, BTreeMap<u64, [u32; 9]>>));
    dp!(BTreeMap<u64, [u32; 9]>);
    nx!(btree_map::IntoIter<u64, [u32; 9]>, (u64, [u32; 9]));
    nb!(btree_map::IntoIter<u64, [u32; 9]>, (u64, [u32; 9]));
}
/// 0x39371d0 (1065 B)
#[inline(never)] pub fn v15() {
    dp!(BTreeMap<[u64; 2], (Result<VecDeque<[u64; 6]>, BTreeMap<u64, [u32; 9]>>, [u64; 3])>);
    nx!(btree_map::IntoIter<[u64; 2], (Result<VecDeque<[u64; 6]>, BTreeMap<u64, [u32; 9]>>, [u64; 3])>, ([u64; 2], (Result<VecDeque<[u64; 6]>, BTreeMap<u64, [u32; 9]>>, [u64; 3])));
    nb!(btree_map::IntoIter<[u64; 2], (Result<VecDeque<[u64; 6]>, BTreeMap<u64, [u32; 9]>>, [u64; 3])>, ([u64; 2], (Result<VecDeque<[u64; 6]>, BTreeMap<u64, [u32; 9]>>, [u64; 3])));
    dp!(BTreeMap<u64, [u32; 9]>);
    nx!(btree_map::IntoIter<u64, [u32; 9]>, (u64, [u32; 9]));
    nb!(btree_map::IntoIter<u64, [u32; 9]>, (u64, [u32; 9]));
}
/// 0x524f190 (1065 B)
#[inline(never)] pub fn v16() {
    dp!(BTreeMap<u64, (Result<VecDeque<[u64; 4]>, BTreeMap<u64, [u64; 3]>>, [u64; 2])>);
    nx!(btree_map::IntoIter<u64, (Result<VecDeque<[u64; 4]>, BTreeMap<u64, [u64; 3]>>, [u64; 2])>, (u64, (Result<VecDeque<[u64; 4]>, BTreeMap<u64, [u64; 3]>>, [u64; 2])));
    nb!(btree_map::IntoIter<u64, (Result<VecDeque<[u64; 4]>, BTreeMap<u64, [u64; 3]>>, [u64; 2])>, (u64, (Result<VecDeque<[u64; 4]>, BTreeMap<u64, [u64; 3]>>, [u64; 2])));
    dp!(BTreeMap<u64, [u64; 3]>);
    nx!(btree_map::IntoIter<u64, [u64; 3]>, (u64, [u64; 3]));
    nb!(btree_map::IntoIter<u64, [u64; 3]>, (u64, [u64; 3]));
}
/// 0x2470130 K=[i32; 5]
#[inline(never)] pub fn v17() {
    dp!(BTreeMap<[i32; 5], Result<VecDeque<[u64; 14]>, BTreeMap<u64, [u64; 13]>>>);
    nx!(btree_map::IntoIter<[i32; 5], Result<VecDeque<[u64; 14]>, BTreeMap<u64, [u64; 13]>>>, ([i32; 5], Result<VecDeque<[u64; 14]>, BTreeMap<u64, [u64; 13]>>));
    nb!(btree_map::IntoIter<[i32; 5], Result<VecDeque<[u64; 14]>, BTreeMap<u64, [u64; 13]>>>, ([i32; 5], Result<VecDeque<[u64; 14]>, BTreeMap<u64, [u64; 13]>>));
    dp!(BTreeMap<u64, [u64; 13]>);
    nx!(btree_map::IntoIter<u64, [u64; 13]>, (u64, [u64; 13]));
    nb!(btree_map::IntoIter<u64, [u64; 13]>, (u64, [u64; 13]));
}
/// 0x24762d0 K=[i32; 5]
#[inline(never)] pub fn v18() {
    dp!(BTreeMap<[i32; 5], (Result<VecDeque<[u64; 12]>, BTreeMap<u64, [u32; 21]>>, [u64; 24])>);
    nx!(btree_map::IntoIter<[i32; 5], (Result<VecDeque<[u64; 12]>, BTreeMap<u64, [u32; 21]>>, [u64; 24])>, ([i32; 5], (Result<VecDeque<[u64; 12]>, BTreeMap<u64, [u32; 21]>>, [u64; 24])));
    nb!(btree_map::IntoIter<[i32; 5], (Result<VecDeque<[u64; 12]>, BTreeMap<u64, [u32; 21]>>, [u64; 24])>, ([i32; 5], (Result<VecDeque<[u64; 12]>, BTreeMap<u64, [u32; 21]>>, [u64; 24])));
    dp!(BTreeMap<u64, [u32; 21]>);
    nx!(btree_map::IntoIter<u64, [u32; 21]>, (u64, [u32; 21]));
    nb!(btree_map::IntoIter<u64, [u32; 21]>, (u64, [u32; 21]));
}
/// 0x247a9b0 K=[i32; 5]
#[inline(never)] pub fn v19() {
    dp!(BTreeMap<[i32; 5], Result<VecDeque<[u64; 2]>, BTreeMap<u64, u64>>>);
    nx!(btree_map::IntoIter<[i32; 5], Result<VecDeque<[u64; 2]>, BTreeMap<u64, u64>>>, ([i32; 5], Result<VecDeque<[u64; 2]>, BTreeMap<u64, u64>>));
    nb!(btree_map::IntoIter<[i32; 5], Result<VecDeque<[u64; 2]>, BTreeMap<u64, u64>>>, ([i32; 5], Result<VecDeque<[u64; 2]>, BTreeMap<u64, u64>>));
    dp!(BTreeMap<u64, u64>);
    nx!(btree_map::IntoIter<u64, u64>, (u64, u64));
    nb!(btree_map::IntoIter<u64, u64>, (u64, u64));
}
/// 0x247b480 K=[i32; 5]
#[inline(never)] pub fn v20() {
    dp!(BTreeMap<[i32; 5], Result<VecDeque<[u64; 12]>, BTreeMap<u64, [u64; 11]>>>);
    nx!(btree_map::IntoIter<[i32; 5], Result<VecDeque<[u64; 12]>, BTreeMap<u64, [u64; 11]>>>, ([i32; 5], Result<VecDeque<[u64; 12]>, BTreeMap<u64, [u64; 11]>>));
    nb!(btree_map::IntoIter<[i32; 5], Result<VecDeque<[u64; 12]>, BTreeMap<u64, [u64; 11]>>>, ([i32; 5], Result<VecDeque<[u64; 12]>, BTreeMap<u64, [u64; 11]>>));
    dp!(BTreeMap<u64, [u64; 11]>);
    nx!(btree_map::IntoIter<u64, [u64; 11]>, (u64, [u64; 11]));
    nb!(btree_map::IntoIter<u64, [u64; 11]>, (u64, [u64; 11]));
}
/// 0x392ee30 K=i64
#[inline(never)] pub fn v21() {
    dp!(BTreeMap<i64, Result<VecDeque<[u64; 11]>, BTreeMap<[u64; 8], [u32; 5]>>>);
    nx!(btree_map::IntoIter<i64, Result<VecDeque<[u64; 11]>, BTreeMap<[u64; 8], [u32; 5]>>>, (i64, Result<VecDeque<[u64; 11]>, BTreeMap<[u64; 8], [u32; 5]>>));
    nb!(btree_map::IntoIter<i64, Result<VecDeque<[u64; 11]>, BTreeMap<[u64; 8], [u32; 5]>>>, (i64, Result<VecDeque<[u64; 11]>, BTreeMap<[u64; 8], [u32; 5]>>));
    dp!(BTreeMap<[u64; 8], [u32; 5]>);
    nx!(btree_map::IntoIter<[u64; 8], [u32; 5]>, ([u64; 8], [u32; 5]));
    nb!(btree_map::IntoIter<[u64; 8], [u32; 5]>, ([u64; 8], [u32; 5]));
}
/// 0x524f190 K=i64
#[inline(never)] pub fn v22() {
    dp!(BTreeMap<i64, (Result<VecDeque<[u64; 4]>, BTreeMap<u64, [u64; 3]>>, [u64; 2])>);
    nx!(btree_map::IntoIter<i64, (Result<VecDeque<[u64; 4]>, BTreeMap<u64, [u64; 3]>>, [u64; 2])>, (i64, (Result<VecDeque<[u64; 4]>, BTreeMap<u64, [u64; 3]>>, [u64; 2])));
    nb!(btree_map::IntoIter<i64, (Result<VecDeque<[u64; 4]>, BTreeMap<u64, [u64; 3]>>, [u64; 2])>, (i64, (Result<VecDeque<[u64; 4]>, BTreeMap<u64, [u64; 3]>>, [u64; 2])));
    dp!(BTreeMap<u64, [u64; 3]>);
    nx!(btree_map::IntoIter<u64, [u64; 3]>, (u64, [u64; 3]));
    nb!(btree_map::IntoIter<u64, [u64; 3]>, (u64, [u64; 3]));
}
/// 0x2472e20 K=i64
#[inline(never)] pub fn v23() {
    dp!(BTreeMap<i64, (Result<VecDeque<[u64; 4]>, BTreeMap<u64, [u32; 3]>>, [u64; 3])>);
    nx!(btree_map::IntoIter<i64, (Result<VecDeque<[u64; 4]>, BTreeMap<u64, [u32; 3]>>, [u64; 3])>, (i64, (Result<VecDeque<[u64; 4]>, BTreeMap<u64, [u32; 3]>>, [u64; 3])));
    nb!(btree_map::IntoIter<i64, (Result<VecDeque<[u64; 4]>, BTreeMap<u64, [u32; 3]>>, [u64; 3])>, (i64, (Result<VecDeque<[u64; 4]>, BTreeMap<u64, [u32; 3]>>, [u64; 3])));
    dp!(BTreeMap<u64, [u32; 3]>);
    nx!(btree_map::IntoIter<u64, [u32; 3]>, (u64, [u32; 3]));
    nb!(btree_map::IntoIter<u64, [u32; 3]>, (u64, [u32; 3]));
}
/// 0x2437110 K=[u64; 4]
#[inline(never)] pub fn v24() {
    dp!(BTreeMap<[u64; 4], (Result<VecDeque<u8>, BTreeMap<u64, [u32; 5]>>, [u64; 5])>);
    nx!(btree_map::IntoIter<[u64; 4], (Result<VecDeque<u8>, BTreeMap<u64, [u32; 5]>>, [u64; 5])>, ([u64; 4], (Result<VecDeque<u8>, BTreeMap<u64, [u32; 5]>>, [u64; 5])));
    nb!(btree_map::IntoIter<[u64; 4], (Result<VecDeque<u8>, BTreeMap<u64, [u32; 5]>>, [u64; 5])>, ([u64; 4], (Result<VecDeque<u8>, BTreeMap<u64, [u32; 5]>>, [u64; 5])));
    dp!(BTreeMap<u64, [u32; 5]>);
    nx!(btree_map::IntoIter<u64, [u32; 5]>, (u64, [u32; 5]));
    nb!(btree_map::IntoIter<u64, [u32; 5]>, (u64, [u32; 5]));
}
/// 0x2437110 K=[i64; 4]
#[inline(never)] pub fn v25() {
    dp!(BTreeMap<[i64; 4], (Result<VecDeque<u8>, BTreeMap<u64, [u32; 5]>>, [u64; 5])>);
    nx!(btree_map::IntoIter<[i64; 4], (Result<VecDeque<u8>, BTreeMap<u64, [u32; 5]>>, [u64; 5])>, ([i64; 4], (Result<VecDeque<u8>, BTreeMap<u64, [u32; 5]>>, [u64; 5])));
    nb!(btree_map::IntoIter<[i64; 4], (Result<VecDeque<u8>, BTreeMap<u64, [u32; 5]>>, [u64; 5])>, ([i64; 4], (Result<VecDeque<u8>, BTreeMap<u64, [u32; 5]>>, [u64; 5])));
    dp!(BTreeMap<u64, [u32; 5]>);
    nx!(btree_map::IntoIter<u64, [u32; 5]>, (u64, [u32; 5]));
    nb!(btree_map::IntoIter<u64, [u32; 5]>, (u64, [u32; 5]));
}
/// 0x247ba30 (1069 B)
#[inline(never)] pub fn v26() {
    dp!(BTreeMap<[u32; 5], (Result<BTreeMap<u64, [u64; 4]>, VecDeque<[u64; 5]>>, [u64; 3])>);
    nx!(btree_map::IntoIter<[u32; 5], (Result<BTreeMap<u64, [u64; 4]>, VecDeque<[u64; 5]>>, [u64; 3])>, ([u32; 5], (Result<BTreeMap<u64, [u64; 4]>, VecDeque<[u64; 5]>>, [u64; 3])));
    nb!(btree_map::IntoIter<[u32; 5], (Result<BTreeMap<u64, [u64; 4]>, VecDeque<[u64; 5]>>, [u64; 3])>, ([u32; 5], (Result<BTreeMap<u64, [u64; 4]>, VecDeque<[u64; 5]>>, [u64; 3])));
    dp!(BTreeMap<u64, [u64; 4]>);
    nx!(btree_map::IntoIter<u64, [u64; 4]>, (u64, [u64; 4]));
    nb!(btree_map::IntoIter<u64, [u64; 4]>, (u64, [u64; 4]));
}
#[inline(never)] pub fn x0() {
    dp!(BTreeMap<u8, BTreeSet<[u8; 20]>>);
    nx!(btree_map::IntoIter<u8, BTreeSet<[u8; 20]>>, (u8, BTreeSet<[u8; 20]>));
    nb!(btree_map::IntoIter<u8, BTreeSet<[u8; 20]>>, (u8, BTreeSet<[u8; 20]>));
    dp!(BTreeSet<[u8; 20]>);
    nx!(btree_set::IntoIter<[u8; 20]>, [u8; 20]);
    nb!(btree_set::IntoIter<[u8; 20]>, [u8; 20]);
}
#[inline(never)] pub fn x1() {
    black_box(<BTreeMap<u8, BTreeSet<[u8; 20]>> as Clone>::clone as fn(&BTreeMap<u8, BTreeSet<[u8; 20]>>) -> BTreeMap<u8, BTreeSet<[u8; 20]>>);
}
#[inline(never)] pub fn x2() {
    dp!(BTreeMap<u8, BTreeSet<((([u8; 20],),),)>>);
    nx!(btree_map::IntoIter<u8, BTreeSet<((([u8; 20],),),)>>, (u8, BTreeSet<((([u8; 20],),),)>));
    nb!(btree_map::IntoIter<u8, BTreeSet<((([u8; 20],),),)>>, (u8, BTreeSet<((([u8; 20],),),)>));
    black_box(<BTreeMap<u8, BTreeSet<((([u8; 20],),),)>> as Clone>::clone as fn(&BTreeMap<u8, BTreeSet<((([u8; 20],),),)>>) -> BTreeMap<u8, BTreeSet<((([u8; 20],),),)>>);
}
pub fn run_all(_n: usize) -> usize {
    x0(); x1(); x2(); v0(); v1(); v2(); v3(); v4(); v5(); v6(); v7(); v8(); v9(); v10(); v11(); v12(); v13(); v14(); v15(); v16(); v17(); v18(); v19(); v20(); v21(); v22(); v23(); v24(); v25(); v26(); 0 }
