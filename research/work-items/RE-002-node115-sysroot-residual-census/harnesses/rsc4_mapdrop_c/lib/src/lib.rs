#![forbid(unsafe_code)]
#![allow(dead_code)]
//! mapdrop round 4 (c): BTreeMap<K, (Result<BTreeMap<K2, V2>, VecDeque<E>>, [u64; 3])> drops
//! (Ok = map variant, VecDeque in the capacity niche) with the IntoIter/inner-map fn-pointer
//! context recipe of rsc4_mapdrop_a; codegen-units = 2.
use std::collections::{btree_map, BTreeMap, VecDeque};
use std::hint::black_box;
macro_rules! dp { ($($t:ty),*) => { $( black_box(core::ptr::drop_in_place::<$t> as unsafe fn(*mut $t)); )* }; }
macro_rules! nx { ($t:ty, $i:ty) => { black_box(<$t as Iterator>::next as fn(&mut $t) -> Option<$i>); }; }
macro_rules! nb { ($t:ty, $i:ty) => { black_box(<$t as DoubleEndedIterator>::next_back as fn(&mut $t) -> Option<$i>); }; }
/// 0x2433fc0 (1014 B)
#[inline(never)] pub fn v0() {
    dp!(btree_map::IntoIter<u64, (Result<BTreeMap<u64, [u32; 3]>, VecDeque<[u64; 4]>>, [u64; 3])>);
    nx!(btree_map::IntoIter<u64, (Result<BTreeMap<u64, [u32; 3]>, VecDeque<[u64; 4]>>, [u64; 3])>, (u64, (Result<BTreeMap<u64, [u32; 3]>, VecDeque<[u64; 4]>>, [u64; 3])));
    nb!(btree_map::IntoIter<u64, (Result<BTreeMap<u64, [u32; 3]>, VecDeque<[u64; 4]>>, [u64; 3])>, (u64, (Result<BTreeMap<u64, [u32; 3]>, VecDeque<[u64; 4]>>, [u64; 3])));
    dp!(BTreeMap<u64, [u32; 3]>);
    nx!(btree_map::IntoIter<u64, [u32; 3]>, (u64, [u32; 3]));
    nb!(btree_map::IntoIter<u64, [u32; 3]>, (u64, [u32; 3]));
}
/// 0x2437110 (1277 B)
#[inline(never)] pub fn v1() {
    dp!(BTreeMap<[u64; 4], (Result<BTreeMap<u64, [u32; 5]>, VecDeque<u8>>, [u64; 5])>);
    nx!(btree_map::IntoIter<[u64; 4], (Result<BTreeMap<u64, [u32; 5]>, VecDeque<u8>>, [u64; 5])>, ([u64; 4], (Result<BTreeMap<u64, [u32; 5]>, VecDeque<u8>>, [u64; 5])));
    nb!(btree_map::IntoIter<[u64; 4], (Result<BTreeMap<u64, [u32; 5]>, VecDeque<u8>>, [u64; 5])>, ([u64; 4], (Result<BTreeMap<u64, [u32; 5]>, VecDeque<u8>>, [u64; 5])));
    dp!(BTreeMap<u64, [u32; 5]>);
    nx!(btree_map::IntoIter<u64, [u32; 5]>, (u64, [u32; 5]));
    nb!(btree_map::IntoIter<u64, [u32; 5]>, (u64, [u32; 5]));
}
/// 0x247ba30 (1069 B)
#[inline(never)] pub fn v2() {
    dp!(BTreeMap<[u32; 5], (Result<BTreeMap<u64, [u64; 4]>, VecDeque<[u64; 5]>>, [u64; 3])>);
    nx!(btree_map::IntoIter<[u32; 5], (Result<BTreeMap<u64, [u64; 4]>, VecDeque<[u64; 5]>>, [u64; 3])>, ([u32; 5], (Result<BTreeMap<u64, [u64; 4]>, VecDeque<[u64; 5]>>, [u64; 3])));
    nb!(btree_map::IntoIter<[u32; 5], (Result<BTreeMap<u64, [u64; 4]>, VecDeque<[u64; 5]>>, [u64; 3])>, ([u32; 5], (Result<BTreeMap<u64, [u64; 4]>, VecDeque<[u64; 5]>>, [u64; 3])));
    dp!(BTreeMap<u64, [u64; 4]>);
    nx!(btree_map::IntoIter<u64, [u64; 4]>, (u64, [u64; 4]));
    nb!(btree_map::IntoIter<u64, [u64; 4]>, (u64, [u64; 4]));
}
/// 0x247f4a0 (985 B)
#[inline(never)] pub fn v3() {
    dp!(btree_map::IntoIter<[u32; 5], Result<BTreeMap<u64, [u64; 11]>, VecDeque<[u64; 12]>>>);
    nx!(btree_map::IntoIter<[u32; 5], Result<BTreeMap<u64, [u64; 11]>, VecDeque<[u64; 12]>>>, ([u32; 5], Result<BTreeMap<u64, [u64; 11]>, VecDeque<[u64; 12]>>));
    nb!(btree_map::IntoIter<[u32; 5], Result<BTreeMap<u64, [u64; 11]>, VecDeque<[u64; 12]>>>, ([u32; 5], Result<BTreeMap<u64, [u64; 11]>, VecDeque<[u64; 12]>>));
    dp!(BTreeMap<u64, [u64; 11]>);
    nx!(btree_map::IntoIter<u64, [u64; 11]>, (u64, [u64; 11]));
    nb!(btree_map::IntoIter<u64, [u64; 11]>, (u64, [u64; 11]));
}
/// 0x247f960 (985 B)
#[inline(never)] pub fn v4() {
    dp!(btree_map::IntoIter<[u32; 5], Result<BTreeMap<u64, [u64; 13]>, VecDeque<[u64; 14]>>>);
    nx!(btree_map::IntoIter<[u32; 5], Result<BTreeMap<u64, [u64; 13]>, VecDeque<[u64; 14]>>>, ([u32; 5], Result<BTreeMap<u64, [u64; 13]>, VecDeque<[u64; 14]>>));
    nb!(btree_map::IntoIter<[u32; 5], Result<BTreeMap<u64, [u64; 13]>, VecDeque<[u64; 14]>>>, ([u32; 5], Result<BTreeMap<u64, [u64; 13]>, VecDeque<[u64; 14]>>));
    dp!(BTreeMap<u64, [u64; 13]>);
    nx!(btree_map::IntoIter<u64, [u64; 13]>, (u64, [u64; 13]));
    nb!(btree_map::IntoIter<u64, [u64; 13]>, (u64, [u64; 13]));
}
/// 0x2480500 (985 B)
#[inline(never)] pub fn v5() {
    dp!(btree_map::IntoIter<[u32; 5], (Result<BTreeMap<u64, [u32; 21]>, VecDeque<[u64; 12]>>, [u64; 24])>);
    nx!(btree_map::IntoIter<[u32; 5], (Result<BTreeMap<u64, [u32; 21]>, VecDeque<[u64; 12]>>, [u64; 24])>, ([u32; 5], (Result<BTreeMap<u64, [u32; 21]>, VecDeque<[u64; 12]>>, [u64; 24])));
    nb!(btree_map::IntoIter<[u32; 5], (Result<BTreeMap<u64, [u32; 21]>, VecDeque<[u64; 12]>>, [u64; 24])>, ([u32; 5], (Result<BTreeMap<u64, [u32; 21]>, VecDeque<[u64; 12]>>, [u64; 24])));
    dp!(BTreeMap<u64, [u32; 21]>);
    nx!(btree_map::IntoIter<u64, [u32; 21]>, (u64, [u32; 21]));
    nb!(btree_map::IntoIter<u64, [u32; 21]>, (u64, [u32; 21]));
}
/// 0x2480ed0 (1030 B)
#[inline(never)] pub fn v6() {
    dp!(btree_map::IntoIter<u64, (Result<BTreeMap<u64, [u64; 2]>, VecDeque<[u64; 3]>>, [u64; 12])>);
    nx!(btree_map::IntoIter<u64, (Result<BTreeMap<u64, [u64; 2]>, VecDeque<[u64; 3]>>, [u64; 12])>, (u64, (Result<BTreeMap<u64, [u64; 2]>, VecDeque<[u64; 3]>>, [u64; 12])));
    nb!(btree_map::IntoIter<u64, (Result<BTreeMap<u64, [u64; 2]>, VecDeque<[u64; 3]>>, [u64; 12])>, (u64, (Result<BTreeMap<u64, [u64; 2]>, VecDeque<[u64; 3]>>, [u64; 12])));
    dp!(BTreeMap<u64, [u64; 2]>);
    nx!(btree_map::IntoIter<u64, [u64; 2]>, (u64, [u64; 2]));
    nb!(btree_map::IntoIter<u64, [u64; 2]>, (u64, [u64; 2]));
}
/// 0x2484450 (985 B)
#[inline(never)] pub fn v7() {
    dp!(btree_map::IntoIter<[u32; 5], Result<BTreeMap<u64, u64>, VecDeque<[u64; 2]>>>);
    nx!(btree_map::IntoIter<[u32; 5], Result<BTreeMap<u64, u64>, VecDeque<[u64; 2]>>>, ([u32; 5], Result<BTreeMap<u64, u64>, VecDeque<[u64; 2]>>));
    nb!(btree_map::IntoIter<[u32; 5], Result<BTreeMap<u64, u64>, VecDeque<[u64; 2]>>>, ([u32; 5], Result<BTreeMap<u64, u64>, VecDeque<[u64; 2]>>));
    dp!(BTreeMap<u64, u64>);
    nx!(btree_map::IntoIter<u64, u64>, (u64, u64));
    nb!(btree_map::IntoIter<u64, u64>, (u64, u64));
}
/// 0x3939e20 (989 B)
#[inline(never)] pub fn v8() {
    dp!(btree_map::IntoIter<u64, Result<BTreeMap<[u64; 8], [u32; 5]>, VecDeque<[u64; 11]>>>);
    nx!(btree_map::IntoIter<u64, Result<BTreeMap<[u64; 8], [u32; 5]>, VecDeque<[u64; 11]>>>, (u64, Result<BTreeMap<[u64; 8], [u32; 5]>, VecDeque<[u64; 11]>>));
    nb!(btree_map::IntoIter<u64, Result<BTreeMap<[u64; 8], [u32; 5]>, VecDeque<[u64; 11]>>>, (u64, Result<BTreeMap<[u64; 8], [u32; 5]>, VecDeque<[u64; 11]>>));
    dp!(BTreeMap<[u64; 8], [u32; 5]>);
    nx!(btree_map::IntoIter<[u64; 8], [u32; 5]>, ([u64; 8], [u32; 5]));
    nb!(btree_map::IntoIter<[u64; 8], [u32; 5]>, ([u64; 8], [u32; 5]));
}
/// 0x393dd50 (1005 B)
#[inline(never)] pub fn v9() {
    dp!(btree_map::IntoIter<u32, (Result<BTreeMap<u64, [u64; 4]>, VecDeque<[u64; 5]>>, [u64; 4])>);
    nx!(btree_map::IntoIter<u32, (Result<BTreeMap<u64, [u64; 4]>, VecDeque<[u64; 5]>>, [u64; 4])>, (u32, (Result<BTreeMap<u64, [u64; 4]>, VecDeque<[u64; 5]>>, [u64; 4])));
    nb!(btree_map::IntoIter<u32, (Result<BTreeMap<u64, [u64; 4]>, VecDeque<[u64; 5]>>, [u64; 4])>, (u32, (Result<BTreeMap<u64, [u64; 4]>, VecDeque<[u64; 5]>>, [u64; 4])));
    dp!(BTreeMap<u64, [u64; 4]>);
    nx!(btree_map::IntoIter<u64, [u64; 4]>, (u64, [u64; 4]));
    nb!(btree_map::IntoIter<u64, [u64; 4]>, (u64, [u64; 4]));
}
/// 0x52522c0 (985 B)
#[inline(never)] pub fn v10() {
    dp!(btree_map::IntoIter<u64, (Result<BTreeMap<u64, [u64; 3]>, VecDeque<[u64; 4]>>, [u64; 2])>);
    nx!(btree_map::IntoIter<u64, (Result<BTreeMap<u64, [u64; 3]>, VecDeque<[u64; 4]>>, [u64; 2])>, (u64, (Result<BTreeMap<u64, [u64; 3]>, VecDeque<[u64; 4]>>, [u64; 2])));
    nb!(btree_map::IntoIter<u64, (Result<BTreeMap<u64, [u64; 3]>, VecDeque<[u64; 4]>>, [u64; 2])>, (u64, (Result<BTreeMap<u64, [u64; 3]>, VecDeque<[u64; 4]>>, [u64; 2])));
    dp!(BTreeMap<u64, [u64; 3]>);
    nx!(btree_map::IntoIter<u64, [u64; 3]>, (u64, [u64; 3]));
    nb!(btree_map::IntoIter<u64, [u64; 3]>, (u64, [u64; 3]));
}
pub fn run_all(_n: usize) -> usize { v0(); v1(); v2(); v3(); v4(); v5(); v6(); v7(); v8(); v9(); v10(); 0 }

