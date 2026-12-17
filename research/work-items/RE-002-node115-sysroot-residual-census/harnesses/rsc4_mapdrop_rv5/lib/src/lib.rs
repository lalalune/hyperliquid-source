#![forbid(unsafe_code)]
#![allow(dead_code)]
use std::collections::{btree_map, BTreeMap, VecDeque};
use std::hint::black_box;
macro_rules! dp { ($($t:ty),*) => { $( black_box(core::ptr::drop_in_place::<$t> as unsafe fn(*mut $t)); )* }; }
macro_rules! nx { ($t:ty, $i:ty) => { black_box(<$t as Iterator>::next as fn(&mut $t) -> Option<$i>); }; }
macro_rules! nb { ($t:ty, $i:ty) => { black_box(<$t as DoubleEndedIterator>::next_back as fn(&mut $t) -> Option<$i>); }; }
// mapdrop reviewer probe: 0x1541d50 / 0x15429c0 nested-map drops under another codegen-units.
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
pub fn run_all(_n: usize) -> usize { v0(); v1(); 0 }
