#![forbid(unsafe_code)]
#![allow(dead_code)]
//! VecDeque<E96> insert with parts [['dq'], ['cx'], ['r2']]; cgu 16
use std::collections::{btree_map, btree_set, BTreeMap, BTreeSet, VecDeque};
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
/// Element pairs of vector-or-map values (layouts of the registered IntoIter drops 0x393eea0, 0x393a980, 0x3939710).
pub type Ea = (Result<VecDeque<[u32; 5]>, BTreeMap<u64, [u32; 3]>>, Result<VecDeque<[u32; 5]>, BTreeMap<u64, [u32; 3]>>);
pub type Eb = (Result<VecDeque<[u64; 13]>, BTreeMap<[u64; 4], [u64; 9]>>, Result<VecDeque<[u64; 9]>, BTreeMap<[u64; 9], ()>>);
pub type Ec = (Result<VecDeque<[u64; 4]>, BTreeMap<[u64; 4], ()>>, Result<VecDeque<()>, BTreeMap<(), ()>>);
pub type R1 = Result<VecDeque<([u8; 20], u64)>, BTreeMap<[u8; 20], u64>>;
pub type R2 = Result<VecDeque<(u64, u64)>, BTreeMap<u64, u64>>;
pub type M3 = BTreeSet<[u8; 20]>;
/// 96-byte element: u64 at 0, R1 at 8, R2 at 0x28, M3 at 0x48 (natural rustc 1.95 layout).
pub type E96 = (u64, (R1, R2, M3));
#[inline(never)]
pub fn g0() {
    dq!(E96);
}
#[inline(never)]
pub fn g1() {
    dp!(BTreeMap<[u8; 20], u64>);
    nx!(btree_map::IntoIter<[u8; 20], u64>, ([u8; 20], u64));
    dp!(BTreeMap<u64, u64>);
    nx!(btree_map::IntoIter<u64, u64>, (u64, u64));
    dp!(M3);
    nx!(btree_set::IntoIter<[u8; 20]>, [u8; 20]);
}
#[inline(never)]
pub fn g2() {
    dp!(R2);
}

pub fn run_all(n: usize) -> usize {
    g0();
    g1();
    g2();
    black_box(n)
}
