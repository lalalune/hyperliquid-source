#![forbid(unsafe_code)]
#![allow(dead_code)]
//! from_iter over [u8;20] -> vector-or-map with extra parts [['fi'], ['dm'], ['nx'], ['di'], ['dv'], ['rm']]; cgu 6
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
#[inline(never)]
pub fn g0() {
    black_box(<BTreeMap<[u8; 20], Result<VecDeque<((([u8; 20],),), [u64; 9])>, BTreeMap<(([u8; 20],),), [u64; 9]>>> as FromIterator<([u8; 20], Result<VecDeque<((([u8; 20],),), [u64; 9])>, BTreeMap<(([u8; 20],),), [u64; 9]>>)>>::from_iter::<Vec<([u8; 20], Result<VecDeque<((([u8; 20],),), [u64; 9])>, BTreeMap<(([u8; 20],),), [u64; 9]>>)>> as fn(Vec<([u8; 20], Result<VecDeque<((([u8; 20],),), [u64; 9])>, BTreeMap<(([u8; 20],),), [u64; 9]>>)>) -> BTreeMap<[u8; 20], Result<VecDeque<((([u8; 20],),), [u64; 9])>, BTreeMap<(([u8; 20],),), [u64; 9]>>>);
}
#[inline(never)]
pub fn g1() {
    dp!(BTreeMap<(([u8; 20],),), [u64; 9]>);
}
#[inline(never)]
pub fn g2() {
    nx!(btree_map::IntoIter<(([u8; 20],),), [u64; 9]>, ((([u8; 20],),), [u64; 9]));
}
#[inline(never)]
pub fn g3() {
    dp!(btree_map::IntoIter<(([u8; 20],),), [u64; 9]>);
}
#[inline(never)]
pub fn g4() {
    dp!(Result<VecDeque<((([u8; 20],),), [u64; 9])>, BTreeMap<(([u8; 20],),), [u64; 9]>>);
}
#[inline(never)]
pub fn g5() {
    black_box(BTreeMap::<[u8; 20], Result<VecDeque<((([u8; 20],),), [u64; 9])>, BTreeMap<(([u8; 20],),), [u64; 9]>>>::remove::<[u8; 20]> as fn(&mut BTreeMap<[u8; 20], Result<VecDeque<((([u8; 20],),), [u64; 9])>, BTreeMap<(([u8; 20],),), [u64; 9]>>>, &[u8; 20]) -> Option<Result<VecDeque<((([u8; 20],),), [u64; 9])>, BTreeMap<(([u8; 20],),), [u64; 9]>>>);
}

pub fn run_all(n: usize) -> usize {
    g0();
    g1();
    g2();
    g3();
    g4();
    g5();
    black_box(n)
}
