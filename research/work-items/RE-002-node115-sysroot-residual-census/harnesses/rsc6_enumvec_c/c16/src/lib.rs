#![forbid(unsafe_code)]
#![allow(dead_code)]
//! vector-or-set/map glue in the registered IntoIter-drop context plus a VecDeque drop; codegen-units 16.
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
/// vector-or-set of Ea at +0.
#[inline(never)]
pub fn f_ea_s() {
    dp!(btree_set::IntoIter<Ea>);
    nx!(btree_set::IntoIter<Ea>, Ea);
    nb!(btree_set::IntoIter<Ea>, Ea);
    dp!(BTreeMap<u64, [u32; 3]>);
    nx!(btree_map::IntoIter<u64, [u32; 3]>, (u64, [u32; 3]));
    nb!(btree_map::IntoIter<u64, [u32; 3]>, (u64, [u32; 3]));
    dp!(VecDeque<Ea>);
    dq!((Result<VecDeque<Ea>, BTreeSet<Ea>>, u64));
}
/// vector-or-map of Ea at +0.
#[inline(never)]
pub fn f_ea_m() {
    dp!(btree_map::IntoIter<(), Ea>);
    nx!(btree_map::IntoIter<(), Ea>, ((), Ea));
    nb!(btree_map::IntoIter<(), Ea>, ((), Ea));
    dp!(BTreeMap<u64, [u32; 3]>);
    nx!(btree_map::IntoIter<u64, [u32; 3]>, (u64, [u32; 3]));
    nb!(btree_map::IntoIter<u64, [u32; 3]>, (u64, [u32; 3]));
    dp!(VecDeque<((), Ea)>);
    dq!((Result<VecDeque<((), Ea)>, BTreeMap<(), Ea>>, u64));
}
/// vector-or-set of Eb at +8.
#[inline(never)]
pub fn f_eb_s() {
    dp!(btree_set::IntoIter<Eb>);
    nx!(btree_set::IntoIter<Eb>, Eb);
    nb!(btree_set::IntoIter<Eb>, Eb);
    dp!(BTreeMap<[u64; 4], [u64; 9]>);
    nx!(btree_map::IntoIter<[u64; 4], [u64; 9]>, ([u64; 4], [u64; 9]));
    nb!(btree_map::IntoIter<[u64; 4], [u64; 9]>, ([u64; 4], [u64; 9]));
    dp!(BTreeMap<[u64; 9], ()>);
    nx!(btree_map::IntoIter<[u64; 9], ()>, ([u64; 9], ()));
    nb!(btree_map::IntoIter<[u64; 9], ()>, ([u64; 9], ()));
    dp!(VecDeque<Eb>);
    dq!((u64, (Result<VecDeque<Eb>, BTreeSet<Eb>>, u64)));
}
/// vector-or-map of Eb at +8.
#[inline(never)]
pub fn f_eb_m() {
    dp!(btree_map::IntoIter<(), Eb>);
    nx!(btree_map::IntoIter<(), Eb>, ((), Eb));
    nb!(btree_map::IntoIter<(), Eb>, ((), Eb));
    dp!(BTreeMap<[u64; 4], [u64; 9]>);
    nx!(btree_map::IntoIter<[u64; 4], [u64; 9]>, ([u64; 4], [u64; 9]));
    nb!(btree_map::IntoIter<[u64; 4], [u64; 9]>, ([u64; 4], [u64; 9]));
    dp!(BTreeMap<[u64; 9], ()>);
    nx!(btree_map::IntoIter<[u64; 9], ()>, ([u64; 9], ()));
    nb!(btree_map::IntoIter<[u64; 9], ()>, ([u64; 9], ()));
    dp!(VecDeque<((), Eb)>);
    dq!((u64, (Result<VecDeque<((), Eb)>, BTreeMap<(), Eb>>, u64)));
}
/// vector-or-set of Ec at +8.
#[inline(never)]
pub fn f_ec_s() {
    dp!(btree_set::IntoIter<Ec>);
    nx!(btree_set::IntoIter<Ec>, Ec);
    nb!(btree_set::IntoIter<Ec>, Ec);
    dp!(BTreeMap<[u64; 4], ()>);
    nx!(btree_map::IntoIter<[u64; 4], ()>, ([u64; 4], ()));
    nb!(btree_map::IntoIter<[u64; 4], ()>, ([u64; 4], ()));
    dp!(BTreeMap<(), ()>);
    nx!(btree_map::IntoIter<(), ()>, ((), ()));
    nb!(btree_map::IntoIter<(), ()>, ((), ()));
    dp!(VecDeque<Ec>);
    dq!((u64, (Result<VecDeque<Ec>, BTreeSet<Ec>>, u64)));
}
/// vector-or-map of Ec at +8.
#[inline(never)]
pub fn f_ec_m() {
    dp!(btree_map::IntoIter<(), Ec>);
    nx!(btree_map::IntoIter<(), Ec>, ((), Ec));
    nb!(btree_map::IntoIter<(), Ec>, ((), Ec));
    dp!(BTreeMap<[u64; 4], ()>);
    nx!(btree_map::IntoIter<[u64; 4], ()>, ([u64; 4], ()));
    nb!(btree_map::IntoIter<[u64; 4], ()>, ([u64; 4], ()));
    dp!(BTreeMap<(), ()>);
    nx!(btree_map::IntoIter<(), ()>, ((), ()));
    nb!(btree_map::IntoIter<(), ()>, ((), ()));
    dp!(VecDeque<((), Ec)>);
    dq!((u64, (Result<VecDeque<((), Ec)>, BTreeMap<(), Ec>>, u64)));
}

pub fn run_all(n: usize) -> usize {
    f_ea_s();
    f_ea_m();
    f_eb_s();
    f_eb_m();
    f_ec_s();
    f_ec_m();
    black_box(n)
}
