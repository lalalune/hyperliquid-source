//! nearhit round 6 (e), copy of rsc3_btdrops_f plus two element types whose drop glue #115 insert_mut landing
//! pads call: rsc5_enumglue_a's (u64, ([u64; 2], (Result<VecDeque<([u8; 20], [u64; 2])>, BTreeMap<..>>, BTreeMap<u64, [u8; 12]>)))
//! with its inner-map pins, and rsc5_dequemap_rv2's Eb with its IntoIter pins. Original description:
//! std-only VecDeque<T>::insert/insert_mut whose element T is a std tuple reproducing the drop glue that the
//! #115 landing pads call: Vec-or-BTreeMap capacity-niche enums behind a tagged-enum prefix (whose u64-wide tag
//! niche sorts it first), layouts solved from residual node #115 FDEs (btdrops package).
#![forbid(unsafe_code)]
#![allow(dead_code)]
use core::hint::black_box;
use std::collections::{btree_map, BTreeMap, BTreeSet, VecDeque};

pub type E40 = Result<(Vec<[u64; 5]>, u64), BTreeMap<u64, [u64; 4]>>;
pub type T80 = (Result<[u64; 2], u64>, E40, [u64; 3]);
pub type E32 = Result<(Vec<[u64; 4]>, u64), BTreeMap<u32, [u64; 3]>>;
pub type T104 = (Result<[u64; 3], u64>, E32, [u64; 5]);
pub type E20 = Result<(Vec<[u8; 20]>, u64), BTreeSet<[u8; 20]>>;
pub type T64 = (E20, E20);
pub type E40b = Result<BTreeMap<u64, [u64; 4]>, (Vec<[u64; 5]>, u64)>;
pub type T80b = (Result<[u64; 2], u64>, E40b, [u64; 3]);
pub type E32b = Result<BTreeMap<u32, [u64; 3]>, (Vec<[u64; 4]>, u64)>;
pub type T104b = (Result<[u64; 3], u64>, E32b, [u64; 5]);
pub type E20b = Result<BTreeSet<[u8; 20]>, (Vec<[u8; 20]>, u64)>;
pub type T64b = (E20b, E20b);

pub type RE = Result<VecDeque<(((([u8; 20],),),), [u64; 2])>, BTreeMap<((([u8; 20],),),), [u64; 2]>>;
pub type TE = (u64, ([u64; 2], (RE, BTreeMap<(((u64,),),), [u8; 12]>)));
pub type Vb = (Result<VecDeque<[u64; 13]>, BTreeMap<[u64; 4], [u64; 9]>>, Result<VecDeque<[u64; 9]>, BTreeMap<[u64; 9], ()>>);
pub type Rb = Result<VecDeque<([i64; 4], Vb)>, BTreeMap<[i64; 4], Vb>>;
pub type Eb = (Result<[u64; 3], u64>, [u64; 5], Rb);

macro_rules! dq {
    ($($t:ty),* $(,)?) => { $(
        black_box(VecDeque::<$t>::insert as fn(&mut VecDeque<$t>, usize, $t));
        black_box(VecDeque::<$t>::insert_mut as for<'a> fn(&'a mut VecDeque<$t>, usize, $t) -> &'a mut $t);
        black_box(core::ptr::drop_in_place::<$t> as unsafe fn(*mut $t));
    )* };
}
macro_rules! dp {
    ($($t:ty),* $(,)?) => { $( black_box(core::ptr::drop_in_place::<$t> as unsafe fn(*mut $t)); )* };
}

#[inline(never)]
pub fn push<T>(d: &mut VecDeque<T>, v: T) {
    d.push_back(v);
}

#[inline(never)]
pub fn glue() {
    dq!(T80, T104, T64, T80b, T104b, T64b);
    dq!(TE, Eb);
    black_box(<btree_map::IntoIter<(((u64,),),), [u8; 12]> as Iterator>::next as fn(&mut btree_map::IntoIter<(((u64,),),), [u8; 12]>) -> Option<((((u64,),),), [u8; 12])>);
    dp!(BTreeMap<((([u8; 20],),),), [u64; 2]>);
    dp!(VecDeque<([i64; 4], Vb)>, Rb, ([u64; 5], Rb), Vb, Vec<([i64; 4], Vb)>);
    dp!(btree_map::IntoIter<[i64; 4], Vb>);
    black_box(<btree_map::IntoIter<[i64; 4], Vb> as Iterator>::next as fn(&mut btree_map::IntoIter<[i64; 4], Vb>) -> Option<([i64; 4], Vb)>);
    black_box(<btree_map::IntoIter<[i64; 4], Vb> as DoubleEndedIterator>::next_back as fn(&mut btree_map::IntoIter<[i64; 4], Vb>) -> Option<([i64; 4], Vb)>);
    dp!(BTreeMap<[u64; 4], [u64; 9]>, BTreeMap<[u64; 9], ()>);
    black_box(<btree_map::IntoIter<[u64; 4], [u64; 9]> as Iterator>::next as fn(&mut btree_map::IntoIter<[u64; 4], [u64; 9]>) -> Option<([u64; 4], [u64; 9])>);
    black_box(<btree_map::IntoIter<[u64; 4], [u64; 9]> as DoubleEndedIterator>::next_back as fn(&mut btree_map::IntoIter<[u64; 4], [u64; 9]>) -> Option<([u64; 4], [u64; 9])>);
    black_box(<btree_map::IntoIter<[u64; 9], ()> as Iterator>::next as fn(&mut btree_map::IntoIter<[u64; 9], ()>) -> Option<([u64; 9], ())>);
    black_box(<btree_map::IntoIter<[u64; 9], ()> as DoubleEndedIterator>::next_back as fn(&mut btree_map::IntoIter<[u64; 9], ()>) -> Option<([u64; 9], ())>);
    dp!(btree_map::IntoIter<u64, [u64; 4]>, btree_map::IntoIter<u32, [u64; 3]>, btree_map::IntoIter<[u8; 20], ()>);
}

pub fn run_all(n: usize) -> usize {
    glue();
    let mut d: VecDeque<T64> = VecDeque::new();
    push(&mut d, (Ok((vec![[n as u8; 20]], 1)), Err(BTreeSet::new())));
    black_box(d).len()
}
