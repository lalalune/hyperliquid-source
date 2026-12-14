#![forbid(unsafe_code)]
#![allow(dead_code)]
//! vector-or-set glue contexts: insert_mut landing pads plus set/map IntoIter drop, next and next_back; codegen-units 8.
use std::collections::{btree_map, btree_set, BTreeMap, BTreeSet, VecDeque};
use std::hint::black_box;

/// 0x452fef0 element: pair of vector-or-set values (as registered 0x458c7f0 / 0x4533a60).
pub type Ra = Result<BTreeSet<[u8; 20]>, (Vec<[u8; 20]>, u64)>;
pub type Ea = (Ra, Ra);
/// Same layout as the registered IntoIter 0x393eea0 value.
pub type Ra2 = Result<VecDeque<[u32; 5]>, BTreeMap<u64, [u32; 3]>>;
pub type Ea2 = (Ra2, Ra2);
/// 0x4531830 element (registered Dropper 0x452ef20, set IntoIter 0x393a980).
pub type Eb = (Result<VecDeque<[u64; 13]>, BTreeMap<[u64; 4], [u64; 9]>>, Result<VecDeque<[u64; 9]>, BTreeMap<[u64; 9], ()>>);
/// 0x45303d0 element (registered Dropper 0x452dd80, IntoIter 0x3939710).
pub type Ec = (Result<VecDeque<[u64; 4]>, BTreeMap<[u64; 4], ()>>, Result<VecDeque<()>, BTreeMap<(), ()>>);
/// 40-byte values: vector-or-set at +0, u64 at +0x20.
pub type T40a = (Result<VecDeque<Ea>, BTreeSet<Ea>>, u64);
pub type T40a2 = (Result<VecDeque<((), Ea2)>, BTreeMap<(), Ea2>>, u64);
/// 48-byte values: u64 at +0, vector-or-set at +8.
pub type T48b = (u64, (Result<VecDeque<Eb>, BTreeSet<Eb>>, u64));
pub type T48b2 = (u64, (Result<VecDeque<((), Eb)>, BTreeMap<(), Eb>>, u64));
pub type T48c = (u64, (Result<VecDeque<Ec>, BTreeSet<Ec>>, u64));
pub type T48c2 = (u64, (Result<VecDeque<((), Ec)>, BTreeMap<(), Ec>>, u64));
/// 104-byte value: vector-or-map over ([i64; 4], Ec) at +0x20 (registered 0x4590880, 0x393b100).
pub type T104 = ([u64; 4], (Result<VecDeque<([i64; 4], Ec)>, BTreeMap<[i64; 4], Ec>>, [u64; 5]));
/// 112-byte value: u64 at +0, then three Vec<16 B>, a u64 and a Vec<String> (0x24aaf80, 0x57d7d20).
pub type S104 = (Vec<[u64; 2]>, Vec<[u64; 2]>, Vec<[u64; 2]>, u64, Vec<String>);
pub type U112 = (u64, S104);

#[inline(never)]
pub fn push<T>(d: &mut VecDeque<T>, v: T) {
    d.push_back(v);
}
macro_rules! dq { ($f:ident, $t:ty) => {
    #[inline(never)]
    pub fn $f(n: usize) -> usize {
        black_box(VecDeque::<$t>::insert as fn(&mut VecDeque<$t>, usize, $t));
        black_box(VecDeque::<$t>::insert_mut as for<'a> fn(&'a mut VecDeque<$t>, usize, $t) -> &'a mut $t);
        black_box(push::<$t> as fn(&mut VecDeque<$t>, $t));
        black_box(n)
    }
}; }
macro_rules! dp { ($($t:ty),*) => { $( black_box(core::ptr::drop_in_place::<$t> as unsafe fn(*mut $t)); )* }; }
macro_rules! nx { ($t:ty, $i:ty) => { black_box(<$t as Iterator>::next as fn(&mut $t) -> Option<$i>); }; }
macro_rules! nb { ($t:ty, $i:ty) => { black_box(<$t as DoubleEndedIterator>::next_back as fn(&mut $t) -> Option<$i>); }; }
dq!(qa, T40a);
#[inline(never)]
pub fn ma(n: usize) -> usize {
    dp!(btree_set::IntoIter<Ea>);
    nx!(btree_set::IntoIter<Ea>, Ea);
    nb!(btree_set::IntoIter<Ea>, Ea);
    black_box(n)
}
dq!(qa2, T40a2);
#[inline(never)]
pub fn ma2(n: usize) -> usize {
    dp!(btree_map::IntoIter<(), Ea2>);
    nx!(btree_map::IntoIter<(), Ea2>, ((), Ea2));
    nb!(btree_map::IntoIter<(), Ea2>, ((), Ea2));
    black_box(n)
}
dq!(qb, T48b);
#[inline(never)]
pub fn mb(n: usize) -> usize {
    dp!(btree_set::IntoIter<Eb>);
    nx!(btree_set::IntoIter<Eb>, Eb);
    nb!(btree_set::IntoIter<Eb>, Eb);
    black_box(n)
}
dq!(qb2, T48b2);
#[inline(never)]
pub fn mb2(n: usize) -> usize {
    dp!(btree_map::IntoIter<(), Eb>);
    nx!(btree_map::IntoIter<(), Eb>, ((), Eb));
    nb!(btree_map::IntoIter<(), Eb>, ((), Eb));
    black_box(n)
}
dq!(qc, T48c);
#[inline(never)]
pub fn mc(n: usize) -> usize {
    dp!(btree_set::IntoIter<Ec>);
    nx!(btree_set::IntoIter<Ec>, Ec);
    nb!(btree_set::IntoIter<Ec>, Ec);
    black_box(n)
}
dq!(qc2, T48c2);
#[inline(never)]
pub fn mc2(n: usize) -> usize {
    dp!(btree_map::IntoIter<(), Ec>);
    nx!(btree_map::IntoIter<(), Ec>, ((), Ec));
    nb!(btree_map::IntoIter<(), Ec>, ((), Ec));
    black_box(n)
}
dq!(qx, T104);
#[inline(never)]
pub fn mx(n: usize) -> usize {
    dp!(btree_map::IntoIter<[i64; 4], Ec>);
    nx!(btree_map::IntoIter<[i64; 4], Ec>, ([i64; 4], Ec));
    nb!(btree_map::IntoIter<[i64; 4], Ec>, ([i64; 4], Ec));
    black_box(n)
}
dq!(q112, U112);
#[inline(never)]
pub fn s104(n: usize) -> usize {
    dp!(S104);
    black_box(n)
}

pub fn run_all(n: usize) -> usize {
    let mut acc = 0usize;
    acc ^= qa(n);
    acc ^= ma(n);
    acc ^= qa2(n);
    acc ^= ma2(n);
    acc ^= qb(n);
    acc ^= mb(n);
    acc ^= qb2(n);
    acc ^= mb2(n);
    acc ^= qc(n);
    acc ^= mc(n);
    acc ^= qc2(n);
    acc ^= mc2(n);
    acc ^= qx(n);
    acc ^= mx(n);
    acc ^= q112(n);
    acc ^= s104(n);
    acc
}
