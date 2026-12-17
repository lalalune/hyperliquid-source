#![forbid(unsafe_code)]
#![allow(dead_code)]
//! u112 context + BTreeMap<u64, S104> ['ve', 'in', 'en', 'dm', 'fi', 'ap']; cgu 16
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
dq!(qa2, T40a2);
dq!(qb, T48b);
dq!(qb2, T48b2);
dq!(qc, T48c);
dq!(qc2, T48c2);
dq!(qx, T104);
dq!(q112, U112);
#[inline(never)]
pub fn s104(n: usize) -> usize {
    dp!(S104);
    black_box(n)
}

#[inline(never)]
pub fn bt(n: usize) -> usize {
    black_box(btree_map::VacantEntry::<'static, u64, S104>::insert as fn(btree_map::VacantEntry<'static, u64, S104>, S104) -> &'static mut S104);
    black_box(BTreeMap::<u64, S104>::insert as fn(&mut BTreeMap<u64, S104>, u64, S104) -> Option<S104>);
    black_box(BTreeMap::<u64, S104>::entry as for<'a> fn(&'a mut BTreeMap<u64, S104>, u64) -> btree_map::Entry<'a, u64, S104>);
    dp!(BTreeMap<u64, S104>);
    black_box(<BTreeMap<u64, S104> as FromIterator<(u64, S104)>>::from_iter::<Vec<(u64, S104)>> as fn(Vec<(u64, S104)>) -> BTreeMap<u64, S104>);
    black_box(BTreeMap::<u64, S104>::append as fn(&mut BTreeMap<u64, S104>, &mut BTreeMap<u64, S104>));
    black_box(n)
}

pub fn run_all(n: usize) -> usize {
    let mut acc = 0usize;
    acc ^= bt(n);
    acc ^= qa(n);
    acc ^= qa2(n);
    acc ^= qb(n);
    acc ^= qb2(n);
    acc ^= qc(n);
    acc ^= qc2(n);
    acc ^= qx(n);
    acc ^= q112(n);
    acc ^= s104(n);
    acc
}
