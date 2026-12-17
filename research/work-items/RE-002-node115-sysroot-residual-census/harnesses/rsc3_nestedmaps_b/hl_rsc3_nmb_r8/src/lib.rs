//! nestedmaps package, codegen-units = 1 context: R8 = Result<VecDeque<P96<T64d>>, BTreeMap<K32, T64a>> inside an 80-byte standin, with BTreeSet<()> used elsewhere.
//! Instantiated through fn pointers only: no harness closure appears in a std generic argument.
#![forbid(unsafe_code)]
#![allow(dead_code)]
use std::collections::{btree_map, btree_set, BTreeMap, BTreeSet, VecDeque};
use std::hint::black_box;

/// Layout stand-ins with no impls: plain data around the owning fields.
pub mod standin {
    /// 96 bytes: the owning 64-byte field at 0x20.
    #[repr(C)]
    pub struct P96<X> { pub a: [u64; 4], pub x: X }
    /// 96 bytes: two owning 32-byte fields at 0x20 and 0x40.
    #[repr(C)]
    pub struct F96<A, B> { pub a: [u64; 4], pub r1: A, pub r2: B }
    /// 80 bytes: the owning 32-byte field at 0x8.
    #[repr(C)]
    pub struct P80<X> { pub a: u64, pub x: X, pub b: [u64; 5] }
}
#[allow(unused_imports)]
use standin::*;

pub type K32 = [u8; 32];
pub type K20 = [u8; 20];
pub type R1 = Result<VecDeque<(K32, [u64; 9])>, BTreeMap<K32, [u64; 9]>>;
pub type R2a = Result<VecDeque<(K20, [u64; 9])>, BTreeMap<K20, [u64; 9]>>;
pub type R2b = Result<VecDeque<(K20, [u32; 13])>, BTreeMap<K20, [u32; 13]>>;
pub type R3 = Result<VecDeque<(K20, [u32; 3])>, BTreeMap<K20, [u32; 3]>>;
pub type R4 = Result<VecDeque<(u32, [u32; 2])>, BTreeMap<u32, [u32; 2]>>;
pub type R5 = Result<VecDeque<K32>, BTreeSet<K32>>;
pub type R6 = Result<VecDeque<()>, BTreeSet<()>>;
pub type R7 = Result<VecDeque<K20>, BTreeSet<K20>>;
pub type T64a = (R1, R2a);
pub type T64b = (R1, R2b);
pub type T64c = (R3, R4);
pub type T64d = (R5, R6);
pub type T64e = (R5, R7);

pub fn ent<K: Ord, V>(m: &mut BTreeMap<K, V>, k: K, v: V) {
    m.entry(k).or_insert(v);
}

/// Insert profile.
#[inline(never)]
pub fn map<K: Ord + 'static, V: 'static>() {
    black_box(BTreeMap::<K, V>::insert as fn(&mut BTreeMap<K, V>, K, V) -> Option<V>);
    black_box(ent::<K, V> as fn(&mut BTreeMap<K, V>, K, V));
    black_box(core::ptr::drop_in_place::<BTreeMap<K, V>> as unsafe fn(*mut BTreeMap<K, V>));
}

/// Full profile: remove, clone, from_iter, IntoIter::next.
#[inline(never)]
pub fn mapf<K: Ord + Clone + 'static, V: Clone + 'static>() {
    black_box(BTreeMap::<K, V>::remove::<K> as fn(&mut BTreeMap<K, V>, &K) -> Option<V>);
    black_box(<BTreeMap<K, V> as Clone>::clone as fn(&BTreeMap<K, V>) -> BTreeMap<K, V>);
    black_box(<BTreeMap<K, V> as FromIterator<(K, V)>>::from_iter::<std::vec::IntoIter<(K, V)>>
        as fn(std::vec::IntoIter<(K, V)>) -> BTreeMap<K, V>);
    black_box(<btree_map::IntoIter<K, V> as Iterator>::next as fn(&mut btree_map::IntoIter<K, V>) -> Option<(K, V)>);
}

#[inline(never)]
pub fn set<K: Ord + 'static>() {
    black_box(BTreeSet::<K>::insert as fn(&mut BTreeSet<K>, K) -> bool);
    black_box(core::ptr::drop_in_place::<BTreeSet<K>> as unsafe fn(*mut BTreeSet<K>));
}

#[inline(never)]
pub fn push<T>(d: &mut VecDeque<T>, v: T) {
    d.push_back(v);
}

#[inline(never)]
pub fn dq<T: 'static>() {
    black_box(VecDeque::<T>::insert as fn(&mut VecDeque<T>, usize, T));
    black_box(VecDeque::<T>::insert_mut as for<'a> fn(&'a mut VecDeque<T>, usize, T) -> &'a mut T);
    black_box(push::<T> as fn(&mut VecDeque<T>, T));
    black_box(core::ptr::drop_in_place::<VecDeque<T>> as unsafe fn(*mut VecDeque<T>));
}

#[inline(never)]
pub fn cl<T: Clone + 'static>() {
    black_box(<T as Clone>::clone as fn(&T) -> T);
    black_box(<[T]>::to_vec as fn(&[T]) -> Vec<T>);
    black_box(<VecDeque<T> as Clone>::clone as fn(&VecDeque<T>) -> VecDeque<T>);
}

#[inline(never)]
pub fn setops<K: Ord + 'static>() {
    black_box(BTreeSet::<K>::difference as for<'a> fn(&'a BTreeSet<K>, &'a BTreeSet<K>) -> btree_set::Difference<'a, K>);
    black_box(BTreeSet::<K>::intersection as for<'a> fn(&'a BTreeSet<K>, &'a BTreeSet<K>) -> btree_set::Intersection<'a, K>);
    black_box(BTreeSet::<K>::is_subset as fn(&BTreeSet<K>, &BTreeSet<K>) -> bool);
    black_box(BTreeSet::<K>::is_disjoint as fn(&BTreeSet<K>, &BTreeSet<K>) -> bool);
}

#[inline(never)]
pub fn drp<T: 'static>() {
    black_box(core::ptr::drop_in_place::<T> as unsafe fn(*mut T));
}

pub fn run_all(_n: usize) -> usize {
    type R8 = Result<VecDeque<P96<T64d>>, BTreeMap<K32, T64a>>;
    dq::<P80<R8>>();
    drp::<R8>();
    map::<K32, T64a>();
    set::<()>();
    dq::<P96<T64d>>();
    0
}
