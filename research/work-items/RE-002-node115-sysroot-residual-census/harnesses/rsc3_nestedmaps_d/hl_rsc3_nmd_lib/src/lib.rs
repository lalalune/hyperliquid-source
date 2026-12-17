//! nestedmaps package, outer containers of the nested pair types (16 codegen units): BTreeMap insert/entry and
//! drop, VecDeque insert_mut and drop over repr(C) stand-ins holding
//! `R8 = Result<VecDeque<P96<(R5, R6)>>, BTreeMap<[u8; 32], (R1, R2a)>>`,
//! `R9 = Result<VecDeque<(R5, R6)>, BTreeMap<(), (R5, R6)>>` and
//! `R11 = Result<VecDeque<P96<(R5, R6)>>, BTreeMap<(), (R5, R6)>>`, read from #115 drop glue
//! (cap niche selects VecDeque dealloc or BTreeMap IntoIter::dying_next).
//! Inner-map IntoIter::next is instantiated so each inner dying_next keeps a second caller and stays out of line;
//! BTreeSet<()> gets no such caller. Instantiated through fn pointers only: no harness closure appears in a std
//! generic argument.
#![forbid(unsafe_code)]
#![allow(dead_code)]
use std::collections::{btree_map, btree_set, BTreeMap, BTreeSet, VecDeque};
use std::hint::black_box;

/// Layout stand-ins with no impls: plain data around one owning field.
pub mod standin {
    /// 96 bytes: the owning 64-byte field at 0x20.
    #[repr(C)]
    pub struct P96<X> { pub a: [u64; 4], pub x: X }
    /// 72 bytes: the owning 32-byte field at 0x8.
    #[repr(C)]
    pub struct P72<X> { pub a: u64, pub x: X, pub b: [u64; 4] }
    /// 80 bytes: the owning 32-byte field at 0x8.
    #[repr(C)]
    pub struct P80<X> { pub a: u64, pub x: X, pub b: [u64; 5] }
    /// 40 bytes: the owning 32-byte field at 0.
    #[repr(C)]
    pub struct P40<X> { pub x: X, pub a: u64 }
    /// 40 bytes: the owning 32-byte field at 0x8.
    #[repr(C)]
    pub struct Q40<X> { pub a: u64, pub x: X }
    /// 64 bytes: the owning 32-byte field at 0x18.
    #[repr(C)]
    pub struct P64<X> { pub a: [u64; 3], pub x: X, pub b: u64 }
    /// 72 bytes: the owning 32-byte field at 0x20.
    #[repr(C)]
    pub struct Q72<X> { pub a: [u64; 4], pub x: X, pub b: u64 }
}
use standin::*;

pub type K32 = [u8; 32];
pub type K20 = [u8; 20];
pub type R1 = Result<VecDeque<(K32, [u64; 9])>, BTreeMap<K32, [u64; 9]>>;
pub type R2a = Result<VecDeque<(K20, [u64; 9])>, BTreeMap<K20, [u64; 9]>>;
pub type R5 = Result<VecDeque<K32>, BTreeSet<K32>>;
pub type R6 = Result<VecDeque<()>, BTreeSet<()>>;
pub type T64a = (R1, R2a);
pub type T64d = (R5, R6);
pub type R8 = Result<VecDeque<P96<T64d>>, BTreeMap<K32, T64a>>;
pub type R9 = Result<VecDeque<T64d>, BTreeMap<(), T64d>>;
pub type R11 = Result<VecDeque<P96<T64d>>, BTreeMap<(), T64d>>;

pub fn ent<K: Ord, V>(m: &mut BTreeMap<K, V>, k: K, v: V) {
    m.entry(k).or_insert(v);
}

#[inline(never)]
pub fn map<K: Ord + 'static, V: 'static>() {
    black_box(BTreeMap::<K, V>::insert as fn(&mut BTreeMap<K, V>, K, V) -> Option<V>);
    black_box(ent::<K, V> as fn(&mut BTreeMap<K, V>, K, V));
    black_box(core::ptr::drop_in_place::<BTreeMap<K, V>> as unsafe fn(*mut BTreeMap<K, V>));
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
pub fn it<K: 'static, V: 'static>() {
    black_box(<btree_map::IntoIter<K, V> as Iterator>::next as fn(&mut btree_map::IntoIter<K, V>) -> Option<(K, V)>);
}

/// IntoIter::next and IntoIter drop of an outer map, so its IntoIter drop stays out of line and
/// BTreeMap::drop inlines into the enclosing glue.
#[inline(never)]
pub fn itd<K: 'static, V: 'static>() {
    black_box(<btree_map::IntoIter<K, V> as Iterator>::next as fn(&mut btree_map::IntoIter<K, V>) -> Option<(K, V)>);
    black_box(core::ptr::drop_in_place::<btree_map::IntoIter<K, V>> as unsafe fn(*mut btree_map::IntoIter<K, V>));
}

#[inline(never)]
pub fn sit<K: 'static>() {
    black_box(<btree_set::IntoIter<K> as Iterator>::next as fn(&mut btree_set::IntoIter<K>) -> Option<K>);
}

pub fn run_all(_n: usize) -> usize {
    it::<K32, [u64; 9]>();
    it::<K20, [u64; 9]>();
    sit::<K32>();
    itd::<K32, T64a>();
    // BTreeMap<u64, 72-byte value with R8 at 0x8> (leaf 0x380): 0x1c9b7d0/0x1c9c970/0x4c7cf30/0x4c81180.
    map::<u64, P72<R8>>();
    // VecDeque of 80-byte elements with R8 at 0x8: 0x24bb130/0x24bdb70/0x57eb330/0x57eeaf0.
    dq::<P80<R8>>();
    // BTreeMap<[u8; 20], 40-byte value with R9 at 0> (leaf 0x2a0): 0x34c0270/0x3707800.
    map::<K20, P40<R9>>();
    // VecDeque of 64-byte elements with R9 at 0x18: 0x454c160.
    dq::<P64<R9>>();
    // BTreeMap<u64, 40-byte value with R9 at 0x8> (leaf 0x220): 0x3501120/0x370f440.
    map::<u64, Q40<R9>>();
    // BTreeMap<[u8; 32], 72-byte value with R11 at 0x20> (leaf 0x488): 0x34e97b0/0x370e7d0.
    map::<K32, Q72<R11>>();
    0
}
