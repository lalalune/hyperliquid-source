#![forbid(unsafe_code)]
#![allow(dead_code)]
//! nearhit round 6 (a): rsc3_nestedmaps_d-style outer containers over the std spelling
//! R<K20, (R<K20, [u64; 3]>, u64)> (the 40-byte value with its Result at 0 and the (K, V) pair with it at 0x18),
//! and 248-byte VecDeque elements whose drop glue drops one Result at 0x18. Fn pointers only.
use std::collections::{btree_map, BTreeMap, VecDeque};
use std::hint::black_box;
pub type R<K, V> = Result<VecDeque<(K, V)>, BTreeMap<K, V>>;
pub type K20 = [u8; 20];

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
    black_box(core::ptr::drop_in_place::<T> as unsafe fn(*mut T));
}
#[inline(never)]
pub fn it<K: 'static, V: 'static>() {
    black_box(<btree_map::IntoIter<K, V> as Iterator>::next as fn(&mut btree_map::IntoIter<K, V>) -> Option<(K, V)>);
}
pub fn run_all(n: usize) -> usize {
    it::<(K20,), [u64; 3]>();
    map::<K20, (R<(K20,), [u64; 3]>, u64)>();
    it::<((K20,),), [u64; 3]>();
    dq::<(K20, (R<((K20,),), [u64; 3]>, u64))>();
    dq::<(K20, R<(((K20,),),), [u64; 3]>, u64)>();
    dq::<((K20, R<((((K20,),),),), [u64; 3]>), u64)>();
    it::<((((((((((K20,),),),),),),),),),), [u64; 9]>();
    dq::<((K20, R<((((((((((K20,),),),),),),),),),), [u64; 9]>), [u64; 24])>();
    it::<(((((((((((K20,),),),),),),),),),),), [u64; 9]>();
    dq::<((K20, R<(((((((((((K20,),),),),),),),),),),), [u64; 9]>), [u8; 192])>();
    it::<((((((((((((K20,),),),),),),),),),),),), [u64; 9]>();
    dq::<(K20, (R<((((((((((((K20,),),),),),),),),),),),), [u64; 9]>, [u64; 24]))>();
    it::<(((((((((((((K20,),),),),),),),),),),),),), [u64; 9]>();
    dq::<((K20, R<(((((((((((((K20,),),),),),),),),),),),),), [u64; 9]>), ([u64; 24],))>();
    n
}
