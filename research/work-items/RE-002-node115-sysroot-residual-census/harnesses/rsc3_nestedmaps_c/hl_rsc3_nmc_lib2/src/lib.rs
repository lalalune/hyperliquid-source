//! nestedmaps package, insert/remove/clone/collect profile over the same nested std types as
//! hl_rsc3_nmc_lib, plus BTreeMap<String, f64>::from_iter (0x1ce51d0/0x2ece540).
//! Instantiated through fn pointers only: no harness closure appears in a std generic argument.
#![forbid(unsafe_code)]
#![allow(dead_code)]
use std::collections::{btree_map, btree_set, BTreeMap, BTreeSet, VecDeque};
use std::hint::black_box;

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

#[inline(never)]
pub fn map<K: Ord + Clone + 'static, V: Clone + 'static>() {
    black_box(BTreeMap::<K, V>::insert as fn(&mut BTreeMap<K, V>, K, V) -> Option<V>);
    black_box(BTreeMap::<K, V>::remove::<K> as fn(&mut BTreeMap<K, V>, &K) -> Option<V>);
    black_box(<BTreeMap<K, V> as Clone>::clone as fn(&BTreeMap<K, V>) -> BTreeMap<K, V>);
    black_box(<BTreeMap<K, V> as FromIterator<(K, V)>>::from_iter::<std::vec::IntoIter<(K, V)>>
        as fn(std::vec::IntoIter<(K, V)>) -> BTreeMap<K, V>);
    black_box(<btree_map::IntoIter<K, V> as Iterator>::next as fn(&mut btree_map::IntoIter<K, V>) -> Option<(K, V)>);
    black_box(ent::<K, V> as fn(&mut BTreeMap<K, V>, K, V));
    black_box(core::ptr::drop_in_place::<BTreeMap<K, V>> as unsafe fn(*mut BTreeMap<K, V>));
}

#[inline(never)]
pub fn cl<T: Clone + 'static>() {
    black_box(<T as Clone>::clone as fn(&T) -> T);
    black_box(<[T]>::to_vec as fn(&[T]) -> Vec<T>);
    black_box(<VecDeque<T> as Clone>::clone as fn(&VecDeque<T>) -> VecDeque<T>);
}

/// FromIterator (sort + DedupSortedIter + bulk_push), iteration and drop of a BTreeMap<K, V>.
#[inline(never)]
pub fn collect<K: Ord, V>(n: usize, fk: fn(usize) -> K, fv: fn(usize) -> V) -> usize {
    let mut v: Vec<(K, V)> = Vec::with_capacity(n);
    for i in 0..n {
        v.push((fk(i), fv(i)));
    }
    let m: BTreeMap<K, V> = black_box(v).into_iter().collect();
    let mut acc = 0;
    for kv in m.iter() {
        black_box(kv);
        acc += 1;
    }
    drop(m);
    acc
}

fn k_s(i: usize) -> String { i.to_string() }
fn v_f(i: usize) -> f64 { i as f64 }

/// IntoIter::next of an inner map, so that its IntoIter::dying_next has a second caller and stays
/// out of line (as the registered #115 dying_next windows are) while BTreeMap::drop inlines into the pair glue.
#[inline(never)]
pub fn it<K: 'static, V: 'static>() {
    black_box(<btree_map::IntoIter<K, V> as Iterator>::next as fn(&mut btree_map::IntoIter<K, V>) -> Option<(K, V)>);
}

#[inline(never)]
pub fn sit<K: 'static>() {
    black_box(<btree_set::IntoIter<K> as Iterator>::next as fn(&mut btree_set::IntoIter<K>) -> Option<K>);
}

pub fn run_all(n: usize) -> usize {
    // Inner-map IntoIter::next (dying_next keeps a second caller).
    it::<K32, [u64; 9]>();
    it::<K20, [u64; 9]>();
    it::<K20, [u32; 13]>();
    it::<K20, [u32; 3]>();
    it::<u32, [u32; 2]>();
    sit::<K32>();
    sit::<()>();
    sit::<K20>();
    map::<K32, T64a>();
    map::<K32, T64b>();
    map::<K32, T64d>();
    map::<K32, T64e>();
    map::<(), T64b>();
    map::<(), T64c>();
    map::<(), T64d>();
    cl::<T64a>();
    cl::<T64b>();
    cl::<T64c>();
    cl::<T64d>();
    cl::<R1>();
    cl::<R2a>();
    map::<String, f64>();
    collect(black_box(n), k_s, v_f)
}
