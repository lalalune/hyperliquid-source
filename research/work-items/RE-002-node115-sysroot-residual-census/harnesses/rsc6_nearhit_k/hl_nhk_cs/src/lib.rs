#![forbid(unsafe_code)]
#![allow(dead_code)]
//! nearhit round 6 (b): BTreeMap<&str, f64> and BTreeSet<(u8, u64)> clone beside their drop glue
use std::collections::{btree_map, BTreeMap, BTreeSet, VecDeque};
use std::hint::black_box;
pub type R<K, V> = Result<VecDeque<(K, V)>, BTreeMap<K, V>>;
pub type K20 = [u8; 20];
pub type K32 = [u8; 32];
pub type R5<X> = Result<VecDeque<X>, BTreeSet<X>>;
pub type R6<X> = Result<VecDeque<X>, BTreeSet<X>>;
pub type R9<A, B> = Result<VecDeque<(R5<A>, R6<B>)>, BTreeMap<B, (R5<A>, R6<B>)>>;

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
pub fn rm<K: Ord + 'static, V: 'static>() {
    black_box(BTreeMap::<K, V>::remove::<K> as fn(&mut BTreeMap<K, V>, &K) -> Option<V>);
    black_box(btree_map::OccupiedEntry::<'static, K, V>::remove_entry as fn(btree_map::OccupiedEntry<'static, K, V>) -> (K, V));
}
#[inline(never)]
pub fn it<K: 'static, V: 'static>() {
    black_box(<btree_map::IntoIter<K, V> as Iterator>::next as fn(&mut btree_map::IntoIter<K, V>) -> Option<(K, V)>);
}
#[inline(never)]
pub fn cl<T: Clone + 'static>() {
    black_box(<T as Clone>::clone as fn(&T) -> T);
    black_box(core::ptr::drop_in_place::<T> as unsafe fn(*mut T));
}
pub fn run_all(n: usize) -> usize {
    cl::<BTreeMap<&'static str, f64>>();
    cl::<BTreeSet<(u8, u64)>>();
    cl::<BTreeMap<(u8, u64), ()>>();
    cl::<BTreeMap<(&'static str,), (f64,)>>();
    n
}
