#![forbid(unsafe_code)]
#![allow(dead_code)]
//! btnode residual partition, removal only: BTreeMap remove / remove_entry / pop_first / pop_last / OccupiedEntry::remove(_entry)
//! / retain / ExtractIf::next (remove_kv_tracking, remove_leaf_kv, fix_node_and_affected_ancestors, bulk_steal_left/right,
//! merge_tracking_child_edge) over std-only key/value layouts of the #115 removal bodies, instantiated through fn pointers in one
//! #[inline(never)] context per (K, V); predicates are fn-pointer types, never harness closures.
use core::hint::black_box;
use std::collections::btree_map::{self, BTreeMap};
use std::ops::RangeFull;
fn keep<K, V>(_: &K, _: &mut V) -> bool { true }
#[inline(never)]
pub fn rm<K: Ord + 'static, V: 'static>() {
    black_box(BTreeMap::<K, V>::remove::<K> as fn(&mut BTreeMap<K, V>, &K) -> Option<V>);
    black_box(BTreeMap::<K, V>::remove_entry::<K> as fn(&mut BTreeMap<K, V>, &K) -> Option<(K, V)>);
    black_box(BTreeMap::<K, V>::pop_first as fn(&mut BTreeMap<K, V>) -> Option<(K, V)>);
    black_box(BTreeMap::<K, V>::pop_last as fn(&mut BTreeMap<K, V>) -> Option<(K, V)>);
    black_box(btree_map::OccupiedEntry::<'static, K, V>::remove_entry as fn(btree_map::OccupiedEntry<'static, K, V>) -> (K, V));
    black_box(btree_map::OccupiedEntry::<'static, K, V>::remove as fn(btree_map::OccupiedEntry<'static, K, V>) -> V);
    black_box(BTreeMap::<K, V>::retain::<fn(&K, &mut V) -> bool> as fn(&mut BTreeMap<K, V>, fn(&K, &mut V) -> bool));
    black_box(<btree_map::ExtractIf<'static, K, V, RangeFull, fn(&K, &mut V) -> bool> as Iterator>::next
        as fn(&mut btree_map::ExtractIf<'static, K, V, RangeFull, fn(&K, &mut V) -> bool>) -> Option<(K, V)>);
    black_box(keep::<K, V> as fn(&K, &mut V) -> bool);
}
#[inline(never)]
pub fn run_all(_n: usize) {
    rm::<[u64; 4], [u64; 47]>();
    rm::<[u64; 4], [u64; 11]>();
    rm::<(), [u64; 34]>();
    rm::<[u8; 20], ()>();
    rm::<u64, [u32; 3]>();
    rm::<u64, [u64; 8]>();
    rm::<u64, [u64; 3]>();
    rm::<[u8; 17], u64>();
    rm::<[u8; 20], u32>();
    rm::<[u8; 20], [u64; 4]>();
    rm::<&'static str, [u64; 7]>();
}
