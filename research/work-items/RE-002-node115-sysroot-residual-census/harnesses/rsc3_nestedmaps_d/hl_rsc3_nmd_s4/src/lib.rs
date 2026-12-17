//! nestedmaps package: BTreeMap<[u8; 4], ()>::insert and BTreeSet<[u8; 4]> set operations alone in a small
//! 16-codegen-unit crate (0x51d3ca0/0x51d43a0 insert, 0x5428670 difference and its Iter::next_back callee).
//! Instantiated through fn pointers only: no harness closure appears in a std generic argument.
#![forbid(unsafe_code)]
use std::collections::{btree_set, BTreeMap, BTreeSet};
use std::hint::black_box;

#[inline(never)]
pub fn setops<K: Ord + 'static>() {
    black_box(BTreeSet::<K>::difference as for<'a> fn(&'a BTreeSet<K>, &'a BTreeSet<K>) -> btree_set::Difference<'a, K>);
    black_box(BTreeSet::<K>::intersection as for<'a> fn(&'a BTreeSet<K>, &'a BTreeSet<K>) -> btree_set::Intersection<'a, K>);
    black_box(BTreeSet::<K>::is_subset as fn(&BTreeSet<K>, &BTreeSet<K>) -> bool);
    black_box(BTreeSet::<K>::is_disjoint as fn(&BTreeSet<K>, &BTreeSet<K>) -> bool);
    black_box(BTreeSet::<K>::insert as fn(&mut BTreeSet<K>, K) -> bool);
}

pub fn run_all(_n: usize) -> usize {
    black_box(BTreeMap::<[u8; 4], ()>::insert as fn(&mut BTreeMap<[u8; 4], ()>, [u8; 4], ()) -> Option<()>);
    setops::<[u8; 4]>();
    0
}
