//! Address-taken drop glue of the recovered state types and their usual wrappers (project-authored, MIT).
pub mod kinds;
type RmpError = rmp_serde::decode::Error;
#[inline(never)]
pub fn keep<T>() {
    if !std::mem::needs_drop::<T>() { return; }
    use std::{hint::black_box, ptr::drop_in_place};
    black_box(drop_in_place::<T> as *const ());
    black_box(drop_in_place::<std::io::Error> as *const ());
    black_box(drop_in_place::<Option<T>> as *const ());
    black_box(drop_in_place::<Result<T, RmpError>> as *const ());
    black_box(drop_in_place::<Result<Option<T>, RmpError>> as *const ());
    black_box(drop_in_place::<Vec<T>> as *const ());
    black_box(drop_in_place::<[T]> as *const ());
    black_box(drop_in_place::<std::vec::IntoIter<T>> as *const ());
}

/// A (K, V) row and the tree that holds it. The iterator is kept as well, so that `dying_next` has more than one caller.
pub fn keep_map<K, V>() {
    keep::<(K, V)>();
    use std::{collections::{btree_map::IntoIter, BTreeMap}, hint::black_box, ptr::drop_in_place};
    black_box(drop_in_place::<BTreeMap<K, V>> as *const ());
    black_box(drop_in_place::<IntoIter<K, V>> as *const ());
    black_box(drop_in_place::<Result<BTreeMap<K, V>, RmpError>> as *const ());
}

pub fn keep_set<K>() {
    use std::{collections::btree_set::IntoIter, hint::black_box, ptr::drop_in_place};
    black_box(drop_in_place::<IntoIter<K>> as *const ());
}
