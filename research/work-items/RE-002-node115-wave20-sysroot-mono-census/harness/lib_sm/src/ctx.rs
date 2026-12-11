#![forbid(unsafe_code)]
//! Single-purpose contexts: each pins ONE sysroot entry point for a fresh
//! (tagged) instantiation, so the helpers it reaches have exactly the caller
//! set they have in node #115 (e.g. `dying_next` inlined into the BTreeMap
//! destructor when nothing else iterates that map type).
use crate::btl::Dn;
use core::hint::black_box;
use std::collections::{btree_map, BTreeMap};

/// Layout-preserving tag: same size/align/ABI and derived Ord as `T`.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct Tg<T, const N: usize>(pub T);

#[inline(never)]
pub fn ctx_dm<K: Copy + 'static, V: Copy + 'static>() {
    black_box(core::ptr::drop_in_place::<BTreeMap<Tg<K, 1>, V>> as unsafe fn(*mut BTreeMap<Tg<K, 1>, V>));
}
#[inline(never)]
pub fn ctx_dm_drop<K: Copy + 'static, V: 'static>() {
    black_box(core::ptr::drop_in_place::<BTreeMap<Tg<K, 2>, Dn<V>>> as unsafe fn(*mut BTreeMap<Tg<K, 2>, Dn<V>>));
}
#[inline(never)]
pub fn ctx_into<K: Copy + 'static, V: 'static>() {
    black_box(<btree_map::IntoIter<Tg<K, 3>, Dn<V>> as Iterator>::next as fn(&mut btree_map::IntoIter<Tg<K, 3>, Dn<V>>) -> Option<(Tg<K, 3>, Dn<V>)>);
    black_box(core::ptr::drop_in_place::<btree_map::IntoIter<Tg<K, 3>, Dn<V>>> as unsafe fn(*mut btree_map::IntoIter<Tg<K, 3>, Dn<V>>));
}
#[inline(never)]
pub fn ctx_iter<K: Copy + 'static, V: Copy + 'static>() {
    black_box(<btree_map::Iter<'static, Tg<K, 4>, V> as Iterator>::next as fn(&mut btree_map::Iter<'static, Tg<K, 4>, V>) -> Option<(&'static Tg<K, 4>, &'static V)>);
}
#[inline(never)]
pub fn ctx_iterb<K: Copy + 'static, V: Copy + 'static>() {
    black_box(<btree_map::Iter<'static, Tg<K, 5>, V> as DoubleEndedIterator>::next_back as fn(&mut btree_map::Iter<'static, Tg<K, 5>, V>) -> Option<(&'static Tg<K, 5>, &'static V)>);
}
#[inline(never)]
pub fn ctx_clone<K: Copy + 'static, V: Copy + 'static>() {
    black_box(<BTreeMap<Tg<K, 6>, V> as Clone>::clone as fn(&BTreeMap<Tg<K, 6>, V>) -> BTreeMap<Tg<K, 6>, V>);
}
#[inline(never)]
pub fn ctx_into_copy<K: Copy + 'static, V: Copy + 'static>() {
    black_box(<btree_map::IntoIter<Tg<K, 7>, V> as Iterator>::next as fn(&mut btree_map::IntoIter<Tg<K, 7>, V>) -> Option<(Tg<K, 7>, V)>);
}
