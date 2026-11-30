#![forbid(unsafe_code)]
//! Layout-driven BTreeMap instantiations: every pinned function is an
//! unmodified rustc 1.95.0 `alloc::collections::btree` generic whose code
//! depends only on the (size, align) of K and V (Copy, no drop glue).
use core::hint::black_box;
use std::collections::{btree_map, BTreeMap};

#[inline(never)]
pub fn lay<K: Copy + Ord + 'static, V: Copy + 'static>() {
    black_box(core::ptr::drop_in_place::<BTreeMap<K, V>> as unsafe fn(*mut BTreeMap<K, V>));
    black_box(<btree_map::IntoIter<K, V> as Iterator>::next as fn(&mut btree_map::IntoIter<K, V>) -> Option<(K, V)>);
    black_box(<btree_map::IntoIter<K, V> as DoubleEndedIterator>::next_back as fn(&mut btree_map::IntoIter<K, V>) -> Option<(K, V)>);
    black_box(core::ptr::drop_in_place::<btree_map::IntoIter<K, V>> as unsafe fn(*mut btree_map::IntoIter<K, V>));
    black_box(<btree_map::Iter<'static, K, V> as Iterator>::next as fn(&mut btree_map::Iter<'static, K, V>) -> Option<(&'static K, &'static V)>);
    black_box(<btree_map::Iter<'static, K, V> as DoubleEndedIterator>::next_back as fn(&mut btree_map::Iter<'static, K, V>) -> Option<(&'static K, &'static V)>);
    black_box(<btree_map::IterMut<'static, K, V> as Iterator>::next as fn(&mut btree_map::IterMut<'static, K, V>) -> Option<(&'static K, &'static mut V)>);
    black_box(<btree_map::IterMut<'static, K, V> as DoubleEndedIterator>::next_back as fn(&mut btree_map::IterMut<'static, K, V>) -> Option<(&'static K, &'static mut V)>);
    black_box(<btree_map::Keys<'static, K, V> as Iterator>::next as fn(&mut btree_map::Keys<'static, K, V>) -> Option<&'static K>);
    black_box(<btree_map::Values<'static, K, V> as Iterator>::next as fn(&mut btree_map::Values<'static, K, V>) -> Option<&'static V>);
    black_box(<btree_map::ValuesMut<'static, K, V> as Iterator>::next as fn(&mut btree_map::ValuesMut<'static, K, V>) -> Option<&'static mut V>);
    black_box(<btree_map::Range<'static, K, V> as Iterator>::next as fn(&mut btree_map::Range<'static, K, V>) -> Option<(&'static K, &'static V)>);
    black_box(<btree_map::Range<'static, K, V> as DoubleEndedIterator>::next_back as fn(&mut btree_map::Range<'static, K, V>) -> Option<(&'static K, &'static V)>);
    black_box(BTreeMap::<K, V>::first_key_value as fn(&BTreeMap<K, V>) -> Option<(&K, &V)>);
    black_box(BTreeMap::<K, V>::last_key_value as fn(&BTreeMap<K, V>) -> Option<(&K, &V)>);
    black_box(<BTreeMap<K, V> as Clone>::clone as fn(&BTreeMap<K, V>) -> BTreeMap<K, V>);
}

/// Value wrapper with an opaque destructor: same (size, align) as `T` but
/// `needs_drop`, so the sysroot IntoIter/BTreeMap drop paths keep their
/// out-of-line `dying_next` helper as in node #115.
pub struct Dn<T>(pub T);
impl<T> Drop for Dn<T> {
    #[inline(never)]
    fn drop(&mut self) {
        black_box(&self.0);
    }
}

#[inline(never)]
pub fn lay_drop<K: Copy + Ord + 'static, V: 'static>() {
    black_box(<btree_map::IntoIter<K, Dn<V>> as Iterator>::next as fn(&mut btree_map::IntoIter<K, Dn<V>>) -> Option<(K, Dn<V>)>);
    black_box(<btree_map::IntoIter<K, Dn<V>> as DoubleEndedIterator>::next_back as fn(&mut btree_map::IntoIter<K, Dn<V>>) -> Option<(K, Dn<V>)>);
    black_box(core::ptr::drop_in_place::<btree_map::IntoIter<K, Dn<V>>> as unsafe fn(*mut btree_map::IntoIter<K, Dn<V>>));
    black_box(core::ptr::drop_in_place::<BTreeMap<K, Dn<V>>> as unsafe fn(*mut BTreeMap<K, Dn<V>>));
}

/// Key-comparing BTreeMap operations, instantiated only for primitive integer
/// keys (u8/u16/u32/u64/u128) whose `Ord` is the language primitive compare.
#[inline(never)]
pub fn lay_ord<K: Copy + Ord + 'static, V: Copy + 'static>() {
    black_box(BTreeMap::<K, V>::insert as fn(&mut BTreeMap<K, V>, K, V) -> Option<V>);
    black_box(BTreeMap::<K, V>::remove::<K> as fn(&mut BTreeMap<K, V>, &K) -> Option<V>);
    black_box(BTreeMap::<K, V>::get::<K> as for<'a, 'b> fn(&'a BTreeMap<K, V>, &'b K) -> Option<&'a V>);
    black_box(BTreeMap::<K, V>::get_mut::<K> as for<'a, 'b> fn(&'a mut BTreeMap<K, V>, &'b K) -> Option<&'a mut V>);
    black_box(BTreeMap::<K, V>::contains_key::<K> as fn(&BTreeMap<K, V>, &K) -> bool);
    black_box(BTreeMap::<K, V>::pop_first as fn(&mut BTreeMap<K, V>) -> Option<(K, V)>);
    black_box(BTreeMap::<K, V>::pop_last as fn(&mut BTreeMap<K, V>) -> Option<(K, V)>);
    black_box(BTreeMap::<K, V>::entry as fn(&mut BTreeMap<K, V>, K) -> btree_map::Entry<'_, K, V>);
    black_box(btree_map::VacantEntry::<K, V>::insert as fn(btree_map::VacantEntry<'static, K, V>, V) -> &'static mut V);
    black_box(btree_map::OccupiedEntry::<K, V>::remove_entry as fn(btree_map::OccupiedEntry<'static, K, V>) -> (K, V));
    black_box(BTreeMap::<K, V>::split_off::<K> as fn(&mut BTreeMap<K, V>, &K) -> BTreeMap<K, V>);
    black_box(BTreeMap::<K, V>::append as fn(&mut BTreeMap<K, V>, &mut BTreeMap<K, V>));
    black_box(<BTreeMap<K, V> as FromIterator<(K, V)>>::from_iter::<Vec<(K, V)>> as fn(Vec<(K, V)>) -> BTreeMap<K, V>);
    black_box(<BTreeMap<K, V> as Extend<(K, V)>>::extend::<Vec<(K, V)>> as fn(&mut BTreeMap<K, V>, Vec<(K, V)>));
    black_box(<btree_map::IntoKeys<K, V> as Iterator>::next as fn(&mut btree_map::IntoKeys<K, V>) -> Option<K>);
    black_box(<btree_map::IntoValues<K, V> as Iterator>::next as fn(&mut btree_map::IntoValues<K, V>) -> Option<V>);
}
