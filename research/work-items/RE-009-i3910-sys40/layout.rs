// MIT. Exercise the corresponding map drop and iterators in one library.
use std::collections::{btree_map, btree_set, BTreeMap, BTreeSet};
use std::hint::black_box;

#[inline(never)]
pub fn collect(value: Option<u64>, set: &BTreeSet<u64>) -> Vec<u64> {
    value.into_iter().chain(set.iter().cloned()).collect()
}

#[inline(never)]
pub fn root() {
    #[cfg(more_context)]
    {
        pair::<u64, [u8; 0]>();
        pair::<([u64; 7],), [u64; 2]>();
        pair::<[u64; 3], [u8; 0]>();
    }
    black_box(collect as *const ());
    black_box(<btree_set::Iter<u64> as Iterator>::next as *const ());
    black_box(<btree_map::Iter<[u64; 3], [u8; 0]> as Iterator>::next as *const ());
    black_box(<btree_map::Iter<[u64; 3], [u8; 0]> as DoubleEndedIterator>::next_back as *const ());
    black_box(std::ptr::drop_in_place::<BTreeMap<([u64; 7],), [u64; 2]>> as *const ());
}

#[cfg(more_context)]
#[inline(never)]
fn pair<K: 'static + Ord, V: 'static>() {
    use btree_map::{Iter, IterMut, Keys, Range, Values};
    black_box(std::ptr::drop_in_place::<BTreeMap<K, V>> as *const ());
    black_box(<Iter<K, V> as Iterator>::next as *const ());
    black_box(<Iter<K, V> as DoubleEndedIterator>::next_back as *const ());
    black_box(<IterMut<K, V> as Iterator>::next as *const ());
    black_box(<Keys<K, V> as Iterator>::next as *const ());
    black_box(<Values<K, V> as Iterator>::next as *const ());
    black_box(<Range<K, V> as Iterator>::next as *const ());
}
