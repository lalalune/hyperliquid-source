//! 0x44da4f0: a map from index to flag changes a set of indices.
use base::L1Map;
use std::collections::BTreeSet;

/// Second user of the map's iterator.
#[inline(never)]
pub fn walk(rows: L1Map<usize, bool>) {
    for row in rows {
        std::hint::black_box(&row);
    }
}
#[inline(never)]
pub fn merge_flags(flags: L1Map<usize, bool>, set: &mut BTreeSet<usize>) {
    for (index, on) in flags {
        if on {
            set.insert(index);
        } else {
            set.remove(&index);
        }
    }
}

/// The functions are reached through pointers, so that their signatures stay as they are.
pub fn anchor() {
    ext::keep(merge_flags as fn(L1Map<usize, bool>, &mut BTreeSet<usize>));
    ext::keep(BTreeSet::<usize>::insert as fn(&mut BTreeSet<usize>, usize) -> bool);
    ext::keep(BTreeSet::<usize>::remove::<usize> as fn(&mut BTreeSet<usize>, &usize) -> bool);
    ext::keep(walk as fn(L1Map<usize, bool>));
}
