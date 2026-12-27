//! Node #115 VecDeque to Vec transfer. Nested types witness layouts only.
#![allow(dead_code)]
#[cfg(all(not(test), not(walk)))]
include!("jem.rs");
#[cfg(all(not(test), walk))]
mod alloc_model {
    include!("jem.rs");
}
#[allow(dead_code)]
#[path = "l1_map.rs"]
mod l1_map;
use l1_map::{Entry, L1Map};
use std::collections::{BTreeMap, VecDeque};
#[repr(C)]
pub struct Inner([u64; 5], L1Map<u64, [u64; 11]>, [u64; 4]);

#[cfg(shifted)]
#[repr(C)]
pub struct N88(pub Option<u64>, pub [u64; 4], pub L1Map<u64, Inner>, pub u64);

#[cfg(not(shifted))]
#[repr(C)]
pub struct N88(pub Option<u64>, pub [u64; 5], pub L1Map<u64, Inner>);
type K = u64;
type V = N88;

const _: () = {
    assert!(size_of::<(K, V)>() == 96);
    assert!(size_of::<(K, Inner)>() == 112);
    assert!(std::mem::offset_of!((K, V), 1) == 8);
    #[cfg(shifted)]
    assert!(std::mem::offset_of!(N88, 2) == 48);
    #[cfg(not(shifted))]
    assert!(std::mem::offset_of!(N88, 2) == 56);
};

#[inline(never)]
pub fn record(m: &mut L1Map<K, V>, k: K, v: V) {
    if let Entry::Vacant(e) = m.entry(k) {
        e.insert(v);
    }
}
#[inline(never)]
pub fn promote(d: VecDeque<(K, V)>) -> BTreeMap<K, V> {
    d.into_iter().collect()
}
#[inline(never)]
pub fn demote(d: BTreeMap<K, V>) -> VecDeque<(K, V)> {
    d.into_iter().collect()
}

// Other vector users, so the shared reserve helper keeps its size and alignment arguments.
#[inline(never)]
pub fn other_tree(d: BTreeMap<u32, [u32; 5]>) -> Vec<(u32, [u32; 5])> {
    d.into_iter().collect()
}
#[inline(never)]
pub fn other_words(d: &[u32]) -> Vec<u32> {
    d.iter().map(|x| x ^ 5).filter(|x| *x != 9).collect()
}

#[cfg(not(walk))]
#[unsafe(no_mangle)]
pub fn downstream() {
    use std::hint::black_box as b;
    b(record as fn(_, _, _));
    // This second consumer of slice_ranges changes inlining in the deque drop path.
    #[cfg(not(control))]
    b(VecDeque::<(K, V)>::as_slices as fn(_) -> _);
    b(promote as fn(_) -> _);
    b(demote as fn(_) -> _);
    b(other_tree as fn(_) -> _);
    b(Vec::<(K, V)>::from_iter::<std::collections::vec_deque::IntoIter<(K, V)>> as fn(_) -> _);
    b(other_words as fn(_) -> _);
}

#[cfg(walk)]
use std::hint::black_box;
#[cfg(walk)]
use std::ptr::drop_in_place;

#[cfg(walk)]
#[inline(never)]
fn walk<K, V>(m: BTreeMap<K, V>) {
    for row in m {
        black_box(row);
    }
}
#[cfg(walk)]
fn main() {
    black_box(
        BTreeMap::<u64, N88>::from_iter::<std::collections::vec_deque::IntoIter<_>> as fn(_) -> _,
    );
    black_box(
        Vec::<(u64, N88)>::from_iter::<std::collections::vec_deque::IntoIter<_>> as fn(_) -> _,
    );
    black_box(drop_in_place::<Vec<(u64, N88)>> as *const ());
    black_box(drop_in_place::<VecDeque<(u64, N88)>> as *const ());
    black_box(drop_in_place::<(u64, N88)> as *const ());
    black_box(drop_in_place::<(u64, Inner)> as *const ());
    {
        walk::<u64, Inner>(black_box(Default::default()));
        walk::<u64, [u64; 11]>(black_box(Default::default()));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    type Row = (u64, N88);

    fn row(i: u64) -> Row {
        let item = Inner([i; 5], L1Map::new(), [i; 4]);
        let entries = if i % 2 == 0 {
            L1Map::Small(VecDeque::from([(i, item)]))
        } else {
            L1Map::Large(BTreeMap::from([(i, item)]))
        };
        (i, N88(Some(i), [i; 5], entries))
    }

    #[test]
    fn transfer_layout_and_overflow() {
        assert_eq!(size_of::<Row>(), 96);
        assert_eq!(align_of::<Row>(), 8);
        assert_eq!(std::mem::offset_of!(Row, 1), 8);
        assert_eq!(std::mem::offset_of!(N88, 2), 56);
        assert_eq!(size_of::<(u64, Inner)>(), 112);
        assert_eq!(size_of::<std::collections::vec_deque::IntoIter<Row>>(), 32);
        let max_rows = isize::MAX as usize / size_of::<Row>();
        assert_eq!(max_rows, 0x155555555555555);
        let mut v = Vec::<Row>::new();
        assert!(v.try_reserve_exact(max_rows + 1).is_err());
        assert_eq!(v.capacity(), 0);
    }

    #[test]
    fn transfer_preserves_both_segments() {
        let mut splits = 0;
        for n in [0, 1, 2, 3, 4, 5, 7, 8, 11, 12, 16, 20, 21, 31, 32, 63, 64, 65, 129] {
            for k in 0..=n {
                let mut d = VecDeque::with_capacity(n);
                d.extend((0..n as u64).map(row));
                d.rotate_left(k);
                let (first, second) = d.as_slices();
                splits += usize::from(!second.is_empty());
                let expected: Vec<_> = first
                    .iter()
                    .chain(second)
                    .map(|(i, v)| (*i, v.2.get(i).unwrap() as *const Inner))
                    .collect();
                let v: Vec<Row> = d.into_iter().collect();
                assert_eq!(v.len(), n);
                assert_eq!(v.capacity(), n);
                for ((i, value), (key, address)) in v.iter().zip(expected) {
                    assert_eq!(*i, key);
                    assert_eq!(value.0, Some(key));
                    let nested = value.2.get(i).unwrap();
                    assert_eq!(nested as *const Inner, address);
                    assert_eq!(nested.0, [key; 5]);
                }
            }
        }
        assert!(splits > 300);
    }

    #[test]
    fn transfer_after_consuming_both_ends() {
        let mut d = VecDeque::with_capacity(17);
        d.extend((0..17).map(row));
        d.rotate_left(7);
        let mut it = d.into_iter();
        assert_eq!(it.next().unwrap().0, 7);
        assert_eq!(it.next_back().unwrap().0, 6);
        let out: Vec<Row> = it.collect();
        let keys = out.iter().map(|r| r.0).collect::<Vec<_>>();
        assert_eq!(keys, (8..17).chain(0..6).collect::<Vec<_>>());
    }

    #[test]
    fn transfer_precedes_sort_and_duplicate_removal() {
        let mut dup = row(5);
        dup.1.0 = Some(100);
        let rows = VecDeque::from([row(5), row(2), dup, row(1)]);
        let tree = promote(rows);
        assert_eq!(tree.keys().copied().collect::<Vec<_>>(), [1, 2, 5]);
        assert_eq!(tree[&5].0, Some(100));
    }
}
