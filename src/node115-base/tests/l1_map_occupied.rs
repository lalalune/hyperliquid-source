//! Target #115, RE-001. Occupied replacement on a wrapped ring and a tree.
use node115_base::l1_map::{Entry, L1Map, OccupiedEntry};
use std::cell::RefCell;
use std::collections::{BTreeMap, VecDeque};
use std::panic::{AssertUnwindSafe, catch_unwind};

#[derive(Debug)]
struct Tracked<'a> {
    tag: u64,
    dropped: &'a RefCell<Vec<u64>>,
}

impl Drop for Tracked<'_> {
    fn drop(&mut self) {
        self.dropped.borrow_mut().push(self.tag);
    }
}

#[test]
fn wrapped_ring_moves_out_the_old_value_and_keeps_the_entry() {
    let dropped = RefCell::new(Vec::new());
    let value = |tag| Tracked {
        tag,
        dropped: &dropped,
    };
    let mut ring = VecDeque::with_capacity(4);
    for k in 0..4 {
        ring.push_back((k, value(k)));
    }
    ring.pop_front();
    ring.push_back((4, value(4)));
    assert_eq!(ring.as_slices().1.len(), 1);
    let mut map = L1Map::Small(ring);
    let Entry::Occupied(mut entry) = map.entry(4) else {
        panic!("last key should be occupied")
    };
    let old = entry.insert(value(5));
    assert_eq!(old.tag, 4);
    assert_eq!(entry.get().tag, 5);
    assert_eq!(*dropped.borrow(), [0]);
    drop(old);
    assert_eq!(*dropped.borrow(), [0, 4]);
    assert_eq!(map.len(), 4);
    assert_eq!(map.get(&3).unwrap().tag, 3);
    assert_eq!(map.get(&4).unwrap().tag, 5);
}

#[test]
fn tree_replacement_returns_every_byte_and_preserves_neighbors() {
    let mut tree: BTreeMap<_, _> = (0..80u64).map(|i| ([i; 4], [i; 11])).collect();
    for key in [0, 39, 79] {
        let std::collections::btree_map::Entry::Occupied(slot) = tree.entry([key; 4]) else {
            panic!("key should be occupied")
        };
        let mut entry = OccupiedEntry::Large(slot);
        assert_eq!(entry.insert([!key; 11]), [key; 11]);
        assert_eq!(*entry.get(), [!key; 11]);
    }
    assert_eq!(tree.len(), 80);
    assert_eq!(tree[&[40; 4]], [40; 11]);
}

#[test]
fn failed_bounds_check_drops_only_the_incoming_value_once() {
    for idx in [1, usize::MAX] {
        let dropped = RefCell::new(Vec::new());
        let value = |tag| Tracked {
            tag,
            dropped: &dropped,
        };
        let mut ring = VecDeque::from([(9, value(1))]);
        let mut entry = OccupiedEntry::Small {
            map: &mut ring,
            idx,
        };
        let error = catch_unwind(AssertUnwindSafe(|| entry.insert(value(2)))).unwrap_err();
        let message = error
            .downcast_ref::<String>()
            .map(String::as_str)
            .or_else(|| error.downcast_ref::<&str>().copied());
        assert_eq!(message, Some("Out of bounds access"));
        assert_eq!(*dropped.borrow(), [2]);
        assert_eq!(ring[0].0, 9);
        assert_eq!(ring[0].1.tag, 1);
        drop(ring);
        assert_eq!(*dropped.borrow(), [2, 1]);
    }
}
