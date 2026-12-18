//! #115 0x2421010: replacement drops the old value after storing the new one.
use node115_base::l1_map::{Entry, L1Map, OccupiedEntry};
use std::cell::RefCell;
use std::collections::{BTreeMap, VecDeque};
use std::panic::{catch_unwind, AssertUnwindSafe};

#[derive(Debug)]
struct Value<'a> {
    id: u64,
    drops: &'a RefCell<Vec<u64>>,
    panic_on_drop: bool,
}
impl Drop for Value<'_> {
    fn drop(&mut self) {
        self.drops.borrow_mut().push(self.id);
        assert!(!self.panic_on_drop, "old value destructor");
    }
}

#[test]
fn occupied_and_vacant_return_a_live_entry_in_both_representations() {
    for large in [false, true] {
        let drops = RefCell::new(Vec::new());
        let value = |id| Value { id, drops: &drops, panic_on_drop: false };
        let mut map = if large {
            L1Map::Large((0..80).map(|id| (id, value(id))).collect())
        } else {
            let mut rows = VecDeque::with_capacity(4);
            for id in 0..4 { rows.push_back((id, value(id))); }
            rows.pop_front();
            rows.push_back((4, value(4)));
            assert_eq!(rows.as_slices().1.len(), 1);
            drops.borrow_mut().clear();
            L1Map::Small(rows)
        };
        let before = map.len();
        let mut entry = map.entry(4).insert_entry(value(100));
        assert_eq!(*drops.borrow(), [4]);
        assert_eq!(entry.get().id, 100);
        entry.get_mut().id = 101;
        assert_eq!(map.len(), before);
        assert_eq!(map.get(&4).unwrap().id, 101);
        assert_eq!(map.get(&3).unwrap().id, 3);
        let entry = map.entry(90).insert_entry(value(90));
        assert_eq!(entry.get().id, 90);
        assert_eq!(*drops.borrow(), [4]);
        assert_eq!(map.len(), before + 1);
        assert_eq!(map.is_large(), large);
    }
}

#[test]
fn old_destructor_panic_leaves_replacement_stored() {
    for large in [false, true] {
        let drops = RefCell::new(Vec::new());
        let old = Value { id: 1, drops: &drops, panic_on_drop: true };
        let new = Value { id: 2, drops: &drops, panic_on_drop: false };
        if large {
            let mut tree = BTreeMap::from([(7, old)]);
            let std::collections::btree_map::Entry::Occupied(slot) = tree.entry(7) else { unreachable!() };
            let entry = Entry::Occupied(OccupiedEntry::Large(slot));
            assert!(catch_unwind(AssertUnwindSafe(|| { entry.insert_entry(new); })).is_err());
            assert_eq!(tree[&7].id, 2);
            assert_eq!(*drops.borrow(), [1]);
            drop(tree);
        } else {
            let mut rows = VecDeque::from([(7, old)]);
            let entry = Entry::Occupied(OccupiedEntry::Small { map: &mut rows, idx: 0 });
            assert!(catch_unwind(AssertUnwindSafe(|| { entry.insert_entry(new); })).is_err());
            assert_eq!(rows[0].1.id, 2);
            assert_eq!(*drops.borrow(), [1]);
            drop(rows);
        }
        assert_eq!(*drops.borrow(), [1, 2]);
    }
}

#[test]
fn invalid_occupied_index_preserves_row_and_drops_incoming_value() {
    for idx in [1, usize::MAX] {
        let drops = RefCell::new(Vec::new());
        let value = |id| Value { id, drops: &drops, panic_on_drop: false };
        let mut rows = VecDeque::from([(7, value(1))]);
        let entry = Entry::Occupied(OccupiedEntry::Small { map: &mut rows, idx });
        assert!(catch_unwind(AssertUnwindSafe(|| { entry.insert_entry(value(2)); })).is_err());
        assert_eq!(*drops.borrow(), [2]);
        assert_eq!(rows[0].1.id, 1);
        drop(rows);
        assert_eq!(*drops.borrow(), [2, 1]);
    }
}
