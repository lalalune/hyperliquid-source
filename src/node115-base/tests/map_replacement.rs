//! Ownership on the normal and unwind edges of #115 0x24252e0.
use node115_base::l1_map::{Entry, L1Map, OccupiedEntry};
use std::{
    collections::VecDeque,
    panic::{catch_unwind, AssertUnwindSafe},
    sync::{Arc, Weak},
};

struct Owners {
    shared: Arc<Vec<u8>>,
    rows: Vec<Arc<Vec<u8>>>,
}

fn owners() -> (Owners, Weak<Vec<u8>>) {
    let shared = Arc::new(vec![1, 2]);
    let witness = Arc::downgrade(&shared);
    let rows = vec![shared.clone(), shared.clone()];
    (Owners { shared, rows }, witness)
}

#[test]
fn replacement_transfers_old_owners_and_keeps_new_ones_in_map() {
    for n in [4, 65] {
        let mut map = L1Map::new();
        for i in 0..n {
            map.insert(i, owners().0);
        }
        assert_eq!(map.is_large(), n == 65);
        let old = Arc::downgrade(&map.get(&2).unwrap().shared);
        let (incoming, new) = owners();
        let Entry::Occupied(mut slot) = map.entry(2) else {
            panic!("existing key");
        };
        let prior = slot.insert(incoming);
        assert_eq!((old.strong_count(), new.strong_count()), (3, 3));
        assert!(old.ptr_eq(&Arc::downgrade(&prior.rows[0])));
        assert!(new.ptr_eq(&Arc::downgrade(&slot.get().shared)));
        drop(prior);
        assert_eq!(old.strong_count(), 0);
        assert_eq!(map.len(), n);
        assert_eq!(new.strong_count(), 3);
        drop(map);
        assert_eq!(new.strong_count(), 0);
    }
}

#[test]
fn invalid_index_unwinds_only_the_incoming_owners() {
    let (resident, old) = owners();
    let mut map = VecDeque::from([(2, resident)]);
    for idx in [1, usize::MAX] {
        let (incoming, new) = owners();
        let mut slot = OccupiedEntry::Small { map: &mut map, idx };
        let error = catch_unwind(AssertUnwindSafe(|| slot.insert(incoming)))
            .err()
            .unwrap();
        assert_eq!(
            error.downcast_ref::<String>().unwrap(),
            "Out of bounds access"
        );
        assert_eq!((new.strong_count(), old.strong_count()), (0, 3));
        assert!(old.ptr_eq(&Arc::downgrade(&map[0].1.shared)));
    }
}
