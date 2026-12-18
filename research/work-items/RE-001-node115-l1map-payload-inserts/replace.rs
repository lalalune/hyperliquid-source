//! MIT. Replacement and vacant insertion with a 112-byte owned value.
#![allow(dead_code)]
#[path = "entry.rs"]
mod l1_map;
use l1_map::{Entry, OccupiedEntry};

#[derive(Debug, PartialEq)]
pub struct V(String, String, Option<String>, Vec<String>, [u64; 2]);

#[unsafe(no_mangle)]
pub fn add(e: Entry<'_, u64, V>, value: V) -> OccupiedEntry<'_, u64, V> {
    e.insert_entry(value)
}

pub fn keep() {
    std::hint::black_box(add as *const ());
}

#[cfg(test)]
mod tests {
    use super::*;
    use l1_map::VacantEntry;
    use std::collections::{BTreeMap, VecDeque, btree_map};

    fn row(n: u64) -> V {
        V(
            n.to_string(),
            String::new(),
            (n % 2 == 0).then(|| n.to_string()),
            vec![n.to_string(), String::new()],
            [n, n],
        )
    }

    #[test]
    fn ring_both_paths() {
        assert_eq!(size_of::<V>(), 112);
        assert_eq!(size_of::<(u64, V)>(), 120);
        let mut map: VecDeque<_> = (0..8).map(|i| (i, row(i))).collect();
        for i in 8..11 {
            map.pop_front();
            map.push_back((i, row(i)));
        }
        assert!(!map.as_slices().1.is_empty());
        let idx = map.len() - 1;
        let e = Entry::Occupied(OccupiedEntry::Small { map: &mut map, idx });
        *add(e, row(12)).get_mut() = row(13);
        assert_eq!(map[idx], (10, row(13)));
        let e = Entry::Vacant(VacantEntry::Small {
            map: &mut map,
            idx: 0,
            key: 0,
        });
        assert_eq!(add(e, row(14)).get_mut(), &row(14));
        assert_eq!(map.len(), 9);
        assert_eq!(map[0], (0, row(14)));
        assert_eq!(map[8], (10, row(13)));
    }

    #[test]
    fn tree_both_paths() {
        let mut tree = BTreeMap::new();
        for k in (0..64).chain([u64::MAX, 0, u64::MAX]) {
            let e = match tree.entry(k) {
                btree_map::Entry::Vacant(v) => Entry::Vacant(VacantEntry::Large(v)),
                btree_map::Entry::Occupied(o) => Entry::Occupied(OccupiedEntry::Large(o)),
            };
            let mut occupied = add(e, row(k));
            assert_eq!(occupied.get_mut(), &row(k));
            *occupied.get_mut() = row(100);
            assert_eq!(tree[&k], row(100));
        }
        assert_eq!(tree.len(), 65);
    }

    #[test]
    fn at_len_rejects_and_drops_incoming_once() {
        use std::cell::Cell;
        struct Count<'a>(&'a Cell<u32>);
        impl Drop for Count<'_> {
            fn drop(&mut self) {
                self.0.set(self.0.get() + 1);
            }
        }
        let drops = Cell::new(0);
        let mut map = VecDeque::from([(1u64, Count(&drops))]);
        let r = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let e = Entry::Occupied(OccupiedEntry::Small {
                map: &mut map,
                idx: 1,
            });
            e.insert_entry(Count(&drops));
        }));
        assert!(r.is_err());
        assert_eq!(drops.get(), 1);
        assert_eq!(map.len(), 1);
        drop(map);
        assert_eq!(drops.get(), 2);
    }
}

// A second reservation path lets ThinLTO specialize grow_one for the row layout.
#[unsafe(no_mangle)]
pub fn reserve_rows(rows: &mut Vec<(u64, V)>, additional: usize) {
    rows.reserve(additional);
}
