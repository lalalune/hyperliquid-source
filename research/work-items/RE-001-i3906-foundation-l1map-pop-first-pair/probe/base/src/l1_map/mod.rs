//! A sorted map: a deque up to 64 entries, a B-tree above. It returns to a deque below 32.
use std::collections::{BTreeMap, VecDeque};

mod entry;
use entry::Entry;

const MAX_SMALL: usize = 64;
#[cfg(not(feature = "control_min_large_16"))]
const MIN_LARGE: usize = 32;
#[cfg(feature = "control_min_large_16")]
const MIN_LARGE: usize = 16;

pub struct L1Map<K, V> {
    entries: Entries<K, V>,
}

enum Entries<K, V> {
    Small(VecDeque<(K, V)>),
    Large(BTreeMap<K, V>),
}

impl<K, V> Default for L1Map<K, V> {
    fn default() -> Self {
        Self { entries: Entries::Small(VecDeque::new()) }
    }
}

impl<K: Ord, V> L1Map<K, V> {
    pub fn len(&self) -> usize {
        match &self.entries {
            Entries::Small(rows) => rows.len(),
            Entries::Large(tree) => tree.len(),
        }
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    pub fn clear(&mut self) {
        *self = Self::default();
    }

    pub fn remove<Q>(&mut self, key: &Q) -> Option<V>
    where
        K: std::borrow::Borrow<Q>,
        Q: Ord + ?Sized,
    {
        let removed = match &mut self.entries {
            Entries::Small(rows) => {
                let idx = rows.binary_search_by(|(k, _)| k.borrow().cmp(key)).ok()?;
                rows.remove(idx).map(|(_, v)| v)
            }
            Entries::Large(tree) => tree.remove(key),
        };
        self.shrink();
        removed
    }

    pub fn pop_first(&mut self) -> Option<(K, V)> {
        let first = match &mut self.entries {
            Entries::Small(rows) => rows.pop_front(),
            Entries::Large(tree) => tree.pop_first(),
        };
        self.shrink();
        first
    }

    pub fn insert(&mut self, key: K, value: V) -> Option<V> {
        match self.entry(key) {
            Entry::Occupied(entry) => Some(entry.insert(value)),
            Entry::Vacant(entry) => {
                entry.insert(value);
                None
            }
        }
    }

    fn shrink(&mut self) {
        if let Entries::Large(tree) = &mut self.entries {
            if tree.len() < MIN_LARGE {
                self.entries = Entries::Small(std::mem::take(tree).into_iter().collect());
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pop_first_empty_and_small_sorted_order() {
        let mut m: L1Map<u64, u64> = L1Map::default();
        assert!(m.is_empty());
        assert_eq!(m.pop_first(), None);

        assert_eq!(m.insert(30, 300), None);
        assert_eq!(m.insert(10, 100), None);
        assert_eq!(m.insert(20, 200), None);
        assert_eq!(m.insert(20, 202), Some(200));
        assert_eq!(m.len(), 3);
        assert!(matches!(m.entries, Entries::Small(_)));

        assert_eq!(m.pop_first(), Some((10, 100)));
        assert_eq!(m.pop_first(), Some((20, 202)));
        assert_eq!(m.pop_first(), Some((30, 300)));
        assert_eq!(m.pop_first(), None);
        assert!(m.is_empty());
    }

    #[test]
    fn pop_first_promotes_above_64_and_demotes_below_32() {
        let mut m: L1Map<u64, u64> = L1Map::default();
        for k in (0u64..80).rev() {
            assert_eq!(m.insert(k, k * 10), None);
        }
        assert_eq!(m.len(), 80);
        assert!(matches!(m.entries, Entries::Large(_)));

        // Pop 0..48 (48 items) -> 32 remain, still Large
        for expected in 0u64..48 {
            assert_eq!(m.pop_first(), Some((expected, expected * 10)));
        }
        assert_eq!(m.len(), 32);
        assert!(matches!(m.entries, Entries::Large(_)));

        // Pop key 48 -> 31 remain (< MIN_LARGE=32), must demote to Small
        assert_eq!(m.pop_first(), Some((48, 480)));
        assert_eq!(m.len(), 31);
        assert!(matches!(m.entries, Entries::Small(_)));

        // Remaining keys 49..80 come out strictly sorted
        for expected in 49u64..80 {
            assert_eq!(m.pop_first(), Some((expected, expected * 10)));
        }
        assert_eq!(m.pop_first(), None);
        assert!(m.is_empty());
    }

    #[test]
    fn clear_resets_large_map_to_empty_small() {
        let mut m: L1Map<u64, u64> = L1Map::default();
        for k in 0u64..70 {
            m.insert(k, k);
        }
        assert!(matches!(m.entries, Entries::Large(_)));
        m.clear();
        assert!(m.is_empty());
        assert!(matches!(m.entries, Entries::Small(_)));
        assert_eq!(m.pop_first(), None);
    }

    #[test]
    fn remove_missing_small_and_demotes_below_32() {
        let mut m: L1Map<u64, u64> = L1Map::default();
        assert_eq!(m.remove(&1), None);
        for k in 0u64..70 {
            m.insert(k, k * 2);
        }
        assert!(matches!(m.entries, Entries::Large(_)));
        for k in 0u64..39 {
            assert_eq!(m.remove(&k), Some(k * 2));
        }
        assert_eq!(m.len(), 31);
        assert!(matches!(m.entries, Entries::Small(_)));
        assert_eq!(m.remove(&39), Some(78));
        assert_eq!(m.remove(&39), None);
        assert_eq!(m.len(), 30);
    }
}
