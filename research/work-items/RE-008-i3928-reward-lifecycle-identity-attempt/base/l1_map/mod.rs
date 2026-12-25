//! Node #115 `base/src/l1_map` hybrid small-`VecDeque` / large-`BTreeMap` map
//! and `Entry` / `VacantEntry` / `OccupiedEntry` API.
//!
//! Binary-grounded against 79 relocation-qualified `base/src/l1_map/entry.rs` FDEs
//! (`19,901 B`) and `.rodata` panic strings `"Out of bounds access"` (`0x5ee15f`)
//! and `"occupied entry index"` (`0x5ee173`).

use std::collections::{btree_map, BTreeMap, VecDeque};
mod entry;
pub use entry::*;

/// Compact rows switch to tree storage on a miss at this length.
pub const SMALL_CAPACITY_THRESHOLD: usize = 64;
/// Compact rows switch back to a sorted ring below this length.
const MIN_TREE_LEN: usize = 32;

/// Hybrid sorted map backed by `VecDeque<(K, V)>` when small and `BTreeMap<K, V>` when large.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum L1Map<K, V> {
    Small(VecDeque<(K, V)>),
    Large(BTreeMap<K, V>),
}

impl<K, V> Default for L1Map<K, V> {
    fn default() -> Self {
        Self::Small(VecDeque::new())
    }
}


impl<K: Ord, V> L1Map<K, V> {
    #[must_use]
    pub fn new() -> Self {
        Self::Small(VecDeque::new())
    }

    #[must_use]
    pub fn len(&self) -> usize {
        match self {
            Self::Small(deque) => deque.len(),
            Self::Large(map) => map.len(),
        }
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    #[must_use]
    pub fn is_large(&self) -> bool {
        matches!(self, Self::Large(_))
    }

    #[inline]
    pub fn contains_key(&self, key: &K) -> bool {
        match self {
            Self::Small(rows) => rows.binary_search_by(|(k, _)| k.cmp(key)).is_ok(),
            Self::Large(rows) => rows.contains_key(key),
        }
    }
    #[inline]
    pub fn last(&self) -> Option<(&K, &V)> {
        match self {
            Self::Small(rows) => rows.back().map(|(k, v)| (k, v)),
            Self::Large(tree) => tree.last_key_value(),
        }
    }
    #[inline]
    pub fn get(&self, key: &K) -> Option<&V> {
        match self {
            Self::Small(deque) => deque
                .binary_search_by(|(k, _)| k.cmp(key))
                .ok()
                .and_then(|idx| deque.get(idx).map(|(_, v)| v)),
            Self::Large(map) => map.get(key),
        }
    }

    pub fn get_mut(&mut self, key: &K) -> Option<&mut V> {
        match self {
            Self::Small(deque) => deque
                .binary_search_by(|(k, _)| k.cmp(key))
                .ok()
                .and_then(|idx| deque.get_mut(idx).map(|(_, v)| v)),
            Self::Large(map) => map.get_mut(key),
        }
    }

    /// Node #115 insert family. The entry crosses one by-value call before its arms run.
    #[inline]
    pub fn insert(&mut self, key: K, value: V) -> Option<V> {
        match self.entry(key) {
            Entry::Vacant(entry) => { entry.insert(value); None }
            Entry::Occupied(mut entry) => Some(entry.insert(value)),
        }
    }

    /// Node #115 0x2dcd040. OccupiedEntry::remove_entry cannot switch representations.
    /// Direct removal rechecks tree size even when the tree had no such key.
    // RE-001-node115-p06-address-map-remove: #115 0x3bf12b0 has this body inlined.
    #[inline]
    pub fn remove(&mut self, key: &K) -> Option<V> {
        let removed = match self {
            Self::Small(rows) => {
                let idx = rows.binary_search_by(|(k, _)| k.cmp(key)).ok()?;
                rows.remove(idx).map(|(_, value)| value)
            }
            Self::Large(tree) => tree.remove(key),
        };
        self.demote_if_small(MIN_TREE_LEN);
        removed
    }

    #[inline]
    pub fn entry(&mut self, key: K) -> Entry<'_, K, V> {
        self.demote_if_small(Self::ENTRY_LIMIT / 2);

        let position = if let Self::Small(rows) = self {
            let position = rows.binary_search_by(|(k, _)| k.cmp(&key));
            if position.is_err() && rows.len() >= Self::ENTRY_LIMIT {
                *self = Self::Large(std::mem::take(rows).into_iter().collect());
            }
            Some(position)
        } else {
            None
        };

        match self {
            Self::Small(rows) => match position.expect("compact map was searched") {
                Ok(idx) => Entry::Occupied(OccupiedEntry::Small { map: rows, idx }),
                Err(idx) => Entry::Vacant(VacantEntry::Small { map: rows, idx, key }),
            },
            Self::Large(tree) => match tree.entry(key) {
                btree_map::Entry::Vacant(entry) => Entry::Vacant(VacantEntry::Large(entry)),
                btree_map::Entry::Occupied(entry) => Entry::Occupied(OccupiedEntry::Large(entry)),
            },
        }
    }
}

/// Borrow the sorted rows without converting storage. The two backing iterators
/// correspond to the branches in the #115 weight fold at 0x422e280.
pub enum Iter<'a, K, V> {
    Small(std::collections::vec_deque::Iter<'a, (K, V)>),
    Large(btree_map::Iter<'a, K, V>),
}

impl<'a, K, V> Iterator for Iter<'a, K, V> {
    type Item = (&'a K, &'a V);

    fn next(&mut self) -> Option<Self::Item> {
        match self {
            Self::Small(rows) => rows.next().map(|(key, value)| (key, value)),
            Self::Large(rows) => rows.next(),
        }
    }

    // The child-peer sequence writer at 0x504582c uses the remaining
    // lengths of both ring spans or the tree iterator's remaining count.
    #[inline]
    fn size_hint(&self) -> (usize, Option<usize>) {
        match self {
            Self::Small(rows) => rows.size_hint(),
            Self::Large(rows) => rows.size_hint(),
        }
    }
}

impl<K, V> L1Map<K, V> {
    pub fn iter(&self) -> Iter<'_, K, V> {
        match self {
            Self::Small(rows) => Iter::Small(rows.iter()),
            Self::Large(rows) => Iter::Large(rows.iter()),
        }
    }
}

impl<'a, K, V> IntoIterator for &'a L1Map<K, V> {
    type Item = (&'a K, &'a V);
    type IntoIter = Iter<'a, K, V>;

    fn into_iter(self) -> Self::IntoIter {
        self.iter()
    }
}

impl<K, V> L1Map<K, V> {
    // #115 0x4dc29d0 still uses 64/32 for a 248-byte row. At 272 bytes
    // (0x2db0e70 and 0x4dca560) a miss promotes even an empty ring and
    // a tree stays a tree. The wider observed layouts agree. Keep the
    // compact policy in the unresolved interval between those witnesses.
    const ENTRY_LIMIT: usize = if std::mem::size_of::<(K, V)>() >= 272 {
        0
    } else {
        SMALL_CAPACITY_THRESHOLD
    };

    #[inline]
    fn demote_if_small(&mut self, minimum: usize) {
        if let Self::Large(tree) = self
            && tree.len() < minimum
        {
            *self = Self::Small(std::mem::take(tree).into_iter().collect());
        }
    }
}

impl<K: Ord, V> L1Map<K, V> {
    /// Build from unordered rows, rejecting duplicate keys after sorting.
    /// At 0x2da0580 a compact map retains at most 64 rows. For the wide
    /// case at 0x2dacaf0 only an empty input keeps the ring representation.
    #[must_use]
    pub fn from_unique_rows(mut rows: Vec<(K, V)>) -> Option<Self> {
        rows.sort_by(|a, b| a.0.cmp(&b.0));
        if rows.windows(2).any(|pair| pair[0].0 == pair[1].0) {
            return None;
        }
        Some(Self::from_sorted_unique(rows))
    }

    #[inline]
    fn from_sorted_unique(rows: Vec<(K, V)>) -> Self {
        if rows.len() > Self::ENTRY_LIMIT {
            Self::Large(rows.into_iter().collect())
        } else {
            let mut ring = VecDeque::from(rows);
            ring.shrink_to_fit();
            Self::Small(ring)
        }
    }
}

pub enum IntoIter<K, V> {
    Small(std::collections::vec_deque::IntoIter<(K, V)>),
    Large(btree_map::IntoIter<K, V>),
}
impl<K, V> Iterator for IntoIter<K, V> {
    type Item = (K, V);
    #[inline]
    fn next(&mut self) -> Option<Self::Item> {
        match self {
            Self::Small(rows) => rows.next(),
            Self::Large(rows) => rows.next(),
        }
    }
    #[inline]
    fn size_hint(&self) -> (usize, Option<usize>) {
        match self {
            Self::Small(rows) => rows.size_hint(),
            Self::Large(rows) => rows.size_hint(),
        }
    }
}
impl<K, V> IntoIterator for L1Map<K, V> {
    type Item = (K, V);
    type IntoIter = IntoIter<K, V>;
    #[inline]
    fn into_iter(self) -> IntoIter<K, V> {
        match self {
            Self::Large(rows) => IntoIter::Large(rows.into_iter()),
            Self::Small(rows) => IntoIter::Small(rows.into_iter()),
        }
    }
}
