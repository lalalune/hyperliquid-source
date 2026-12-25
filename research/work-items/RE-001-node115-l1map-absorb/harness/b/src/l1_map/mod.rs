//! `L1Map` storage, its insert and the merge of a whole map, node #115 `base/src/l1_map/mod.rs`.
//! `entry` and the demotion policy are copied from `src/node115-base/src/l1_map.rs`.
pub mod entry;

use entry::{Entry, OccupiedEntry, VacantEntry};
use std::collections::{btree_map, vec_deque, BTreeMap, VecDeque};

const SMALL_CAPACITY_THRESHOLD: usize = 64;

/// Sorted ring when small, tree when large.
pub enum L1Map<K, V> {
    Small(VecDeque<(K, V)>),
    Large(BTreeMap<K, V>),
}

impl<K: Ord, V> L1Map<K, V> {
    /// Move every row of another map into this one, in key order (0x4d52b60).
    pub fn absorb(&mut self, other: Self) {
        for (key, value) in other {
            self.insert(key, value);
        }
    }

    pub fn insert(&mut self, key: K, value: V) -> Option<V> {
        match self.entry(key) {
            Entry::Occupied(mut entry) => Some(entry.insert(value)),
            Entry::Vacant(entry) => {
                entry.insert(value);
                None
            }
        }
    }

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
                Err(idx) => Entry::Vacant(VacantEntry::Small {
                    map: rows,
                    idx,
                    key,
                }),
            },
            Self::Large(tree) => match tree.entry(key) {
                btree_map::Entry::Vacant(entry) => Entry::Vacant(VacantEntry::Large(entry)),
                btree_map::Entry::Occupied(entry) => Entry::Occupied(OccupiedEntry::Large(entry)),
            },
        }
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
        if let Self::Large(tree) = self {
            if tree.len() < minimum {
                *self = Self::Small(std::mem::take(tree).into_iter().collect());
            }
        }
    }
}

/// Rows of an owned map, in key order.
pub enum IntoIter<K, V> {
    Small(vec_deque::IntoIter<(K, V)>),
    Large(btree_map::IntoIter<K, V>),
}

impl<K, V> Iterator for IntoIter<K, V> {
    type Item = (K, V);

    fn next(&mut self) -> Option<(K, V)> {
        match self {
            Self::Small(rows) => rows.next(),
            Self::Large(rows) => rows.next(),
        }
    }
}

impl<K, V> IntoIterator for L1Map<K, V> {
    type Item = (K, V);
    type IntoIter = IntoIter<K, V>;

    fn into_iter(self) -> IntoIter<K, V> {
        match self {
            Self::Small(rows) => IntoIter::Small(rows.into_iter()),
            Self::Large(rows) => IntoIter::Large(rows.into_iter()),
        }
    }
}
