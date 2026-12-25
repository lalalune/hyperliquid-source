//! `L1Map` storage and its insert, node #115 `base/src/l1_map/mod.rs`.
//! `entry` and the demotion policy are copied from `src/node115-base/src/l1_map.rs`.
pub mod entry;
pub mod iter;
use iter::Iter;

use entry::{Entry, OccupiedEntry, VacantEntry};
use std::collections::{btree_map, BTreeMap, VecDeque};

const SMALL_CAPACITY_THRESHOLD: usize = 64;

/// Sorted ring when small, tree when large.
pub enum L1Map<K, V> {
    Small(VecDeque<(K, V)>),
    Large(BTreeMap<K, V>),
}

impl<K: Ord, V> L1Map<K, V> {
    #[inline]
    pub fn insert(&mut self, key: K, value: V) -> Option<V> {
        match self.find(key) {
            Entry::Occupied(mut entry) => Some(entry.insert(value)),
            Entry::Vacant(entry) => {
                entry.insert(value);
                None
            }
        }
    }

    pub fn entry(&mut self, key: K) -> Entry<'_, K, V> {
        self.find(key)
    }
    #[inline]
    fn find(&mut self, key: K) -> Entry<'_, K, V> {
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

impl<K, V> Default for L1Map<K, V> {
    fn default() -> Self {
        Self::Small(VecDeque::new())
    }
}
impl<K: Ord, V> L1Map<K, V> {
    pub fn len(&self) -> usize {
        match self {
            Self::Small(d) => d.len(),
            Self::Large(m) => m.len(),
        }
    }
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
    pub fn get(&self, key: &K) -> Option<&V> {
        match self {
            Self::Small(d) => d
                .binary_search_by(|(k, _)| k.cmp(key))
                .ok()
                .and_then(|i| d.get(i).map(|(_, v)| v)),
            Self::Large(m) => m.get(key),
        }
    }
    pub fn get_mut(&mut self, key: &K) -> Option<&mut V> {
        match self {
            Self::Small(d) => d
                .binary_search_by(|(k, _)| k.cmp(key))
                .ok()
                .and_then(|i| d.get_mut(i).map(|(_, v)| v)),
            Self::Large(m) => m.get_mut(key),
        }
    }
    pub fn remove(&mut self, key: &K) -> Option<V> {
        let removed = match self {
            Self::Small(rows) => {
                let idx = rows.binary_search_by(|(k, _)| k.cmp(key)).ok()?;
                rows.remove(idx).map(|(_, value)| value)
            }
            Self::Large(tree) => tree.remove(key),
        };
        self.demote_if_small(Self::ENTRY_LIMIT / 2);
        removed
    }
}
impl<'a, K, V> IntoIterator for &'a L1Map<K, V> {
    type Item = (&'a K, &'a V);
    type IntoIter = Iter<'a, K, V>;
    fn into_iter(self) -> Iter<'a, K, V> { self.iter() }
}
impl<K, V> L1Map<K, V> {
    #[inline]
    pub fn iter(&self) -> Iter<'_, K, V> {
        Iter(match self {
            Self::Small(rows) => iter::Rows::Small(rows.iter()),
            Self::Large(rows) => iter::Rows::Large(rows.iter()),
        })
    }
}
impl<K, V> L1Map<K, V> {
    pub fn iter_mut(&mut self) -> iter::IterMut<'_, K, V> {
        iter::IterMut(match self {
            Self::Small(rows) => iter::RowsMut::Small(rows.iter_mut()),
            Self::Large(rows) => iter::RowsMut::Large(rows.iter_mut()),
        })
    }
}
