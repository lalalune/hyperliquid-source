//! Entry subset adapted from src/node115-base/src/l1_map.rs (MIT).
//! Keep the supplied representation fixed. Promotion and demotion belong
//! to the out-of-line entry lookup and are outside the measured body.
use std::collections::{BTreeMap, VecDeque, btree_map};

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

/// Entry view into an `L1Map<K, V>` mirroring node #115 `base/src/l1_map/entry.rs`.
pub enum Entry<'a, K, V> {
    Vacant(VacantEntry<'a, K, V>),
    Occupied(OccupiedEntry<'a, K, V>),
}

/// Vacant entry view into `L1Map<K, V>`.
pub enum VacantEntry<'a, K, V> {
    Small {
        map: &'a mut VecDeque<(K, V)>,
        idx: usize,
        key: K,
    },
    Large(btree_map::VacantEntry<'a, K, V>),
}

/// Occupied entry view into `L1Map<K, V>`.
pub enum OccupiedEntry<'a, K, V> {
    Small {
        map: &'a mut VecDeque<(K, V)>,
        idx: usize,
    },
    Large(btree_map::OccupiedEntry<'a, K, V>),
}

impl<K: Ord, V> L1Map<K, V> {
    #[inline(never)]
    pub(crate) fn entry(&mut self, key: K) -> Entry<'_, K, V> {
        match self {
            Self::Small(rows) => match rows.binary_search_by(|(k, _)| k.cmp(&key)) {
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

impl<'a, K: Ord, V> OccupiedEntry<'a, K, V> {
    pub fn into_mut(self) -> &'a mut V {
        match self {
            // Binding the index first shares its load with the tree path.
            Self::Small { idx, map } => small_mut(map, idx),
            Self::Large(entry) => entry.into_mut(),
        }
    }
}

impl<'a, K: Ord, V> VacantEntry<'a, K, V> {
    /// Insert the value and borrow it in place.
    pub fn insert(self, value: V) -> &'a mut V {
        self.insert_entry(value).into_mut()
    }

    pub fn insert_entry(self, value: V) -> OccupiedEntry<'a, K, V> {
        match self {
            Self::Small { map, idx, key } => {
                map.insert(idx, (key, value));
                OccupiedEntry::Small { map, idx }
            }
            Self::Large(entry) => OccupiedEntry::Large(entry.insert_entry(value)),
        }
    }
}

impl<'a, K: Ord, V> Entry<'a, K, V> {
    pub fn or_insert(self, default: V) -> &'a mut V {
        match self {
            Self::Occupied(entry) => entry.into_mut(),
            Self::Vacant(entry) => entry.insert_entry(default).into_mut(),
        }
    }

    /// Compute a value only when the key is absent.
    #[inline]
    pub fn or_insert_with<F: FnOnce() -> V>(self, make_value: F) -> &'a mut V {
        match self {
            Self::Occupied(entry) => entry.into_mut(),
            Self::Vacant(entry) => entry.insert(make_value()),
        }
    }
}

pub fn small_mut<K, V>(rows: &mut VecDeque<(K, V)>, idx: usize) -> &mut V {
    &mut rows.get_mut(idx).expect("Out of bounds access").1
}
