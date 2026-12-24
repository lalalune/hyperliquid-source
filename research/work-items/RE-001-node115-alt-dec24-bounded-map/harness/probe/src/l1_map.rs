//! `base/src/l1_map`, reduced to what the bounded map uses: a sorted ring for few rows, a tree above that.
//! Same behaviour as src/node115-base/src/l1_map.rs. The entry methods carry no inline attribute, sit in their own
//! module (`entry.rs` in the target's panic locations) and share one bounds check.
pub use entry::Entry;
use entry::{OccupiedEntry, VacantEntry};
use std::collections::{btree_map, BTreeMap, VecDeque};

pub enum L1Map<K, V> {
    Small(VecDeque<(K, V)>),
    Large(BTreeMap<K, V>),
}

impl<K, V> L1Map<K, V> {
    /// Rows of 272 bytes and more keep a ring only when empty.
    const ENTRY_LIMIT: usize = if std::mem::size_of::<(K, V)>() >= 272 { 0 } else { 64 };

    fn demote_if_small(&mut self, minimum: usize) {
        if let Self::Large(tree) = self
            && tree.len() < minimum
        {
            *self = Self::Small(std::mem::take(tree).into_iter().collect());
        }
    }
}

impl<K: Ord, V> L1Map<K, V> {
    pub fn insert(&mut self, key: K, value: V) -> Option<V> {
        match self.entry(key) {
            Entry::Occupied(entry) => Some(entry.insert(value)),
            Entry::Vacant(entry) => {
                entry.insert(value);
                None
            }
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

pub mod entry {
    use std::collections::{btree_map, VecDeque};

    pub enum Entry<'a, K, V> {
        Vacant(VacantEntry<'a, K, V>),
        Occupied(OccupiedEntry<'a, K, V>),
    }

    pub enum VacantEntry<'a, K, V> {
        Small { map: &'a mut VecDeque<(K, V)>, idx: usize, key: K },
        Large(btree_map::VacantEntry<'a, K, V>),
    }

    pub enum OccupiedEntry<'a, K, V> {
        Small { map: &'a mut VecDeque<(K, V)>, idx: usize },
        Large(btree_map::OccupiedEntry<'a, K, V>),
    }

    /// The one bounds check behind every mutable borrow of a ring row.
    fn row_value<K, V>(map: &mut VecDeque<(K, V)>, idx: usize) -> &mut V {
        &mut map.get_mut(idx).expect("Out of bounds access").1
    }

    impl<'a, K: Ord, V> OccupiedEntry<'a, K, V> {
        pub fn into_mut(self) -> &'a mut V {
            match self {
                Self::Small { map, idx } => row_value(map, idx),
                Self::Large(entry) => entry.into_mut(),
            }
        }

        /// Replace the value and return the previous one.
        pub fn insert(self, value: V) -> V {
            std::mem::replace(self.into_mut(), value)
        }
    }

    impl<'a, K: Ord, V> VacantEntry<'a, K, V> {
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
}
