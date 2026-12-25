// SPDX-License-Identifier: MIT
//! The compact/tree map of `RE-004-node115-set-referrer`. An occupied row is replaced
//! through `get_mut`, and a vacant one is filled by a separate `insert_entry`.
//! The behaviour is the same; the inline attributes are reproduction conditions.
use std::borrow::Borrow;
use std::collections::{BTreeMap, VecDeque, btree_map};

/// A miss at this length moves compact rows to a tree.
const ENTRY_LIMIT: usize = 64;
/// A tree shorter than this goes back to compact rows.
const MIN_TREE_LEN: usize = 32;

#[derive(Debug)]
pub enum L1Map<K, V> {
    Small(VecDeque<(K, V)>),
    Large(BTreeMap<K, V>),
}

impl<K, V> Default for L1Map<K, V> {
    fn default() -> Self {
        Self::Small(VecDeque::new())
    }
}

pub enum Entry<'a, K, V> {
    Vacant(VacantEntry<'a, K, V>),
    Occupied(OccupiedEntry<'a, K, V>),
}

pub enum VacantEntry<'a, K, V> {
    Small {
        map: &'a mut VecDeque<(K, V)>,
        idx: usize,
        key: K,
    },
    Large(btree_map::VacantEntry<'a, K, V>),
}

pub enum OccupiedEntry<'a, K, V> {
    Small {
        map: &'a mut VecDeque<(K, V)>,
        idx: usize,
    },
    Large(btree_map::OccupiedEntry<'a, K, V>),
}

impl<K: Ord, V> L1Map<K, V> {
    #[inline]
    pub fn get<Q: Ord + ?Sized>(&self, key: &Q) -> Option<&V>
    where
        K: Borrow<Q>,
    {
        match self {
            Self::Small(rows) => {
                let idx = rows.binary_search_by(|(k, _)| k.borrow().cmp(key)).ok()?;
                rows.get(idx).map(|(_, value)| value)
            }
            Self::Large(tree) => tree.get(key),
        }
    }

    #[inline]
    pub fn get_mut<Q: Ord + ?Sized>(&mut self, key: &Q) -> Option<&mut V>
    where
        K: Borrow<Q>,
    {
        match self {
            Self::Small(rows) => {
                let idx = rows.binary_search_by(|(k, _)| k.borrow().cmp(key)).ok()?;
                rows.get_mut(idx).map(|(_, value)| value)
            }
            Self::Large(tree) => tree.get_mut(key),
        }
    }

    pub fn len(&self) -> usize {
        match self {
            Self::Small(rows) => rows.len(),
            Self::Large(tree) => tree.len(),
        }
    }

    #[inline]
    pub fn insert(&mut self, key: K, value: V) -> Option<V> {
        match self.entry(key) {
            Entry::Vacant(entry) => {
                entry.insert(value);
                None
            }
            Entry::Occupied(mut entry) => Some(std::mem::replace(entry.get_mut(), value)),
        }
    }

    #[inline]
    pub fn remove(&mut self, key: &K) -> Option<V> {
        let removed = match self {
            Self::Small(rows) => {
                let idx = rows.binary_search_by(|(k, _)| k.cmp(key)).ok()?;
                rows.remove(idx).map(|(_, value)| value)
            }
            Self::Large(tree) => tree.remove(key),
        };
        self.demote_if_small();
        removed
    }

    #[inline]
    pub fn entry(&mut self, key: K) -> Entry<'_, K, V> {
        self.demote_if_small();

        let position = if let Self::Small(rows) = self {
            let position = rows.binary_search_by(|(k, _)| k.cmp(&key));
            if position.is_err() && rows.len() >= ENTRY_LIMIT {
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

    #[inline]
    fn demote_if_small(&mut self) {
        if let Self::Large(tree) = self
            && tree.len() < MIN_TREE_LEN
        {
            *self = Self::Small(std::mem::take(tree).into_iter().collect());
        }
    }
}

/// The bounds check shared by an existing row and a new one.
#[inline]
fn row_value<'a, K, V>(map: &'a mut VecDeque<(K, V)>, idx: usize) -> &'a mut V {
    &mut map.get_mut(idx).expect("Out of bounds access").1
}

impl<'a, K: Ord, V> OccupiedEntry<'a, K, V> {
    pub fn get_mut(&mut self) -> &mut V {
        match self {
            Self::Small { map, idx } => row_value(map, *idx),
            Self::Large(entry) => entry.get_mut(),
        }
    }
    pub fn into_mut(self) -> &'a mut V {
        match self {
            Self::Small { map, idx } => row_value(map, idx),
            Self::Large(entry) => entry.into_mut(),
        }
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

impl<'a, K: Ord, V: Default> Entry<'a, K, V> {
    pub fn or_default(self) -> &'a mut V {
        match self {
            Self::Vacant(entry) => entry.insert(V::default()),
            Self::Occupied(entry) => entry.into_mut(),
        }
    }
}
