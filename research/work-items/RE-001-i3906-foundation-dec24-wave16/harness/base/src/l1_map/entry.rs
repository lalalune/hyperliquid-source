//! Entry views into [`super::L1Map`], node #115 `base/src/l1_map/entry.rs`.
//!
//! Panic locations fix two source positions: 60:13 and 64:17 carry the `VecDeque` index message, and rustc reports
//! the column of the opening bracket. `&map[idx].1` and `&mut map[idx].1` at one indent give exactly those columns.

use std::collections::{btree_map, VecDeque};

/// One key, present or absent.
pub enum Entry<'a, K, V> {
    Vacant(VacantEntry<'a, K, V>),
    Occupied(OccupiedEntry<'a, K, V>),
}

/// An absent key, with the ring position or tree edge where it belongs.
pub enum VacantEntry<'a, K, V> {
    Small {
        map: &'a mut VecDeque<(K, V)>,
        idx: usize,
        key: K,
    },
    Large(btree_map::VacantEntry<'a, K, V>),
}

/// A present key.
pub enum OccupiedEntry<'a, K, V> {
    Small {
        map: &'a mut VecDeque<(K, V)>,
        idx: usize,
    },
    Large(btree_map::OccupiedEntry<'a, K, V>),
}

impl<'a, K: Ord, V> Entry<'a, K, V> {
    pub fn or_insert(self, default: V) -> &'a mut V {
        match self {
            Self::Occupied(entry) => entry.into_mut(),
            Self::Vacant(entry) => entry.insert_entry(default).into_mut(),
        }
    }

    pub fn or_default(self) -> &'a mut V where V: Default {
        match self {
            Self::Occupied(entry) => entry.into_mut(),
            Self::Vacant(entry) => entry.insert_entry(V::default()).into_mut(),
        }
    }

    pub fn or_insert_with<F: FnOnce() -> V>(self, make: F) -> &'a mut V {
        match self {
            Self::Occupied(entry) => entry.into_mut(),
            Self::Vacant(entry) => entry.insert_entry(make()).into_mut(),
        }
    }
}

// The two helpers below must stay on lines 60 and 64: rebuild.py compares their panic locations with the node.
// Why they are helpers that index the ring:
impl<'a, K, V> OccupiedEntry<'a, K, V> {
    fn row(map: &VecDeque<(K, V)>, idx: usize) -> &V {
        &map[idx].1
    }

    fn row_mut(map: &mut VecDeque<(K, V)>, idx: usize) -> &mut V {
        &mut map[idx].1
    }
}

impl<'a, K: Ord, V> OccupiedEntry<'a, K, V> {
    pub fn get(&self) -> &V {
        match self {
            Self::Small { map, idx } => Self::row(map, *idx),
            Self::Large(entry) => entry.get(),
        }
    }

    #[inline(always)]
    pub fn get_mut(&mut self) -> &mut V {
        match self {
            Self::Small { map, idx } => Self::row_mut(map, *idx),
            Self::Large(entry) => entry.get_mut(),
        }
    }

    #[inline(always)]
    pub fn into_mut(self) -> &'a mut V {
        match self {
            Self::Small { map, idx } => Self::row_mut(map, idx),
            Self::Large(entry) => entry.into_mut(),
        }
    }

    /// Remove the row and return it.
    pub fn remove_entry(self) -> (K, V) {
        match self {
            Self::Small { map, idx } => map.remove(idx).expect("occupied entry index"),
            Self::Large(entry) => entry.remove_entry(),
        }
    }

    /// Apply a function to the value.
    pub fn read<R>(&self, f: impl FnOnce(&V) -> R) -> R {
        match self {
            Self::Small { map, idx } => f(Self::row(map, *idx)),
            Self::Large(entry) => f(entry.get()),
        }
    }

    /// Replace the value and return the previous one.
    pub fn insert(&mut self, value: V) -> V {
        std::mem::replace(self.get_mut(), value)
    }
}

impl<'a, K: Ord, V> VacantEntry<'a, K, V> {
    #[inline(always)]
    pub fn insert(self, value: V) {
        self.add(value);
    }

    fn add(self, value: V) {
        let entry = match self {
            Self::Small { map, idx, key } => {
                map.insert(idx, (key, value));
                &mut OccupiedEntry::Small { map, idx }
            }
            Self::Large(edge) => &mut OccupiedEntry::Large(edge.insert_entry(value)),
        };
        entry.get_mut();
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
