//! Entry views into [`super::L1Map`], node #115 `base/src/l1_map/entry.rs`.
//! Only the other users of the map call these; no function here is part of the rebuilt window.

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
            Self::Vacant(entry) => entry.insert(default),
        }
    }

    pub fn or_insert_with<F: FnOnce() -> V>(self, make: F) -> &'a mut V {
        match self {
            Self::Occupied(entry) => entry.into_mut(),
            Self::Vacant(entry) => entry.insert(make()),
        }
    }
}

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

    pub fn get_mut(&mut self) -> &mut V {
        match self {
            Self::Small { map, idx } => Self::row_mut(map, *idx),
            Self::Large(entry) => entry.get_mut(),
        }
    }

    pub fn into_mut(self) -> &'a mut V {
        match self {
            Self::Small { map, idx } => Self::row_mut(map, idx),
            Self::Large(entry) => entry.into_mut(),
        }
    }

    /// Replace the value and return the previous one.
    pub fn insert(&mut self, value: V) -> V {
        std::mem::replace(self.get_mut(), value)
    }
}

impl<'a, K: Ord, V> VacantEntry<'a, K, V> {
    pub fn insert(self, value: V) -> &'a mut V {
        self.insert_entry(value).into_mut()
    }

    pub fn insert_entry(self, value: V) -> OccupiedEntry<'a, K, V> {
        let (map, idx, key) = match self {
            Self::Large(entry) => return OccupiedEntry::Large(entry.insert_entry(value)),
            Self::Small { map, idx, key } => (map, idx, key),
        };
        map.insert(idx, (key, value));
        OccupiedEntry::Small { map, idx }
    }
}

impl<'a, K: Ord, V: Default> Entry<'a, K, V> {
    pub fn or_default(self) -> &'a mut V {
        match self {
            Self::Occupied(entry) => entry.into_mut(),
            Self::Vacant(entry) => entry.insert(V::default()),
        }
    }
}

impl<'a, K: Ord, V> OccupiedEntry<'a, K, V> {
    pub fn remove_entry(self) -> (K, V) {
        match self {
            Self::Small { map, idx } => map.remove(idx).expect("occupied entry index"),
            Self::Large(entry) => entry.remove_entry(),
        }
    }
}
