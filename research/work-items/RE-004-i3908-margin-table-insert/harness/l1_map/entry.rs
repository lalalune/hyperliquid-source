//! Entry views, node #115 `base/src/l1_map/entry.rs`. MIT.
//!
//! The node reports `VecDeque`'s "Out of bounds access" at 64:17 of this file. The index expression below stays on that
//! line and column, and census.py compares the location.

use std::collections::{btree_map, VecDeque};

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

impl<'a, K: Ord, V> OccupiedEntry<'a, K, V> {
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

// ---------------------------------------------------------------------------------------------------------------------
// The accessor of a ring row. Its position is evidence from the node, its name is not.
//
//
//
//
//
//
//
//
impl<'a, K, V> OccupiedEntry<'a, K, V> {
    #[allow(clippy::ptr_arg)]
    fn row_mut(map: &mut VecDeque<(K, V)>, idx: usize) -> &mut V {
        &mut map[idx].1
    }
}

impl<'a, K: Ord, V> VacantEntry<'a, K, V> {
    pub fn insert(self, value: V) -> &'a mut V {
        self.insert_entry(value).into_mut()
    }

    /// The two arms meet as a pair of options: with a plain two-arm match the node's code is not reached.
    pub fn insert_entry(self, value: V) -> OccupiedEntry<'a, K, V> {
        let (ring, tree) = match self {
            Self::Small { map, idx, key } => {
                map.insert(idx, (key, value));
                (Some((map, idx)), None)
            }
            Self::Large(entry) => (None, Some(entry.insert_entry(value))),
        };
        match (ring, tree) {
            (Some((map, idx)), _) => OccupiedEntry::Small { map, idx },
            (_, Some(entry)) => OccupiedEntry::Large(entry),
            _ => unreachable!(),
        }
    }
}
