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

// Only the parts of the entry views that one `insert` reaches are kept here. `src/node115-base/src/l1_map.rs` in
// this repository holds the removal and the `or_insert` paths that other functions of the node use.
//
// `VacantEntry::insert` below returns nothing and ends with `get_mut` on the entry that it has just made. The node
// checks the ring index once more after an insertion, with the location 64:17, and stores the tree entry that
// `insert_entry` returns before it tests which of the two storages it has.
//
// Lines 60 and 64 are fixed by the panic locations of the node. This block of comments keeps them where they are;
// the text of these lines in the original is not known.
//
//
//
//
//
//

// The two helpers below must stay on lines 60 and 64: verify.py compares their panic locations with the node.
// Why they are helpers that index the ring:
// - "Out of bounds access" is the message of `Index` for `VecDeque` in Rust 1.95.0, and that method reports the
//   caller's position. The reported column is the one of `[`.
// - 60:13 is then `&map[idx].1` and 64:17 is `&mut map[idx].1`, both eight columns in.
// - Every borrow of a ring row in the node reports one of these two positions.
// - The third position the node has for this file, 210:39, belongs to the message "occupied entry index". It is
//   the removal path, which this probe leaves out.
// - The helper names and the names of their arguments are not known; three letters before `[` fit the columns.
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
    pub fn insert(self, value: V) {
        let entry = match self {
            Self::Small { map, idx, key } => {
                map.insert(idx, (key, value));
                &mut OccupiedEntry::Small { map, idx }
            }
            Self::Large(edge) => &mut OccupiedEntry::Large(edge.insert_entry(value)),
        };
        entry.get_mut();
    }
}
