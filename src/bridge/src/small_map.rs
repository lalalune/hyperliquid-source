//! The map behind the two vote trackers: sorted rows while small, a tree
//! once large.
//!
//! [`SmallMap::remove`] compiles to `0x3ce4f30` (`0x3ce4f30..0x3ce53cc`) for
//! the signature tracker and to `0x3ce8580` (`0x3ce8580..0x3ce8a25`) for the
//! vote tracker. [`SmallMap::entry`] compiles to `0x3ccc690`
//! (`0x3ccc690..0x3cccb5d`), `0x3cd0480` (`0x3cd0480..0x3cd094d`), and
//! `0x3ccbbb0` (`0x3ccbbb0..0x3ccc04d`). [`SmallMap::insert`] compiles to
//! `0x3ce0ac0` (`0x3ce0ac0..0x3ce1074`).
//! Evidence: `research/work-items/RE-011-node115-bridge-identity-batch-21/`,
//! `research/work-items/RE-011-node115-bridge-identity-batch-23/`,
//! `research/work-items/RE-011-node115-bridge-identity-batch-24/`, and
//! `research/work-items/RE-011-node115-bridge-identity-batch-25/`.

use std::borrow::BorrowMut;
use std::collections::{btree_map, vec_deque, BTreeMap, VecDeque};
use std::mem;

/// A tree with fewer rows than this becomes flat again after a removal.
pub const TREE_MIN_ROWS: usize = 32;

/// `Flat` rows are sorted by key. `T` is the tree, a plain [`BTreeMap`]
/// unless the caller wraps it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SmallMap<K, V, T = BTreeMap<K, V>> {
    Flat(VecDeque<(K, V)>),
    Tree(T),
}

/// Flat maps with this many rows become a tree before a new key is added.
pub const FLAT_MAX_ROWS: usize = 64;

/// The place of one key.
pub enum Entry<'a, K, V> {
    Vacant(VacantEntry<'a, K, V>),
    Occupied(OccupiedEntry<'a, K, V>),
}

pub enum VacantEntry<'a, K, V> {
    Flat {
        rows: &'a mut VecDeque<(K, V)>,
        index: usize,
        key: K,
    },
    Tree(btree_map::VacantEntry<'a, K, V>),
}

impl<'a, K: Ord, V> VacantEntry<'a, K, V> {
    /// Inserts `value` and returns the resulting [`OccupiedEntry`].
    #[inline]
    pub fn insert_entry(self, value: V) -> OccupiedEntry<'a, K, V> {
        match self {
            Self::Flat { rows, index, key } => {
                rows.insert(index, (key, value));
                OccupiedEntry::Flat { rows, index }
            }
            Self::Tree(entry) => OccupiedEntry::Tree(entry.insert_entry(value)),
        }
    }

    /// Inserts `value` at this vacant entry and returns a mutable reference.
    #[inline]
    pub fn insert(self, value: V) -> &'a mut V {
        self.insert_entry(value).into_mut()
    }
}

pub enum OccupiedEntry<'a, K, V> {
    Flat {
        rows: &'a mut VecDeque<(K, V)>,
        index: usize,
    },
    Tree(btree_map::OccupiedEntry<'a, K, V>),
}

impl<'a, K: Ord, V> OccupiedEntry<'a, K, V> {
    /// Converts the entry into a mutable reference to the value in the map.
    #[inline]
    pub fn into_mut(self) -> &'a mut V {
        match self {
            Self::Flat { rows, index } => &mut rows[index].1,
            Self::Tree(entry) => entry.into_mut(),
        }
    }

    /// Replaces the existing value with `value` and returns the previous one.
    #[inline]
    pub fn insert(&mut self, value: V) -> V {
        match self {
            Self::Flat { rows, index } => mem::replace(&mut rows[*index].1, value),
            Self::Tree(entry) => entry.insert(value),
        }
    }
}

/// Rows of either form.
#[derive(Clone, Debug)]
pub enum Iter<'a, K, V> {
    Flat(vec_deque::Iter<'a, (K, V)>),
    Tree(btree_map::Iter<'a, K, V>),
}

impl<'a, K, V> Iterator for Iter<'a, K, V> {
    type Item = (&'a K, &'a V);

    #[inline]
    fn next(&mut self) -> Option<Self::Item> {
        match self {
            Self::Flat(rows) => rows.next().map(|(key, value)| (key, value)),
            Self::Tree(rows) => rows.next(),
        }
    }
}

impl<K, V> SmallMap<K, V> {
    /// Rows in key order.
    #[inline]
    pub fn iter(&self) -> Iter<'_, K, V> {
        match self {
            Self::Flat(rows) => Iter::Flat(rows.iter()),
            Self::Tree(tree) => Iter::Tree(tree.iter()),
        }
    }

    #[inline]
    pub fn keys(&self) -> impl Iterator<Item = &K> {
        self.iter().map(|(key, _)| key)
    }
}

impl<K: Ord, V, T: BorrowMut<BTreeMap<K, V>>> SmallMap<K, V, T> {
    /// Inserts a key-value pair, returning the previous value if present.
    pub fn insert(&mut self, key: K, value: V) -> Option<V>
    where
        T: From<BTreeMap<K, V>>,
    {
        match self.entry(key) {
            Entry::Vacant(entry) => {
                entry.insert(value);
                None
            }
            Entry::Occupied(entry) => Some(mem::replace(entry.into_mut(), value)),
        }
    }

    /// Keeps only the rows for which `keep` returns `true`, then flattens a
    /// small tree. Compiles to `0x3cea1d0` (finished deposits) and `0x3cea540`
    /// (finished withdrawals).
    pub fn retain<F>(&mut self, mut keep: F)
    where
        F: FnMut(&K, &mut V) -> bool,
    {
        match self {
            Self::Flat(rows) => rows.retain_mut(|(key, value)| keep(key, value)),
            Self::Tree(tree) => tree.borrow_mut().retain(keep),
        }
        self.shrink();
    }

    /// Removes one row. A missing flat row returns early. Every removal from
    /// a tree, found or not, then checks whether the tree is still large.
    pub fn remove(&mut self, key: &K) -> Option<V> {
        let value = match self {
            Self::Flat(rows) => {
                let index = rows.binary_search_by(|row| row.0.cmp(key)).ok()?;
                rows.remove(index).map(|row| row.1)
            }
            Self::Tree(tree) => tree.borrow_mut().remove(key),
        };
        self.shrink();
        value
    }

    /// Finds the place of a key. The map may change form first.
    pub fn entry(&mut self, key: K) -> Entry<'_, K, V>
    where
        T: From<BTreeMap<K, V>>,
    {
        self.shrink();
        let mut place = Ok(0);
        if let Self::Flat(rows) = self {
            place = rows.binary_search_by(|row| row.0.cmp(&key));
            if place.is_err() && rows.len() >= FLAT_MAX_ROWS {
                *self = Self::Tree(T::from(mem::take(rows).into_iter().collect()));
            }
        }
        match self {
            Self::Flat(rows) => match place {
                Ok(index) => Entry::Occupied(OccupiedEntry::Flat { rows, index }),
                Err(index) => Entry::Vacant(VacantEntry::Flat { rows, index, key }),
            },
            Self::Tree(tree) => match tree.borrow_mut().entry(key) {
                btree_map::Entry::Occupied(entry) => Entry::Occupied(OccupiedEntry::Tree(entry)),
                btree_map::Entry::Vacant(entry) => Entry::Vacant(VacantEntry::Tree(entry)),
            },
        }
    }

    #[inline]
    pub fn len(&self) -> usize {
        match self {
            Self::Flat(rows) => rows.len(),
            Self::Tree(tree) => tree.borrow().len(),
        }
    }

    #[inline]
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Only a tree changes form. The size test covers both forms.
    #[inline]
    fn shrink(&mut self) {
        if self.len() < TREE_MIN_ROWS {
            if let Self::Tree(tree) = self {
                *self = Self::Flat(mem::take(tree.borrow_mut()).into_iter().collect());
            }
        }
    }
}
