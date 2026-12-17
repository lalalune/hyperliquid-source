//! The map behind the two vote trackers: sorted rows while small, a tree
//! once large.
//!
//! [`SmallMap::remove`] compiles to `0x3ce4f30` (`0x3ce4f30..0x3ce53cc`) for
//! the signature tracker and to `0x3ce8580` (`0x3ce8580..0x3ce8a25`) for the
//! vote tracker.
//! Evidence: `research/work-items/RE-011-node115-bridge-identity-batch-21/`.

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
