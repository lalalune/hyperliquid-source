//! Ordered map: a sorted ring while it is small, a tree above 64 rows.
use std::collections::{btree_map, vec_deque, BTreeMap, VecDeque};

pub enum L1Map<K, V> {
    Small(VecDeque<(K, V)>),
    Large(BTreeMap<K, V>),
}

pub struct IntoIter<K, V>(Rows<K, V>);

enum Rows<K, V> {
    Small(vec_deque::IntoIter<(K, V)>),
    Large(btree_map::IntoIter<K, V>),
}

impl<K, V> Iterator for IntoIter<K, V> {
    type Item = (K, V);

    fn next(&mut self) -> Option<Self::Item> {
        match &mut self.0 {
            Rows::Small(rows) => rows.next(),
            Rows::Large(rows) => rows.next(),
        }
    }

    fn size_hint(&self) -> (usize, Option<usize>) {
        match &self.0 {
            Rows::Small(rows) => rows.size_hint(),
            Rows::Large(rows) => rows.size_hint(),
        }
    }
}

impl<K, V> IntoIterator for L1Map<K, V> {
    type Item = (K, V);
    type IntoIter = IntoIter<K, V>;

    fn into_iter(self) -> IntoIter<K, V> {
        IntoIter(match self {
            Self::Small(rows) => Rows::Small(rows.into_iter()),
            Self::Large(tree) => {
                let map = tree;
                let rows = map.into_iter();
                let rows = Rows::Large(rows);
                rows
            }
        })
    }
}

impl<K: Ord, V> FromIterator<(K, V)> for L1Map<K, V> {
    fn from_iter<I: IntoIterator<Item = (K, V)>>(iter: I) -> Self {
        Self::from_rows(iter.into_iter().collect())
    }
}

impl<K: Ord, V> L1Map<K, V> {
    /// 0x2dafd30 and 0x4dc0330
    #[inline(never)]
    pub fn from_rows(mut rows: Vec<(K, V)>) -> Self {
        rows.sort_by(|left, right| left.0.cmp(&right.0));
        rows.dedup_by(|later, earlier| {
            if later.0 != earlier.0 {
                return false;
            }
            std::mem::swap(later, earlier);
            true
        });
        if rows.len() > 64 {
            Self::Large(rows.into_iter().collect())
        } else {
            let mut ring = VecDeque::from(rows);
            ring.shrink_to_fit();
            Self::Small(ring)
        }
    }

    fn demote_if_small(&mut self) {
        if let Self::Large(tree) = self
            && tree.len() < 32
        {
            *self = Self::Small(std::mem::take(tree).into_iter().collect());
        }
    }

    /// 0x2dce720 and its copies
    pub fn retain<F: FnMut(&K, &mut V) -> bool>(&mut self, mut f: F) {
        match self {
            Self::Small(rows) => {
                rows.retain_mut(|(k, v)| f(k, v));
                self.demote_if_small();
            }
            Self::Large(tree) => {
                tree.retain(f);
                self.demote_if_small();
            }
        }
    }

    pub fn len(&self) -> usize {
        match self {
            Self::Small(rows) => rows.len(),
            Self::Large(tree) => tree.len(),
        }
    }
}
