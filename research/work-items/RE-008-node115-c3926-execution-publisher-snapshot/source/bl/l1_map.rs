//! base/src/l1_map: a sorted ring of up to 64 rows, or a tree. The rules are those of RE-008-node115-consensus-identity-batch-25.
use std::collections::{btree_map, vec_deque, BTreeMap, VecDeque};

#[derive(PartialEq, Eq)]
pub enum L1Map<K, V> {
    Small(VecDeque<(K, V)>),
    Large(BTreeMap<K, V>),
}

pub struct IntoIter<K, V>(Forms<K, V>);
enum Forms<K, V> {
    Small(vec_deque::IntoIter<(K, V)>),
    Large(btree_map::IntoIter<K, V>),
}

impl<K, V> Iterator for IntoIter<K, V> {
    type Item = (K, V);
    #[inline]
    fn next(&mut self) -> Option<(K, V)> {
        match &mut self.0 {
            Forms::Small(rows) => rows.next(),
            Forms::Large(rows) => rows.next(),
        }
    }
}

/// Borrowed rows in key order, from both ends.
pub struct Iter<'a, K, V>(Rows<'a, K, V>);
enum Rows<'a, K, V> {
    Small(vec_deque::Iter<'a, (K, V)>),
    Large(btree_map::Iter<'a, K, V>),
}

impl<'a, K, V> Iterator for Iter<'a, K, V> {
    type Item = (&'a K, &'a V);
    fn next(&mut self) -> Option<(&'a K, &'a V)> {
        match &mut self.0 {
            Rows::Small(rows) => rows.next().map(|(k, v)| (k, v)),
            Rows::Large(rows) => rows.next(),
        }
    }
}

impl<K, V> DoubleEndedIterator for Iter<'_, K, V> {
    fn next_back(&mut self) -> Option<Self::Item> {
        match &mut self.0 {
            Rows::Small(rows) => rows.next_back().map(|(k, v)| (k, v)),
            Rows::Large(rows) => rows.next_back(),
        }
    }
}

impl<K: Ord, V: Ord> Ord for L1Map<K, V> {
    fn cmp(&self, other: &Self) -> std::cmp::Ordering { self.iter().cmp(other.iter()) }
}
impl<K: Ord, V: Ord> PartialOrd for L1Map<K, V> {
    fn partial_cmp(&self, other: &Self) -> Option<std::cmp::Ordering> { Some(self.cmp(other)) }
}

impl<K, V> L1Map<K, V> {
    pub fn iter(&self) -> Iter<'_, K, V> {
        Iter(match self {
            Self::Small(rows) => Rows::Small(rows.iter()),
            Self::Large(rows) => Rows::Large(rows.iter()),
        })
    }

    pub fn len(&self) -> usize {
        match self {
            Self::Small(rows) => rows.len(),
            Self::Large(rows) => rows.len(),
        }
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

impl<K, V> IntoIterator for L1Map<K, V> {
    type Item = (K, V);
    type IntoIter = IntoIter<K, V>;
    fn into_iter(self) -> IntoIter<K, V> {
        IntoIter(match self {
            Self::Small(rows) => Forms::Small(rows.into_iter()),
            Self::Large(rows) => Forms::Large(rows.into_iter()),
        })
    }
}

impl<K: Ord, V> FromIterator<(K, V)> for L1Map<K, V> {
    fn from_iter<I: IntoIterator<Item = (K, V)>>(rows: I) -> Self {
        Self::from_rows(rows.into_iter().collect())
    }
}

impl<K: Ord, V> L1Map<K, V> {
    pub fn from_rows(mut rows: Vec<(K, V)>) -> Self {
        rows.sort_by(|a, b| a.0.cmp(&b.0));
        rows.dedup_by(|later, kept| {
            let same = later.0 == kept.0;
            if same {
                std::mem::swap(later, kept);
            }
            same
        });
        let rows = rows;
        if rows.len() > 64 {
            Self::Large(rows.into_iter().collect())
        } else {
            let mut ring = VecDeque::from(rows);
            ring.shrink_to_fit();
            Self::Small(ring)
        }
    }
}
