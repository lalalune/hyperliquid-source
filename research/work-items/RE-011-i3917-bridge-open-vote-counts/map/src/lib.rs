//! Sorted map: a ring of rows while small, a B-tree when large.
use std::collections::{BTreeMap, VecDeque, btree_map, vec_deque};

pub enum Map<K, V> {
    Small(VecDeque<(K, V)>),
    Large(BTreeMap<K, V>),
}

impl<K: Ord, V> Map<K, V> {
    pub fn contains_key(&self, key: &K) -> bool {
        match self {
            Self::Small(rows) => rows.binary_search_by(|(k, _)| k.cmp(key)).is_ok(),
            Self::Large(tree) => tree.contains_key(key),
        }
    }
}

impl<K, V> Map<K, V> {
    #[inline]
    pub fn iter(&self) -> Iter<'_, K, V> {
        match self {
            Self::Small(rows) => Iter::Small(rows.iter()),
            Self::Large(rows) => Iter::Large(rows.iter()),
        }
    }
}

pub enum Iter<'a, K, V> {
    Small(vec_deque::Iter<'a, (K, V)>),
    Large(btree_map::Iter<'a, K, V>),
}

// Neither method is marked `#[inline]`. With the attribute on `size_hint` the
// counters are 880 bytes, with it on both 970.
impl<'a, K, V> Iterator for Iter<'a, K, V> {
    type Item = (&'a K, &'a V);

    fn next(&mut self) -> Option<Self::Item> {
        match self {
            Self::Small(rows) => rows.next().map(|(key, value)| (key, value)),
            Self::Large(rows) => rows.next(),
        }
    }

    fn size_hint(&self) -> (usize, Option<usize>) {
        match self {
            Self::Small(rows) => rows.size_hint(),
            Self::Large(rows) => rows.size_hint(),
        }
    }
}

/// Sum that stays at `usize::MAX` once it overflows.
pub trait SatSum: Iterator<Item = usize> + Sized {
    #[track_caller]
    fn sat_sum(self) -> usize {
        let mut total = 0;
        for n in self {
            total = add(total, n);
        }
        total
    }
}
impl<I: Iterator<Item = usize>> SatSum for I {}

#[track_caller]
#[inline]
fn add(total: usize, n: usize) -> usize {
    let (sum, carry) = total.overflowing_add(n);
    if carry { total.saturating_add(n) } else { sum }
}
