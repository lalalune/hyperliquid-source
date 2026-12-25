//! Stand-ins for the parts of the base crate that the samplers use. MIT.
pub mod cadence;
#[path = "../../../../../../src/node115-base/src/l1_map.rs"]
pub mod l1_map;
pub mod observer;

use l1_map::L1Map;
use std::collections::{btree_map, vec_deque};

/// Owning iterator of the map: the ring while it is small, the tree once it is large.
pub enum IntoIter<K, V> {
    Small(vec_deque::IntoIter<(K, V)>),
    Large(btree_map::IntoIter<K, V>),
}

impl<K, V> Iterator for IntoIter<K, V> {
    type Item = (K, V);

    #[inline]
    fn next(&mut self) -> Option<(K, V)> {
        match self {
            Self::Small(rows) => rows.next(),
            Self::Large(tree) => tree.next(),
        }
    }
}

impl<K, V> IntoIterator for L1Map<K, V> {
    type Item = (K, V);
    type IntoIter = IntoIter<K, V>;

    #[inline]
    fn into_iter(self) -> IntoIter<K, V> {
        match self {
            Self::Small(rows) => IntoIter::Small(rows.into_iter()),
            Self::Large(tree) => IntoIter::Large(tree.into_iter()),
        }
    }
}

pub fn finite(x: f64) -> f64 {
    if x.is_finite() { x } else { 0.0 }
}

impl<'a, K: Ord, V> l1_map::Entry<'a, K, V> {
    /// `or_insert_with` without the inline hint.
    pub fn or_make<F: FnOnce() -> V>(self, make: F) -> &'a mut V {
        match self {
            Self::Occupied(entry) => entry.into_mut(),
            Self::Vacant(entry) => entry.insert(make()),
        }
    }
}

/// Unrelated code that gives a module its own codegen unit.
#[macro_export]
macro_rules! filler {
    ($($n:ident)*) => { $(
        #[inline(never)]
        pub fn $n(v: &mut Vec<String>, n: usize) -> String {
            v.push(format!("{}{}{}", stringify!($n), n, v.len()));
            v.sort();
            v.iter().map(|s| s.to_uppercase()).collect::<Vec<_>>().join(stringify!($n))
        }
    )* };
}

/// Borrowing iterator of the map, without the inline hints of `l1_map::Iter`.
pub enum Rows<'a, K, V> {
    Small(vec_deque::Iter<'a, (K, V)>),
    Large(btree_map::Iter<'a, K, V>),
}

impl<'a, K, V> Iterator for Rows<'a, K, V> {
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

/// What the map's borrowing iterator is: a struct around the two layouts.
pub struct MapIter<'a, K, V> {
    entries: Rows<'a, K, V>,
}

impl<'a, K, V> Iterator for MapIter<'a, K, V> {
    type Item = (&'a K, &'a V);
    #[inline]
    fn next(&mut self) -> Option<Self::Item> {
        self.entries.next()
    }
    #[inline]
    fn size_hint(&self) -> (usize, Option<usize>) {
        self.entries.size_hint()
    }
}
impl<K, V> L1Map<K, V> {
    pub fn rows(&self) -> MapIter<'_, K, V> {
        MapIter {
            entries: match self {
                Self::Small(rows) => Rows::Small(rows.iter()),
                Self::Large(rows) => Rows::Large(rows.iter()),
            },
        }
    }

    pub fn keys(&self) -> impl Iterator<Item = &K> {
        self.rows().map(|(key, _)| key)
    }
}
