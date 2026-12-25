//! Map of the vote trackers: a sorted deque or a tree. Names are ours; the layout comes from the target.
use std::collections::{btree_map, vec_deque, BTreeMap, BTreeSet, VecDeque};

pub type Address = [u8; 20];
pub type Users = BTreeSet<Address>;

/// Sorted deque while small, tree from 32 entries on.
pub enum L1Map<K, V> {
    Small(VecDeque<(K, V)>),
    Large(BTreeMap<K, V>),
}

pub enum Entries<'a, K, V> {
    Small(vec_deque::Iter<'a, (K, V)>),
    Large(btree_map::Iter<'a, K, V>),
}

impl<'a, K, V> Iterator for Entries<'a, K, V> {
    type Item = (&'a K, &'a V);
    #[inline]
    fn next(&mut self) -> Option<Self::Item> {
        match self {
            Entries::Small(e) => e.next().map(|(k, v)| (k, v)),
            Entries::Large(e) => e.next(),
        }
    }
    #[inline]
    fn size_hint(&self) -> (usize, Option<usize>) {
        match self {
            Entries::Small(e) => e.size_hint(),
            Entries::Large(e) => e.size_hint(),
        }
    }
}

pub struct MapIter<'a, K, V> {
    entries: Entries<'a, K, V>,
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

pub struct Keys<'a, K, V>(MapIter<'a, K, V>);

impl<'a, K, V> Iterator for Keys<'a, K, V> {
    type Item = &'a K;
    #[inline]
    fn next(&mut self) -> Option<Self::Item> {
        self.0.next().map(|(k, _)| k)
    }
    #[inline]
    fn size_hint(&self) -> (usize, Option<usize>) {
        self.0.size_hint()
    }
}

impl<K: Ord, V> L1Map<K, V> {
    /// Rows of 272 bytes and more never return to the deque (#115 0x4dde7e0).
    const FLOOR: usize = if std::mem::size_of::<(K, V)>() >= 272 { 0 } else { 32 };
    pub fn new() -> Self {
        L1Map::Small(VecDeque::new())
    }

    pub fn iter(&self) -> MapIter<'_, K, V> {
        MapIter {
            entries: match self {
                L1Map::Small(e) => Entries::Small(e.iter()),
                L1Map::Large(e) => Entries::Large(e.iter()),
            },
        }
    }

    pub fn keys(&self) -> Keys<'_, K, V> {
        Keys(self.iter())
    }

    pub fn get(&self, key: &K) -> Option<&V> {
        match self {
            L1Map::Small(e) => {
                let at = e.binary_search_by(|(k, _)| k.cmp(key)).ok()?;
                e.get(at).map(|(_, v)| v)
            }
            L1Map::Large(e) => e.get(key),
        }
    }

    #[inline(never)]
    pub fn remove(&mut self, key: &K) -> Option<V> {
        match self {
            L1Map::Small(e) => {
                let at = e.binary_search_by(|(k, _)| k.cmp(key)).ok()?;
                e.remove(at).map(|(_, v)| v)
            }
            L1Map::Large(e) => {
                let removed = e.remove(key);
                if e.len() < Self::FLOOR {
                    let rest = std::mem::take(e);
                    *self = L1Map::Small(rest.into_iter().collect());
                }
                removed
            }
        }
    }
}
