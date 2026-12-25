//! Map that keeps few entries in a ring buffer and many in a B-tree.
use std::collections::{btree_map, vec_deque, BTreeMap, VecDeque};
use std::fmt;

pub enum L1Map<K, V> { Small(VecDeque<(K, V)>), Large(BTreeMap<K, V>) }
pub enum Iter<'a, K, V> { Small(vec_deque::Iter<'a, (K, V)>), Large(btree_map::Iter<'a, K, V>) }

impl<K: Ord, V> L1Map<K, V> {
    #[inline]
    pub fn iter(&self) -> Iter<'_, K, V> {
        match self { L1Map::Small(q) => Iter::Small(q.iter()), L1Map::Large(m) => Iter::Large(m.iter()) }
    }
    pub fn keys(&self) -> impl Iterator<Item = &K> { self.iter().map(|(k, _)| k) }
    pub fn len(&self) -> usize {
        match self { L1Map::Small(q) => q.len(), L1Map::Large(m) => m.len() }
    }
    pub fn get(&self, key: &K) -> Option<&V> {
        match self {
            L1Map::Small(q) => q.binary_search_by(|(k, _)| k.cmp(key)).ok().and_then(|i| q.get(i).map(|(_, v)| v)),
            L1Map::Large(m) => m.get(key),
        }
    }
    /// Sorts the rows and keeps the last one of equal keys.
    fn from_rows(mut rows: Vec<(K, V)>) -> Self {
        rows.sort_by(|a, b| a.0.cmp(&b.0));
        rows.dedup_by(|a, b| {
            let same = a.0 == b.0;
            if same { std::mem::swap(a, b); }
            same
        });
        if rows.len() > 64 {
            Self::Large(rows.into_iter().collect())
        } else {
            let mut q = VecDeque::from(rows);
            q.shrink_to_fit();
            Self::Small(q)
        }
    }
}
impl<K: Ord, V> FromIterator<(K, V)> for L1Map<K, V> {
    fn from_iter<I: IntoIterator<Item = (K, V)>>(rows: I) -> Self { Self::from_rows(rows.into_iter().collect()) }
}
impl<'a, K, V> Iterator for Iter<'a, K, V> {
    type Item = (&'a K, &'a V);
    // Without `#[inline]`: the step reaches the collected list only at the link step, as in #115.
    fn next(&mut self) -> Option<Self::Item> {
        match self { Iter::Small(i) => i.next().map(|(k, v)| (k, v)), Iter::Large(i) => i.next() }
    }
    fn size_hint(&self) -> (usize, Option<usize>) {
        match self { Iter::Small(i) => i.size_hint(), Iter::Large(i) => i.size_hint() }
    }
}
impl<K: Ord + fmt::Debug, V: fmt::Debug> fmt::Debug for L1Map<K, V> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result { f.debug_map().entries(self.iter()).finish() }
}
