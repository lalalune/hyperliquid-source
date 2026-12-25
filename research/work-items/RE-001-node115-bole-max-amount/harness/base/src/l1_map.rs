//! `L1Map`: a sorted ring when small, a tree when large. Only the readers are here.
use std::collections::{btree_map, vec_deque, BTreeMap, VecDeque};

pub enum L1Map<K, V> { Small(VecDeque<(K, V)>), Large(BTreeMap<K, V>) }

enum Inner<'a, K, V> { Small(vec_deque::Iter<'a, (K, V)>), Large(btree_map::Iter<'a, K, V>) }
pub struct Iter<'a, K, V> { inner: Inner<'a, K, V> }
impl<'a, K, V> Iterator for Iter<'a, K, V> {
    type Item = (&'a K, &'a V);
    fn next(&mut self) -> Option<(&'a K, &'a V)> {
        match &mut self.inner { Inner::Small(i) => i.next().map(|(k, v)| (k, v)), Inner::Large(i) => i.next() }
    }
}

impl<K, V> L1Map<K, V> {
    pub fn iter(&self) -> Iter<'_, K, V> {
        let inner = match self { Self::Small(d) => Inner::Small(d.iter()), Self::Large(t) => Inner::Large(t.iter()) };
        Iter { inner }
    }
    pub fn contains_key(&self, key: &K) -> bool where K: Ord {
        match self { Self::Small(deque) => search(deque, key).is_ok(), Self::Large(map) => map.contains_key(key) }
    }
    pub fn get(&self, key: &K) -> Option<&V> where K: Ord {
        match self {
            Self::Small(deque) => search(deque, key).ok().and_then(|idx| deque.get(idx).map(|(_, v)| v)),
            Self::Large(map) => map.get(key),
        }
    }
}

#[inline]
fn search<K: Ord, V>(deque: &VecDeque<(K, V)>, key: &K) -> Result<usize, usize> { deque.binary_search_by(|(k, _)| k.cmp(key)) }
