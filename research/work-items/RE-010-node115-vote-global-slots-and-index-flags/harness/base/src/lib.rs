#![forbid(unsafe_code)]
//! Ordered map that is a sorted ring buffer while small and a tree when large.
use std::collections::{btree_map, vec_deque, BTreeMap, VecDeque};

enum Store<K, V> {
    Small(VecDeque<(K, V)>),
    Large(BTreeMap<K, V>),
}
pub struct L1Map<K, V> { store: Store<K, V> }
pub enum L1MapIntoIter<K, V> {
    Small(vec_deque::IntoIter<(K, V)>),
    Large(btree_map::IntoIter<K, V>),
}
impl<K, V> Iterator for L1MapIntoIter<K, V> {
    type Item = (K, V);
    fn next(&mut self) -> Option<(K, V)> {
        match self {
            L1MapIntoIter::Large(it) => it.next(),
            L1MapIntoIter::Small(it) => it.next(),
        }
    }
}
impl<K, V> IntoIterator for L1Map<K, V> {
    type Item = (K, V);
    type IntoIter = L1MapIntoIter<K, V>;
    fn into_iter(self) -> L1MapIntoIter<K, V> {
        match self.store {
            Store::Large(m) => L1MapIntoIter::Large(m.into_iter()),
            Store::Small(d) => L1MapIntoIter::Small(d.into_iter()),
        }
    }
}
impl<K, V> Default for L1Map<K, V> {
    fn default() -> Self { L1Map { store: Store::Small(VecDeque::new()) } }
}
impl<K, V> L1Map<K, V> {
    pub fn len(&self) -> usize {
        match &self.store {
            Store::Large(m) => m.len(),
            Store::Small(d) => d.len(),
        }
    }
}
impl<K: Ord, V> FromIterator<(K, V)> for L1Map<K, V> {
    #[inline(never)]
    fn from_iter<I: IntoIterator<Item = (K, V)>>(rows: I) -> Self {
        let mut map = Self::default();
        for (key, value) in rows { map.insert(key, value); }
        map
    }
}
impl<K: Ord, V> L1Map<K, V> {
    /// Stand-in for the matched `insert`: the tree rows of a full ring are left out.
    #[inline(never)]
    pub fn insert(&mut self, k: K, v: V) -> Option<V> {
        match &mut self.store {
            Store::Large(m) => m.insert(k, v),
            Store::Small(d) => match d.binary_search_by(|e| e.0.cmp(&k)) {
                Ok(i) => Some(std::mem::replace(&mut d[i].1, v)),
                Err(i) => { d.insert(i, (k, v)); None }
            },
        }
    }
    /// Stand-in for the matched `remove`.
    #[inline(never)]
    pub fn remove(&mut self, k: &K) -> Option<V> {
        match &mut self.store {
            Store::Large(m) => m.remove(k),
            Store::Small(d) => match d.binary_search_by(|e| e.0.cmp(k)) {
                Ok(i) => d.remove(i).map(|e| e.1),
                Err(_) => None,
            },
        }
    }
    pub fn contains_key(&self, k: &K) -> bool {
        match &self.store {
            Store::Large(m) => m.contains_key(k),
            Store::Small(d) => d.binary_search_by(|e| e.0.cmp(k)).is_ok(),
        }
    }
    pub fn first_key_value(&self) -> Option<(&K, &V)> {
        match &self.store {
            Store::Large(m) => m.first_key_value(),
            Store::Small(d) => d.front().map(|(k, v)| (k, v)),
        }
    }
}
