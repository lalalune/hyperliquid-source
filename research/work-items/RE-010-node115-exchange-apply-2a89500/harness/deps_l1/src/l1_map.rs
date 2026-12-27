#![forbid(unsafe_code)]
#![allow(dead_code)]

use std::collections::{BTreeMap, VecDeque};

#[derive(Clone)]
pub enum Inner<K, V> {
    Small(VecDeque<(K, V)>),
    Large(BTreeMap<K, V>),
}

#[derive(Clone)]
pub struct L1Map<K, V>(pub Inner<K, V>);

impl<K: Ord, V> L1Map<K, V> {
    pub const fn new() -> Self {
        L1Map(Inner::Large(BTreeMap::new()))
    }

    pub fn get(&self, key: &K) -> Option<&V> {
        match &self.0 {
            Inner::Small(d) => search(d, key).ok().and_then(|i| d.get(i).map(|(_, v)| v)),
            Inner::Large(m) => m.get(key),
        }
    }

    #[inline(never)]
    pub(crate) fn insert(&mut self, key: K, val: V) -> Option<V> {
        match &mut self.0 {
            Inner::Large(m) => m.insert(key, val),
            Inner::Small(d) => match search(d, &key) {
                Ok(i) => Some(std::mem::replace(&mut d[i].1, val)),
                Err(i) => {
                    d.insert(i, (key, val));
                    None
                }
            },
        }
    }
}

#[inline]
fn search<K: Ord, V>(deque: &VecDeque<(K, V)>, key: &K) -> Result<usize, usize> {
    deque.binary_search_by(|(k, _)| k.cmp(key))
}
