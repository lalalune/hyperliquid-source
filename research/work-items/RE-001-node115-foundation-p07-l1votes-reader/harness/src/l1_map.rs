use std::collections::{btree_map, vec_deque, BTreeMap, VecDeque};

pub enum L1Map<K, V> {
    Large(BTreeMap<K, V>),
    Small(VecDeque<(K, V)>),
}

pub enum Iter<'a, K, V> {
    Large(btree_map::Iter<'a, K, V>),
    Small(vec_deque::Iter<'a, (K, V)>),
}

impl<'a, K, V> Iterator for Iter<'a, K, V> {
    type Item = (&'a K, &'a V);
    #[inline]
    fn next(&mut self) -> Option<Self::Item> {
        match self {
            Iter::Large(it) => it.next(),
            Iter::Small(it) => it.next().map(|(k, v)| (k, v)),
        }
    }
    #[inline]
    fn size_hint(&self) -> (usize, Option<usize>) {
        match self {
            Iter::Large(it) => it.size_hint(),
            Iter::Small(it) => it.size_hint(),
        }
    }
}

impl<K, V> L1Map<K, V> {
    #[inline]
    pub fn iter(&self) -> Iter<'_, K, V> {
        match self {
            L1Map::Large(m) => Iter::Large(m.iter()),
            L1Map::Small(d) => Iter::Small(d.iter()),
        }
    }
}
