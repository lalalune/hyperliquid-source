//! A map that is a sorted queue while it is small.
use std::collections::{BTreeMap, VecDeque, btree_map, vec_deque};

pub enum L1Map<K, V> { Large(BTreeMap<K, V>), Small(VecDeque<(K, V)>) }
pub enum Iter<'a, K, V> { Small(vec_deque::Iter<'a, (K, V)>), Large(btree_map::Iter<'a, K, V>) }
impl<'a, K, V> Iterator for Iter<'a, K, V> {
    type Item = (&'a K, &'a V);
    fn next(&mut self) -> Option<Self::Item> {
        match self {
            Self::Small(rows) => rows.next().map(|(key, value)| (key, value)),
            Self::Large(rows) => rows.next(),
        }
    }
}
impl<K: Ord, V> L1Map<K, V> {
    pub fn values(&self) -> impl Iterator<Item = &V> {
        let rows = match self { Self::Small(rows) => Iter::Small(rows.iter()), Self::Large(rows) => Iter::Large(rows.iter()) };
        rows.map(|(_, value)| value)
    }
    pub fn get(&self, key: &K) -> Option<&V> {
        match self {
            Self::Small(rows) => {
                let at = rows.binary_search_by(|row| row.0.cmp(key)).ok()?;
                rows.get(at).map(|row| &row.1)
            }
            Self::Large(tree) => tree.get(key),
        }
    }
}

#[inline(never)]
pub fn spare(x: u64) -> u64 {
    let mut a = x;
    ten! { ten! { ten! { a = std::hint::black_box(a.rotate_left(3) ^ 7919); } } }
    a
}
