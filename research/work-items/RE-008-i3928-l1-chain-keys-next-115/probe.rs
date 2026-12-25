use std::collections::{btree_map, vec_deque, BTreeMap, VecDeque};
use std::hint::black_box;
pub enum L1Map<K, V> {
    Small(VecDeque<(K, V)>),
    Large(BTreeMap<K, V>),
}
pub enum Iter<'a, K, V> {
    Small(vec_deque::Iter<'a, (K, V)>),
    Large(btree_map::Iter<'a, K, V>),
}
impl<'a, K, V> Iterator for Iter<'a, K, V> {
    type Item = (&'a K, &'a V);
    fn next(&mut self) -> Option<Self::Item> {
        match self {
            Iter::Large(it) => it.next(),
            Iter::Small(it) => it.next().map(|(k, v)| (k, v)),
        }
    }
    fn size_hint(&self) -> (usize, Option<usize>) {
        match self {
            Iter::Large(it) => it.size_hint(),
            Iter::Small(it) => it.size_hint(),
        }
    }
}
impl<K, V> L1Map<K, V> {
    pub fn iter(&self) -> Iter<'_, K, V> {
        match self {
            L1Map::Small(rows) => Iter::Small(rows.iter()),
            L1Map::Large(tree) => Iter::Large(tree.iter()),
        }
    }
}
#[repr(C)]
pub struct Row(pub [u64; 8]);
fn keep<I: Iterator>(_: &I) {
    black_box(<I as Iterator>::next as fn(&mut I) -> Option<I::Item>);
    black_box(<I as Iterator>::size_hint as fn(&I) -> (usize, Option<usize>));
}
pub fn make(a: &L1Map<u64, Row>, b: &L1Map<u64, Row>) {
    let it = a.iter().map(|(k, _)| k).chain(b.iter().map(|(k, _)| k)).copied();
    keep(&it);
}
