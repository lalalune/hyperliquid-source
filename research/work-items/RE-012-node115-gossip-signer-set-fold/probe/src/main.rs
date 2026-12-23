use proj::{MapOrDeque, C, Payload, project};
use std::collections::{HashSet, btree_map, vec_deque};
pub enum MIter<'a, K, V> { Map(btree_map::Iter<'a, K, V>), Deque(vec_deque::Iter<'a, (K, V)>) }
impl<'a, K, V> Iterator for MIter<'a, K, V> {
    type Item = (&'a K, &'a V);
    fn next(&mut self) -> Option<Self::Item> {
        match self { MIter::Map(i) => i.next(), MIter::Deque(i) => i.next().map(|e| (&e.0, &e.1)) }
    }
}
impl<'a, K, V> DoubleEndedIterator for MIter<'a, K, V> {
    fn next_back(&mut self) -> Option<Self::Item> {
        match self { MIter::Map(i) => i.next_back(), MIter::Deque(i) => i.next_back().map(|e| (&e.0, &e.1)) }
    }
}
pub enum MIntoIter<K, V> { Map(btree_map::IntoIter<K, V>), Deque(vec_deque::IntoIter<(K, V)>) }
impl<K, V> Iterator for MIntoIter<K, V> {
    type Item = (K, V);
    fn next(&mut self) -> Option<Self::Item> {
        match self { MIntoIter::Map(i) => i.next(), MIntoIter::Deque(i) => i.next() }
    }
}
pub trait It<K, V> { fn it(&self) -> MIter<'_, K, V>; fn into_it(self) -> MIntoIter<K, V>; }
impl<K, V> It<K, V> for MapOrDeque<K, V> {
    fn it(&self) -> MIter<'_, K, V> { match self { MapOrDeque::Deque(d) => MIter::Deque(d.iter()), MapOrDeque::Map(m) => MIter::Map(m.iter()) } }
    fn into_it(self) -> MIntoIter<K, V> { match self { MapOrDeque::Deque(d) => MIntoIter::Deque(d.into_iter()), MapOrDeque::Map(m) => MIntoIter::Map(m.into_iter()) } }
}
#[inline(never)]
pub fn build(flag: bool, c: &C) -> HashSet<[u8; 20]> {
    let mut set: HashSet<[u8; 20]> = project(&c.cur, flag, c).into_it().map(|(k, _)| k).collect();
    set.extend(c.hist.it().rev().take(2).flat_map(|(_, v)| project(v, flag, c).into_it().map(|(k, _)| k)));
    set
}
fn main() {
    let f: fn(bool, &C) -> HashSet<[u8; 20]> = build;
    std::hint::black_box(f);
    let _ = Payload([0; 9]);
}
