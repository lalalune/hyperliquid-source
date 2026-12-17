use serde::{Serialize, Serializer};
use std::collections::{btree_map, vec_deque, BTreeMap, VecDeque};
pub use primitive_types::H160;
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize)]
pub struct Addr(pub H160);
pub enum L1Map<K, V> { Ring(VecDeque<(K, V)>), Tree(BTreeMap<K, V>) }

#[cfg(not(either_iterator))] mod it { use super::*;
pub enum In<'a, K, V> { Ring(vec_deque::Iter<'a, (K, V)>), Tree(btree_map::Iter<'a, K, V>) }
pub struct It<'a, K, V>(In<'a, K, V>);
impl<'a, K, V> Iterator for It<'a, K, V> { type Item = (&'a K, &'a V);
 fn next(&mut self) -> Option<Self::Item> { match &mut self.0 { In::Ring(l) => match l.next() { Some((k, v)) => Some((k, v)), None => None }, In::Tree(r) => r.next() } }
 fn size_hint(&self) -> (usize, Option<usize>) { match &self.0 { In::Ring(l) => l.size_hint(), In::Tree(r) => r.size_hint() } } }
impl<K, V> L1Map<K, V> { pub fn iter(&self) -> It<'_, K, V> { It(match self { Self::Ring(r) => In::Ring(r.iter()), Self::Tree(r) => In::Tree(r.iter()) }) } }
}
// Negative control of verify.py --control either.
#[cfg(either_iterator)] mod it { use super::*;
pub enum Either<L, R> { Left(L), Right(R) }
impl<L: Iterator, R: Iterator<Item = L::Item>> Iterator for Either<L, R> {
    type Item = L::Item;
    fn next(&mut self) -> Option<Self::Item> { match self { Self::Left(l) => l.next(), Self::Right(r) => r.next() } }
    fn size_hint(&self) -> (usize, Option<usize>) { match self { Self::Left(l) => l.size_hint(), Self::Right(r) => r.size_hint() } }
}
impl<K, V> L1Map<K, V> { pub fn iter(&self) -> impl Iterator<Item = (&K, &V)> { match self { Self::Ring(r) => Either::Left(r.iter().map(|(k, v)| (k, v))), Self::Tree(r) => Either::Right(r.iter()) } } }
}
pub use it::*;
impl<K: Serialize, V: Serialize> Serialize for L1Map<K, V> {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> { s.collect_seq(self.iter()) }
}
impl<K, V> Default for L1Map<K, V> { fn default() -> Self { L1Map::Ring(VecDeque::new()) } }
