use serde::{Serialize, Serializer};
use std::collections::{btree_map, vec_deque, BTreeMap, VecDeque};
pub use primitive_types::H160;
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize)]
pub struct Addr(pub H160);
impl Default for Addr { fn default() -> Self { Addr(H160::zero()) } }
pub enum L1Map<K, V> { Ring(VecDeque<(K, V)>), Tree(BTreeMap<K, V>) }

mod it { use super::*;
pub enum In<'a, K, V> { Ring(vec_deque::Iter<'a, (K, V)>), Tree(btree_map::Iter<'a, K, V>) }
pub struct It<'a, K, V>(In<'a, K, V>);
impl<'a, K, V> Iterator for It<'a, K, V> { type Item = (&'a K, &'a V);
 fn next(&mut self) -> Option<Self::Item> { match &mut self.0 { In::Ring(l) => match l.next() { Some((k, v)) => Some((k, v)), None => None }, In::Tree(r) => r.next() } }
 fn size_hint(&self) -> (usize, Option<usize>) { match &self.0 { In::Ring(l) => l.size_hint(), In::Tree(r) => r.size_hint() } } }
impl<K, V> L1Map<K, V> { pub fn iter(&self) -> It<'_, K, V> { It(match self { Self::Ring(r) => In::Ring(r.iter()), Self::Tree(r) => In::Tree(r.iter()) }) } }
}
pub use it::*;
impl<K: Serialize, V: Serialize> Serialize for L1Map<K, V> {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> { s.collect_seq(self.iter()) }
}
impl<K, V> Default for L1Map<K, V> { fn default() -> Self { L1Map::Ring(VecDeque::new()) } }

/// `indexmap` written as a list of pairs.
pub struct IxMap<K, V>(pub indexmap::IndexMap<K, V>);
impl<K: Serialize, V: Serialize> Serialize for IxMap<K, V> {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> { s.collect_seq(self.0.iter()) }
}
impl<K, V> Default for IxMap<K, V> { fn default() -> Self { IxMap(indexmap::IndexMap::new()) } }
/// Tree written as a list of pairs, and as a list of its values.
pub struct TreePairs<K, V>(pub BTreeMap<K, V>);
impl<K: Serialize, V: Serialize> Serialize for TreePairs<K, V> {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> { s.collect_seq(self.0.iter()) }
}
impl<K, V> Default for TreePairs<K, V> { fn default() -> Self { TreePairs(BTreeMap::new()) } }
pub struct TreeVals<K, V>(pub BTreeMap<K, V>);
impl<K, V: Serialize> Serialize for TreeVals<K, V> {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> { s.collect_seq(self.0.values()) }
}
impl<K, V> Default for TreeVals<K, V> { fn default() -> Self { TreeVals(BTreeMap::new()) } }
pub struct IxSeq<K, V>(pub indexmap::IndexMap<K, V>);
impl<K: Serialize, V: Serialize> Serialize for IxSeq<K, V> {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> { indexmap::map::serde_seq::serialize(&self.0, s) }
}
impl<K, V> Default for IxSeq<K, V> { fn default() -> Self { IxSeq(indexmap::IndexMap::new()) } }
