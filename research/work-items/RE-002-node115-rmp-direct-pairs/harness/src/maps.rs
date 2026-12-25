//! Ordered map that is a ring while small and a tree when large, and an indexed map, written as sequences.
use serde::{Serialize, Serializer};
use std::collections::{BTreeMap, VecDeque};
pub use primitive_types::H160;
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize)]
pub struct Addr(pub H160);
impl Default for Addr { fn default() -> Self { Addr(H160::zero()) } }
pub enum L1Map<K, V> { Ring(VecDeque<(K, V)>), Tree(BTreeMap<K, V>) }

pub use crate::iter::It;
impl<K: Serialize, V: Serialize> Serialize for L1Map<K, V> {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> { s.collect_seq(self.iter()) }
}
impl<K, V> Default for L1Map<K, V> { fn default() -> Self { L1Map::Ring(VecDeque::new()) } }

/// `indexmap` written by its own sequence module.
pub struct IxSeq<K, V>(pub indexmap::IndexMap<K, V>);
impl<K: Serialize, V: Serialize> Serialize for IxSeq<K, V> {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> { indexmap::map::serde_seq::serialize(&self.0, s) }
}
impl<K, V> Default for IxSeq<K, V> { fn default() -> Self { IxSeq(indexmap::IndexMap::new()) } }
