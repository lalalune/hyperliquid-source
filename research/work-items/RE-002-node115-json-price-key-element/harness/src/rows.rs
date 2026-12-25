//! Maps with the price key and other records: further users of the serde_json helpers that the key writer calls.
use crate::kinds::{PriceKind, SpecialPrice};
use serde::Serialize;
use std::collections::BTreeMap;
#[derive(Serialize)] pub struct Row { pub a: u64, pub b: Vec<u64>, pub c: SpecialPrice, pub d: PriceKind, pub e: Option<PriceKind>, pub f: Option<SpecialPrice> }
#[derive(Serialize)] pub struct Numbers { pub a: u64, pub b: u64, pub c: Vec<u64>, pub d: (u64, u64, u64) }
pub struct Map<K, V> { pub base: BTreeMap<K, V>, pub ring: std::collections::VecDeque<(K, V)> }
/// The rows of the tree, then those of the ring, as one iterator of its own type.
pub struct Pairs<'a, K, V> { base: std::collections::btree_map::Iter<'a, K, V>, ring: std::collections::vec_deque::Iter<'a, (K, V)> }
impl<'a, K, V> Iterator for Pairs<'a, K, V> {
    type Item = (&'a K, &'a V);
    fn next(&mut self) -> Option<Self::Item> { match self.base.next() { Some(r) => Some(r), None => self.ring.next().map(|(k, v)| (k, v)) } }
}
impl<K: Serialize, V: Serialize> Serialize for Map<K, V> {
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> { s.collect_seq(Rows(self)) }
}
struct Rows<'a, K, V>(&'a Map<K, V>);
impl<'a, K, V> IntoIterator for Rows<'a, K, V> {
    type Item = (&'a K, &'a V);
    type IntoIter = Pairs<'a, K, V>;
    fn into_iter(self) -> Pairs<'a, K, V> { Pairs { base: self.0.base.iter(), ring: self.0.ring.iter() } }
}
/// A value written through `collect_str`: a second user of the string writer.
pub struct Stamp(pub u64);
impl Serialize for Stamp { fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> { s.collect_str(&self.0) } }
#[derive(Serialize)] pub struct Stamps { pub a: Stamp, pub b: u64, pub c: Stamp }
