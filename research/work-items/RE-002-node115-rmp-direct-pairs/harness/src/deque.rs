//! Iterator over the map: the ring's own iterator, or the tree.
use crate::maps::L1Map;
use std::collections::{btree_map, vec_deque};
pub enum In<'a, K, V> { Ring(vec_deque::Iter<'a, (K, V)>), Tree(btree_map::Iter<'a, K, V>) }
pub struct It<'a, K, V>(In<'a, K, V>);
impl<'a, K, V> Iterator for It<'a, K, V> { type Item = (&'a K, &'a V);
 fn next(&mut self) -> Option<Self::Item> { match &mut self.0 { In::Ring(l) => match l.next() { Some((k, v)) => Some((k, v)), None => None }, In::Tree(r) => r.next() } }
 fn size_hint(&self) -> (usize, Option<usize>) { match &self.0 { In::Ring(l) => l.size_hint(), In::Tree(r) => r.size_hint() } } }
impl<K, V> L1Map<K, V> { pub fn iter(&self) -> It<'_, K, V> { It(match self { Self::Ring(r) => In::Ring(r.iter()), Self::Tree(r) => In::Tree(r.iter()) }) } }
