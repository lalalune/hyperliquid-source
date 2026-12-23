//! Iterator over the map: the two slices of the ring, or the tree.
use crate::maps::L1Map;
use std::collections::btree_map;
/// Two slices of the ring, front first.
pub struct Ring<'a, T> { front: std::slice::Iter<'a, T>, back: std::slice::Iter<'a, T> }
impl<'a, T> Iterator for Ring<'a, T> { type Item = &'a T;
 fn next(&mut self) -> Option<&'a T> { match self.front.next() { Some(x) => Some(x), None => { std::mem::swap(&mut self.front, &mut self.back); self.front.next() } } } }
pub enum It<'a, K, V> { Ring(Ring<'a, (K, V)>), Tree(btree_map::Iter<'a, K, V>) }
impl<'a, K, V> Iterator for It<'a, K, V> { type Item = (&'a K, &'a V);
 fn next(&mut self) -> Option<Self::Item> { match self { It::Tree(r) => r.next(), It::Ring(l) => l.next().map(|(k, v)| (k, v)) } }
 fn size_hint(&self) -> (usize, Option<usize>) { let n = match self { It::Tree(r) => r.len(), It::Ring(l) => l.front.len() + l.back.len() }; (n, Some(n)) } }
impl<K, V> L1Map<K, V> { pub fn iter(&self) -> It<'_, K, V> { match self { Self::Tree(r) => It::Tree(r.iter()), Self::Ring(r) => { let (a, b) = r.as_slices(); It::Ring(Ring { front: a.iter(), back: b.iter() }) } } } }
