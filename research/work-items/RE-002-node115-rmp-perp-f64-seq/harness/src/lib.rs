//! The ordered map of `RE-002-node115-rmp-ring-tree-sequences` and the writers used by the binary crate. The machine
//! code compared with node #115 is named in src/main.rs. Independent code; type and field names are descriptive and
//! say nothing about the names in the node.
use serde::ser::Serializer;
use serde::Serialize;
use std::collections::{btree_map, BTreeMap, VecDeque};
use std::hint::black_box;
use std::slice;

/// The ordered map of `RE-002-node115-rmp-ring-tree-sequences`: a tree when it is large, a ring of pairs while it is
/// small, read through the two slices of the ring.
pub enum RingMap<K, V> { Large(BTreeMap<K, V>), Small(VecDeque<(K, V)>) }
pub struct Ring<'a, T> { front: slice::Iter<'a, T>, back: slice::Iter<'a, T> }
impl<'a, T> Iterator for Ring<'a, T> {
    type Item = &'a T;
    fn next(&mut self) -> Option<&'a T> {
        match self.front.next() {
            Some(x) => Some(x),
            None => {
                std::mem::swap(&mut self.front, &mut self.back);
                self.front.next()
            }
        }
    }
}
pub enum RingIter<'a, K, V> { Small(Ring<'a, (K, V)>), Large(btree_map::Iter<'a, K, V>) }
impl<'a, K, V> Iterator for RingIter<'a, K, V> {
    type Item = (&'a K, &'a V);
    fn next(&mut self) -> Option<Self::Item> {
        match self { Self::Large(i) => i.next(), Self::Small(i) => i.next().map(|(k, v)| (k, v)) }
    }
    fn size_hint(&self) -> (usize, Option<usize>) {
        let n = match self { Self::Large(i) => i.len(), Self::Small(i) => i.front.len() + i.back.len() };
        (n, Some(n))
    }
}
impl<K: Serialize, V: Serialize> Serialize for RingMap<K, V> {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.collect_seq(match self {
            Self::Large(m) => RingIter::Large(m.iter()),
            Self::Small(d) => { let (a, b) = d.as_slices(); RingIter::Small(Ring { front: a.iter(), back: b.iter() }) }
        })
    }
}
impl<K, V> Default for RingMap<K, V> { fn default() -> Self { Self::Small(VecDeque::new()) } }

#[derive(Serialize)]
pub struct Plain<A> { pub a: A, pub b: A }
#[inline(never)]
pub fn write<T: Serialize>(v: &T) {
    let _ = black_box(rmp_serde::to_vec(v));
    let _ = black_box(rmp_serde::to_vec_named(v));
}


/// A sequence opened by hand: a second user of rmp-serde's `UnknownLengthCompound::from` outside the unit of
/// `collect_seq` (`serialize_seq` is `#[inline]`).
pub struct ByHand(pub Vec<u64>);
impl Serialize for ByHand {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        use serde::ser::SerializeSeq;
        let mut seq = s.serialize_seq(if self.0.len() > 3 { None } else { Some(self.0.len()) })?;
        for x in &self.0 {
            seq.serialize_element(x)?;
        }
        seq.end()
    }
}
