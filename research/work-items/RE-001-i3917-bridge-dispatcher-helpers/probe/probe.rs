#![allow(dead_code)]
//! Object-only probe for the 56-byte-entry Bridge2 map serializer. Never executed.
use serde::{Serialize, Serializer};
use std::collections::{BTreeMap, VecDeque};

#[global_allocator]
static ALLOCATOR: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

/// Reused from node115-alt-trading-action-serialize (MIT), reduced to the
/// iterator and Serialize implementation needed by this monomorphization.
pub enum L1Map<K, V> {
    Ring(VecDeque<(K, V)>),
    Tree(BTreeMap<K, V>),
}
pub enum Either<L, R> { Left(L), Right(R) }
impl<L: Iterator, R: Iterator<Item = L::Item>> Iterator for Either<L, R> {
    type Item = L::Item;
    fn next(&mut self) -> Option<Self::Item> {
        match self { Self::Left(l) => l.next(), Self::Right(r) => r.next() }
    }
    fn size_hint(&self) -> (usize, Option<usize>) {
        match self { Self::Left(l) => l.size_hint(), Self::Right(r) => r.size_hint() }
    }
}
pub struct Rows<I>(I);
impl<I: Iterator> Iterator for Rows<I> {
    type Item = I::Item;
    fn next(&mut self) -> Option<Self::Item> { self.0.next() }
    fn size_hint(&self) -> (usize, Option<usize>) { self.0.size_hint() }
}
impl<K, V> L1Map<K, V> {
    pub fn iter(&self) -> impl Iterator<Item = (&K, &V)> {
        Rows(match self {
            Self::Ring(rows) => Either::Left(rows.iter().map(|(key, value)| (key, value))),
            Self::Tree(rows) => Either::Right(rows.iter()),
        })
    }
}
impl<K: Serialize, V: Serialize> Serialize for L1Map<K, V> {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.collect_seq(self.iter())
    }
}

type K = [u64; 4];
type V = [u64; 3];
type Rmp<'a, 'b> = &'a mut rmp_serde::Serializer<&'b mut Vec<u8>>;
type R = Result<(), rmp_serde::encode::Error>;
#[no_mangle]
pub fn map_56(map: &L1Map<K, V>, serializer: Rmp<'_, '_>) -> R {
    map.serialize(serializer)
}
