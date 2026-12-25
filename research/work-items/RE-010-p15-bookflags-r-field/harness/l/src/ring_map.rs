//! The same container with a hand-written two-slice ring iterator.

use serde::{Serialize, Serializer};
use std::collections::{BTreeMap, VecDeque, btree_map};
use std::slice;

pub struct RingIter<'a, T> {
    i1: slice::Iter<'a, T>,
    i2: slice::Iter<'a, T>,
}
impl<'a, T> RingIter<'a, T> {
    pub fn new(d: &'a VecDeque<T>) -> Self {
        let (a, b) = d.as_slices();
        RingIter { i1: a.iter(), i2: b.iter() }
    }
}
impl<'a, T> Iterator for RingIter<'a, T> {
    type Item = &'a T;
    fn next(&mut self) -> Option<&'a T> {
        match self.i1.next() {
            Some(val) => Some(val),
            None => {
                std::mem::swap(&mut self.i1, &mut self.i2);
                self.i1.next()
            }
        }
    }
    fn size_hint(&self) -> (usize, Option<usize>) {
        let len = self.len();
        (len, Some(len))
    }
}
impl<T> ExactSizeIterator for RingIter<'_, T> {
    fn len(&self) -> usize {
        self.i1.len() + self.i2.len()
    }
}

pub enum Iter<'a, K, V> {
    Small(RingIter<'a, (K, V)>),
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
        let n = match self {
            Iter::Large(it) => it.len(),
            Iter::Small(it) => it.len(),
        };
        (n, Some(n))
    }
}

pub enum RingMap<K, V> {
    Large(BTreeMap<K, V>),
    Small(VecDeque<(K, V)>),
}
impl<K, V> RingMap<K, V> {
    #[inline]
    pub fn iter(&self) -> Iter<'_, K, V> {
        match self {
            RingMap::Large(m) => Iter::Large(m.iter()),
            RingMap::Small(d) => Iter::Small(RingIter::new(d)),
        }
    }
}
impl<K: Serialize, V: Serialize> Serialize for RingMap<K, V> {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let mut it = Some(self.iter());
        serializer.collect_seq(it.take().unwrap())
    }
}
