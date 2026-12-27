// SPDX-License-Identifier: MIT
//! Hybrid ordered map: a VecDeque of rows while small, a BTreeMap when large.
use std::collections::{BTreeMap, VecDeque};

pub enum L1Map<K, V> {
    Ring(VecDeque<(K, V)>),
    Tree(BTreeMap<K, V>),
}
pub struct Pairs<'a, K, V>(std::collections::vec_deque::Iter<'a, (K, V)>);
impl<'a, K, V> Iterator for Pairs<'a, K, V> {
    type Item = (&'a K, &'a V);
    fn next(&mut self) -> Option<Self::Item> {
        self.0.next().map(|(k, v)| (k, v))
    }
    fn size_hint(&self) -> (usize, Option<usize>) {
        self.0.size_hint()
    }
}
pub enum Either<L, R> {
    Left(L),
    Right(R),
}
impl<L: Iterator, R: Iterator<Item = L::Item>> Iterator for Either<L, R> {
    type Item = L::Item;
    fn next(&mut self) -> Option<Self::Item> {
        match self {
            Self::Left(left) => left.next(),
            Self::Right(right) => right.next(),
        }
    }
    fn size_hint(&self) -> (usize, Option<usize>) {
        match self {
            Self::Left(left) => left.size_hint(),
            Self::Right(right) => right.size_hint(),
        }
    }
}
pub struct Rows<I>(I);
impl<I: Iterator> Iterator for Rows<I> {
    type Item = I::Item;
    fn next(&mut self) -> Option<Self::Item> {
        self.0.next()
    }
    fn size_hint(&self) -> (usize, Option<usize>) {
        self.0.size_hint()
    }
}
impl<K, V> L1Map<K, V> {
    pub fn iter(&self) -> impl Iterator<Item = (&K, &V)> {
        Rows(match self {
            Self::Ring(rows) => Either::Left(Pairs(rows.iter())),
            Self::Tree(rows) => Either::Right(rows.iter()),
        })
    }
}
