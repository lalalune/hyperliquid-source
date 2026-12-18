// SPDX-License-Identifier: MIT
//! Hybrid iterator adapted from the MIT RE-012-info-borrow-lend-rows-115 probe.
mod l1map {
    pub struct Rows<I>(pub I);
    impl<I: Iterator> Iterator for Rows<I> {
        type Item = I::Item;
        fn next(&mut self) -> Option<Self::Item> {
            self.0.next()
        }
        fn size_hint(&self) -> (usize, Option<usize>) {
            self.0.size_hint()
        }
    }
    use std::collections::{BTreeMap, VecDeque};
    pub enum L1Map<K, V> {
        Ring(VecDeque<(K, V)>),
        Tree(BTreeMap<K, V>),
    }
    pub enum Iter<'a, K, V> {
        Ring(std::collections::vec_deque::Iter<'a, (K, V)>),
        Tree(std::collections::btree_map::Iter<'a, K, V>),
    }
    impl<'a, K, V> Iterator for Iter<'a, K, V> {
        type Item = (&'a K, &'a V);
        fn next(&mut self) -> Option<Self::Item> {
            match self {
                Self::Ring(q) => q.next().map(|(k, v)| (k, v)),
                Self::Tree(t) => t.next(),
            }
        }
        fn size_hint(&self) -> (usize, Option<usize>) {
            match self {
                Self::Ring(q) => q.size_hint(),
                Self::Tree(t) => t.size_hint(),
            }
        }
    }
    impl<K, V> L1Map<K, V> {
        pub fn iter(&self) -> impl Iterator<Item = (&K, &V)> {
            Rows(match self {
                Self::Ring(q) => Iter::Ring(q.iter()),
                Self::Tree(t) => Iter::Tree(t.iter()),
            })
        }
    }
}
use l1map::L1Map;
pub struct Input(pub [u64; 4]);
#[repr(C)]
pub struct Row<'a>(pub Option<u64>, pub &'a Input, pub u64);
#[no_mangle]
pub fn project(m: &L1Map<u64, Input>) -> Vec<Row<'_>> {
    #[cfg(pairs)]
    let bounds = m
        .iter()
        .skip(1)
        .map(|(k, _)| Some(*k))
        .chain(std::iter::once(None));
    #[cfg(not(pairs))]
    let bounds = m
        .iter()
        .map(|(k, _)| k)
        .skip(1)
        .map(|k| Some(*k))
        .chain(std::iter::once(None));
    m.iter()
        .map(|(k, v)| (*k, v))
        .zip(bounds)
        .map(|((k, v), next)| Row(next, v, k))
        .collect()
}
const _: () = {
    assert!(size_of::<(u64, Input)>() == 40);
    assert!(size_of::<Row>() == 32);
    assert!(std::mem::offset_of!(Row, 1) == 16 && std::mem::offset_of!(Row, 2) == 24);
};
