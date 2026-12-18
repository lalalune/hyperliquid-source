// SPDX-License-Identifier: MIT
//! Static #115 approvedBuilders probe. The iterator and auxiliary
//! users adapt RE-012-info-margin-rows-115/rows.rs. Opaque fields
//! indicate distances only. The return wrapper is a layout hypothesis.
mod l1map {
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
pub type Key = [u8; 20];
pub type Map = L1Map<Key, u64>;
#[repr(C, align(16))]
pub struct Record {
    pad: [u8; 128],
    builders: Map,
    rest: [u8; 64],
}
#[derive(PartialEq, Eq)]
pub struct Owner(Key);
impl std::hash::Hash for Owner {
    #[inline(always)]
    fn hash<H: std::hash::Hasher>(&self, h: &mut H) {
        h.write(&self.0);
    }
}
type Index = indexmap::IndexMap<Owner, Record>;
#[repr(C)]
pub struct State {
    pad: [u8; 176],
    index: Index,
}
#[no_mangle]
pub fn reader(state: &State, k: &Owner) -> Option<Vec<Key>> {
    Some(match state.index.get(k) {
        Some(r) => r
            .builders
            .iter()
            .map(|(k, _)| k)
            .copied()
            .collect::<Vec<_>>(),
        None => Vec::new(),
    })
}
#[no_mangle]
pub fn nth(m: &Map, n: usize) -> Option<(&Key, &u64)> {
    m.iter().nth(n)
}
#[no_mangle]
pub fn count(m: &Map) -> usize {
    m.iter().count()
}
#[no_mangle]
pub fn find<'a>(m: &'a Map, n: &Key) -> Option<&'a u64> {
    m.iter().find(|(k, _)| *k == n).map(|(_, v)| v)
}
const _: () = assert!(std::mem::size_of::<Record>() == 224);
const _: () = {
    use std::mem::{offset_of, size_of};
    assert!(offset_of!(State, index) == 176 && offset_of!(Record, builders) == 128);
    assert!(size_of::<(Key, u64)>() == 32 && offset_of!((Key, u64), 0) == 0);
    assert!(size_of::<Option<Vec<Key>>>() == 24 && size_of::<Key>() == 20);
};
