// SPDX-License-Identifier: MIT
//! Hybrid iterator adapted from the MIT RE-012-info-borrow-lend-rows-115 probe.
mod l1map {
    pub struct Rows<I>(I);
    impl<I: Iterator> Iterator for Rows<I> {
        type Item = I::Item;
        fn next(&mut self) -> Option<Self::Item> {
            self.0.next()
        }
        fn size_hint(&self) -> (usize, Option<usize>) {
            #[cfg(no_hint)]
            return (0, None);
            #[cfg(not(no_hint))]
            self.0.size_hint()
        }
    }
    use std::collections::{BTreeMap, VecDeque};
    #[derive(Clone)]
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

#[derive(Clone, Copy, serde::Serialize)]
#[serde(rename_all = "camelCase")]
pub enum Hint {
    DateTime,
    Date,
    String,
    ShortString,
    HlPerp,
    UInt,
    UDecimal,
}
use serde::{Serialize, Serializer};
impl<K: Serialize, V: Serialize> Serialize for L1Map<K, V> {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.collect_seq(self.iter())
    }
}
#[no_mangle]
pub fn keywords(
    s: &mut serde_json::Serializer<&mut Vec<u8>>,
    v: &L1Map<String, Hint>,
) -> serde_json::Result<()> {
    v.serialize(s)
}
#[no_mangle]
pub fn display_number(
    s: &mut serde_json::Serializer<&mut Vec<u8>>,
    v: &u64,
) -> serde_json::Result<()> {
    s.collect_str(v)
}
