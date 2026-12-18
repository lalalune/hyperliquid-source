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
            #[cfg(no_lower_bound)]
            return (0, self.0.size_hint().1);
            #[cfg(not(no_lower_bound))]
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
#[derive(Clone)]
pub enum Variant {
    Double(String, String),
    Empty,
    Single(String),
}
// Layout projection only. Field meanings and inner key type remain open.
#[derive(Clone)]
pub struct Template {
    pub variant: Variant,
    pub a: String,
    pub b: String,
    pub map: L1Map<String, u64>,
}
#[no_mangle]
pub fn templates(rows: &L1Map<String, Template>) -> Vec<(String, Template)> {
    rows.iter().map(|(k, v)| (k.clone(), v.clone())).collect()
}
const _: () = {
    use std::mem::offset_of;
    assert!(size_of::<Template>() == 128);
    assert!(size_of::<(String, Template)>() == 152);
    assert!(offset_of!(Template, variant) == 80);
    assert!(offset_of!(Template, map) == 48);
    assert!(size_of::<l1map::Iter<String, Template>>() == 72);
};
