//! L1Map as in RE-009-node115-abci-locus-msc-field/probe/base_l1map: a BTreeMap, or a VecDeque of pairs while small.
use std::collections::{BTreeMap, VecDeque};

pub enum L1Map<K, V> {
    Large(BTreeMap<K, V>),
    Small(VecDeque<(K, V)>),
}

enum L1MapIterInner<'a, K, V> {
    Small(std::collections::vec_deque::Iter<'a, (K, V)>),
    Large(std::collections::btree_map::Iter<'a, K, V>),
}

pub struct L1MapIter<'a, K, V>(L1MapIterInner<'a, K, V>);

impl<'a, K, V> Iterator for L1MapIter<'a, K, V> {
    type Item = (&'a K, &'a V);
    fn next(&mut self) -> Option<Self::Item> {
        match &mut self.0 {
            L1MapIterInner::Large(it) => large_next(it),
            L1MapIterInner::Small(it) => it.next().map(|(k, v)| (k, v)),
        }
    }
}

impl<K, V> L1Map<K, V> {
    #[inline]
    pub fn iter(&self) -> L1MapIter<'_, K, V> {
        let inner = match self {
            L1Map::Large(m) => L1MapIterInner::Large(m.iter()),
            L1Map::Small(d) => L1MapIterInner::Small(d.iter()),
        };
        L1MapIter(inner)
    }
}

/// Stand-in for the out-of-line btree Iter::next instance of the L1Map crate (0x5135060 in node #115).
#[inline(never)]
pub fn large_next<'a, K, V>(it: &mut std::collections::btree_map::Iter<'a, K, V>) -> Option<(&'a K, &'a V)> {
    it.next()
}
