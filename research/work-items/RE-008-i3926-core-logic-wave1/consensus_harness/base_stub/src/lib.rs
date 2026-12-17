#![forbid(unsafe_code)]
#![allow(dead_code)]

//! Clean-room node #115 `staking` collection types (`Time`, `L1Map`, `L1Set`, `JailingInfo`)
//! matching Linux x86-64 `hl-node` #115 layout and ThinLTO jemalloc codegen.

use std::collections::{btree_map, vec_deque, BTreeMap, BTreeSet, VecDeque};

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct Time {
    pub date: i32,
    pub secs: u32,
    pub frac: u32,
}

pub enum L1Map<K, V> {
    Small(VecDeque<(K, V)>),
    Large(BTreeMap<K, V>),
}

pub enum L1MapIntoIter<K, V> {
    Large(btree_map::IntoIter<K, V>),
    Small(vec_deque::IntoIter<(K, V)>),
}

impl<K, V> Iterator for L1MapIntoIter<K, V> {
    type Item = (K, V);
    fn next(&mut self) -> Option<Self::Item> {
        match self {
            Self::Small(it) => it.next(),
            Self::Large(it) => it.next(),
        }
    }
}

impl<K, V> IntoIterator for L1Map<K, V> {
    type Item = (K, V);
    type IntoIter = L1MapIntoIter<K, V>;
    fn into_iter(self) -> Self::IntoIter {
        match self {
            Self::Small(d) => L1MapIntoIter::Small(d.into_iter()),
            Self::Large(m) => L1MapIntoIter::Large(m.into_iter()),
        }
    }
}

pub enum L1Set<T> {
    Small(VecDeque<T>),
    Large(BTreeSet<T>),
}

pub struct JailingInfo {
    pub map: L1Map<[u8; 20], Time>,
    pub set: L1Set<Time>,
}
