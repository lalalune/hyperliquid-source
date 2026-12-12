//! Independently authored pair-container whose `Serialize` impl drives
//! rmp-serde 1.3.0 `Serializer::collect_seq` with an iterator that is either a
//! `BTreeMap` iterator or a `VecDeque<(K, V)>` iterator yielding `(&K, &V)`.
//! Shape inferred from node #115 bodies (0x48-byte iterator moved by pointer,
//! word-0 tag value 2 selecting the two-slice `VecDeque` walk, `length` at +0x40
//! for the B-tree walk). Names are harness-local; the Hyperliquid type name is
//! not recovered.
#![allow(dead_code)]

use serde::{Serialize, Serializer};
use std::collections::{btree_map, vec_deque, BTreeMap, VecDeque};

pub enum PairStore<K, V> {
    Tree(BTreeMap<K, V>),
    Deque(VecDeque<(K, V)>),
}

pub enum PairIter<'a, K, V> {
    Deque(vec_deque::Iter<'a, (K, V)>),
    Tree(btree_map::Iter<'a, K, V>),
}

impl<'a, K, V> Iterator for PairIter<'a, K, V> {
    type Item = (&'a K, &'a V);
    #[inline]
    fn next(&mut self) -> Option<Self::Item> {
        match self {
            PairIter::Tree(it) => tree_next(it),
            PairIter::Deque(it) => it.next().map(|(k, v)| (k, v)),
        }
    }
    fn size_hint(&self) -> (usize, Option<usize>) {
        match self {
            PairIter::Deque(it) => it.size_hint(),
            PairIter::Tree(it) => it.size_hint(),
        }
    }
}

/// Out-of-line B-tree step: #115 calls the `btree_map::Iter::next` body
/// (e.g. 0x238b800) instead of inlining it into `collect_seq`.
#[inline(never)]
fn tree_next<'a, K, V>(it: &mut btree_map::Iter<'a, K, V>) -> Option<(&'a K, &'a V)> {
    it.next()
}

impl<K, V> PairStore<K, V> {
    #[inline]
    pub fn iter(&self) -> PairIter<'_, K, V> {
        match self {
            PairStore::Tree(m) => PairIter::Tree(m.iter()),
            PairStore::Deque(d) => PairIter::Deque(d.iter()),
        }
    }
}

impl<K: Serialize, V: Serialize> Serialize for PairStore<K, V> {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.collect_seq(self.iter())
    }
}

/// Forces the unknown-length (`Serializer<Vec<u8>, DefaultConfig>`) instantiation.
pub struct UnknownLen<'a, T>(pub &'a [T]);
impl<'a, T: Serialize> Serialize for UnknownLen<'a, T> {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        use serde::ser::SerializeSeq;
        let mut seq = serializer.serialize_seq(None)?;
        for x in self.0 {
            seq.serialize_element(x)?;
        }
        seq.end()
    }
}

macro_rules! ps_suite {
    ($m:ident, $K:ty, $V:ty, $k:expr, $v:expr) => {
        pub mod $m {
            use super::*;
            #[inline(never)]
            pub fn run() {
                let mut t = BTreeMap::new();
                t.insert($k, $v);
                let st: PairStore<$K, $V> = PairStore::Tree(t);
                let _ = std::hint::black_box(rmp_serde::to_vec(std::hint::black_box(&st)));
                let _ = std::hint::black_box(rmp_serde::to_vec(std::hint::black_box(&UnknownLen(std::slice::from_ref(&st)))));
            }
        }
    };
}

ps_suite!(ps_s_s, String, String, String::new(), String::new());
ps_suite!(ps_u64_u64, u64, u64, 1u64, 2u64);

#[inline(never)]
pub fn run_all() {
    ps_s_s::run();
    ps_u64_u64::run();
}
