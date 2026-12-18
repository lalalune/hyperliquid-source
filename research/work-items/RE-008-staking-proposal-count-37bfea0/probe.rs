// SPDX-License-Identifier: MIT
// Adapted from RE-008-staking-unit-expiry-37c0a80.
use std::collections::{BTreeMap, VecDeque, btree_map, vec_deque};

pub use inner::*;
mod inner {
    use super::*;
    pub enum L1Map<K, V> {
        Small(VecDeque<(K, V)>),
        Large(BTreeMap<K, V>),
    }

    pub enum L1MapIter<'a, K, V> {
        Small(vec_deque::Iter<'a, (K, V)>),
        Large(btree_map::Iter<'a, K, V>),
    }

    impl<'a, K, V> Iterator for L1MapIter<'a, K, V> {
        type Item = (&'a K, &'a V);
        #[inline]
        fn size_hint(&self) -> (usize, Option<usize>) {
            match self {
                Self::Small(r) => r.size_hint(),
                Self::Large(t) => t.size_hint(),
            }
        }
        fn next(&mut self) -> Option<Self::Item> {
            match self {
                Self::Small(it) => it.next().map(|(k, v)| (k, v)),
                Self::Large(it) => it.next(),
            }
        }
    }

    impl<K, V> L1Map<K, V> {
        #[inline]
        pub fn iter(&self) -> L1MapIter<'_, K, V> {
            match self {
                Self::Small(d) => L1MapIter::Small(d.iter()),
                Self::Large(m) => L1MapIter::Large(m.iter()),
            }
        }
    }
    impl<K, V> L1Map<K, V> {
        #[inline(always)]
        pub fn values(&self) -> impl Iterator<Item = &V> {
            self.iter().map(|x| x.1)
        }
    }
}
type Key = [u8; 32];
type User = [u8; 20];
#[repr(C)]
pub struct Proposal {
    prefix: [u32; 25],
    proposer: User,
    tail: u64,
}
#[unsafe(no_mangle)]
pub fn count(m: &L1Map<Key, Proposal>, user: User) -> usize {
    m.values().filter(|p| p.proposer == user).count()
}
