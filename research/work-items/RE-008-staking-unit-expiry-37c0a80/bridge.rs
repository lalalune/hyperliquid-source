// SPDX-License-Identifier: MIT
// RE-008, adapted from staking-vote-expiry-4230410 and staking-signer-rows-3dbfff0.
use std::collections::{BTreeMap, VecDeque, btree_map, vec_deque};

#[repr(C)]
#[derive(Copy, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct Time {
    pub date: i32,
    pub secs: u32,
    pub frac: u32,
}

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
        pub fn values(&self) -> impl Iterator<Item = &V> {
            self.iter().map(|x| x.1)
        }
    }
    impl<K: Ord, V> L1Map<K, V> {
        pub fn get(&self, k: &K) -> Option<&V> {
            match self {
                Self::Small(r) => r
                    .binary_search_by(|(a, _)| a.cmp(k))
                    .ok()
                    .and_then(|i| r.get(i).map(|x| &x.1)),
                Self::Large(m) => m.get(k),
            }
        }
    }
}
impl Time {
    #[inline(always)]
    pub fn due(&self, now: &Time) -> bool {
        if self.date == now.date {
            std::hint::select_unpredictable(
                self.secs == now.secs,
                self.frac <= now.frac,
                self.secs <= now.secs,
            )
        } else {
            self.date <= now.date
        }
    }
}
