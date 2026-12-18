// SPDX-License-Identifier: MIT
// RE-008, adapted from staking identity batch 25 and reward rows.
use std::collections::{BTreeMap, VecDeque};

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
#[repr(transparent)]
pub struct Address([u8; 20]);

pub enum L1Map<K, V> {
    Small(VecDeque<(K, V)>),
    Large(BTreeMap<K, V>),
}

impl<K: Ord, V> L1Map<K, V> {
    #[inline(always)]
    fn sort(rows: &mut [(K, V)]) {
        rows.sort_by(|(a, _), (b, _)| a.cmp(b));
    }
    #[inline(always)]
    fn from_sorted_vec(vec: Vec<(K, V)>) -> Self {
        if vec.len() > 64 {
            Self::Large(vec.into_iter().collect())
        } else {
            let mut d = VecDeque::from(vec);
            d.shrink_to_fit();
            Self::Small(d)
        }
    }
}

impl<K: Ord, V> FromIterator<(K, V)> for L1Map<K, V> {
    #[inline(never)]
    fn from_iter<I: IntoIterator<Item = (K, V)>>(iter: I) -> Self {
        let mut vec: Vec<(K, V)> = iter.into_iter().collect();
        Self::sort(&mut vec);
        vec.dedup_by(|a, b| {
            if a.0 == b.0 {
                std::mem::swap(a, b);
                true
            } else {
                false
            }
        });
        Self::from_sorted_vec(vec)
    }
}

pub enum Owned<K, V> {
    Small(std::collections::vec_deque::IntoIter<(K, V)>),
    Large(std::collections::btree_map::IntoIter<K, V>),
}
impl<K, V> Iterator for Owned<K, V> {
    type Item = (K, V);
    fn next(&mut self) -> Option<Self::Item> {
        match self {
            Self::Small(r) => r.next(),
            Self::Large(t) => t.next(),
        }
    }
    fn size_hint(&self) -> (usize, Option<usize>) {
        match self {
            Self::Small(r) => r.size_hint(),
            Self::Large(t) => t.size_hint(),
        }
    }
}
impl<K: Ord + Copy, V> L1Map<K, V> {
    pub fn get(&self, key: &K) -> Option<&V> {
        match self {
            Self::Small(rows) => rows
                .binary_search_by(|(k, _)| (*k).cmp(&*key))
                .ok()
                .and_then(|idx| rows.get(idx).map(|(_, v)| v)),
            Self::Large(rows) => rows.get(key),
        }
    }
}
#[repr(C)]
pub struct Profile {
    prefix: [u64; 7],
    tag: u32,
    pub signer: Address,
    tail: u64,
}
#[repr(C)]
pub struct Context {
    prefix: [u64; 26],
    pub profiles: L1Map<Address, Profile>,
}

pub fn sorted(rows: Vec<(Address, u64)>) -> L1Map<Address, u64> {
    rows.into_iter().collect()
}
