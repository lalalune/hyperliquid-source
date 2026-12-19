//! L1Map built from a parallel iterator, as #115 does at 0x3c6dc40: collect, stable sort by key,
//! keep the last value of each key, then a ring (at most 64 entries) or a B-tree.
//! The value type is a stand-in of the observed size (32 bytes); only the 20-byte key is read.
use rayon::prelude::*;
use std::collections::{BTreeMap, VecDeque};

pub enum L1Map<K, V> {
    Small(VecDeque<(K, V)>),
    Large(BTreeMap<K, V>),
}

impl<K: Ord + Send, V: Send> FromParallelIterator<(K, V)> for L1Map<K, V> {
    #[inline(never)]
    fn from_par_iter<I: IntoParallelIterator<Item = (K, V)>>(par_iter: I) -> Self {
        let mut v: Vec<(K, V)> = par_iter.into_par_iter().collect();
        v.sort_by(|a, b| a.0.cmp(&b.0));
        v.dedup_by(|a, b| {
            if a.0 == b.0 {
                std::mem::swap(a, b);
                true
            } else {
                false
            }
        });
        if v.len() > 64 {
            L1Map::Large(v.into_iter().collect())
        } else {
            let mut d = VecDeque::from(v);
            d.shrink_to_fit();
            L1Map::Small(d)
        }
    }
}

pub type Address = [u8; 20];
pub type Value = [u64; 4];

#[inline(never)]
pub fn collect(src: &[(Address, u64)], k: &u64) -> L1Map<Address, Value> {
    src.par_iter().map(|(a, b)| (*a, [*b, *k, 0, 1])).collect()
}

#[inline(never)]
pub fn collect_set(src: &[(Address, u64)]) -> L1Map<Address, ()> {
    src.par_iter().map(|(a, _)| (*a, ())).collect()
}

#[inline(never)]
pub fn collect_pair(src: &[(Address, u64)], k: &u64) -> L1Map<Address, [u64; 2]> {
    src.par_iter().map(|(a, b)| (*a, [*b, *k])).collect()
}

#[inline(never)]
pub fn collect_rows(src: &[(Address, u64)], k: &u64) -> L1Map<Address, Vec<[u64; 6]>> {
    src.par_iter().map(|(a, b)| (*a, vec![[*b; 6]; *k as usize])).collect()
}
