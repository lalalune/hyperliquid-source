// MIT. Adapted from RE-001-i3912-l1map-par-dedup/probe for the nested 56-byte row.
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
        #[cfg(not(flat))]
        return Self::pack(v);
        #[cfg(flat)]
        if v.len() > 64 {
            L1Map::Large(v.into_iter().collect())
        } else {
            let mut d = VecDeque::from(v);
            d.shrink_to_fit();
            L1Map::Small(d)
        }
    }
}
#[cfg(not(flat))]
impl<K: Ord, V> L1Map<K, V> {
    #[inline]
    fn pack(v: Vec<(K, V)>) -> Self {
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
pub type Value = L1Map<u64, u64>;

#[inline(never)]
pub fn collect(src: &[(Address, u64)], k: &u64) -> L1Map<Address, Value> {
    src.par_iter()
        .filter_map(|(a, b)| Some((*a, L1Map::Small(VecDeque::from([(*b, *k)])))))
        .collect()
}
