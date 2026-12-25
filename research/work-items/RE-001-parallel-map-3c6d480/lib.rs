// MIT. Adapted from RE-001-parallel-nested-3c6e0e0. Producers model iterator layout only.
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
        Self::pack(v)
    }
}
impl<K: Ord, V> L1Map<K, V> {
    #[inline(always)]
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
#[cfg(spot)]
type Value = ();
#[cfg(rank)]
type Value = (f64, Address);
#[cfg(words)]
type Value = [u64; 2];
#[cfg(funding)]
type Value = (Vec<[u64; 9]>, [u64; 7]);
#[cfg(plain)]
type Value = (Vec<[u64; 2]>, [u64; 2]);
#[cfg(pair)]
type Value = (Option<Vec<[u64; 2]>>, [u64; 2]);
#[cfg(deficit)]
type Value = Vec<[u64; 6]>;
#[cfg(all(flag, not(bools)))]
type Value = [u8; 2];
#[cfg(bools)]
type Value = (bool, bool);

#[cfg(not(any(flag, tree)))]
#[inline(never)]
pub fn collect(src: &[(Address, u64)], k: &u64) -> L1Map<Address, Value> {
    src.par_iter()
        .filter_map(|(a, b)| (b > k).then(|| (*a, Value::default())))
        .collect()
}
#[cfg(flag)]
#[inline(never)]
pub fn collect(src: &[(Address, u64)], k: &[u64; 4]) -> L1Map<Address, Value> {
    let keys = *k;
    #[cfg(not(bools))]
    const VALUE: Value = [1, 0];
    #[cfg(bools)]
    const VALUE: Value = (true, false);
    src.par_iter()
        .filter_map(move |(a, b)| keys.contains(b).then(|| (*a, VALUE)))
        .collect()
}
#[cfg(tree)]
#[inline(never)]
pub fn collect(src: &[(u64, bool)], k: &[u64; 3]) -> L1Map<(u64, bool), BTreeMap<u64, [u64; 3]>> {
    let keys = *k;
    src.par_iter()
        .filter_map(move |a| keys.contains(&a.0).then(|| (*a, BTreeMap::new())))
        .collect()
}
