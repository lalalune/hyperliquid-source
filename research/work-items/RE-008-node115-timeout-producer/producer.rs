//! RE-008 #3926. The two input representations to timeout dispatch.
//! Layout model from consensus-identity-batch-24, using Rayon iterators.
use rayon::collections::{btree_map, vec_deque};
use rayon::prelude::*;
use std::collections::{BTreeMap, VecDeque};

type Address = [u8; 20];

#[repr(C)]
pub struct Signature {
    pub r: [u64; 4],
    pub s: [u64; 4],
    pub v: u8,
}

pub struct TimeoutSignature {
    #[cfg(not(no_round))]
    pub round: u64,
    pub signature: Signature,
}

pub enum L1Map<K, V> {
    Small(VecDeque<(K, V)>),
    Large(BTreeMap<K, V>),
}

pub enum Iter<'a, K: Ord + Sync, V: Sync> {
    Small(vec_deque::Iter<'a, (K, V)>),
    Large(btree_map::Iter<'a, K, V>),
}

pub struct Producer<T>(pub T);

impl<K: Ord + Sync, V: Sync> L1Map<K, V> {
    #[inline(never)]
    pub fn entries(&self) -> Producer<Iter<'_, K, V>> {
        Producer(match self {
            Self::Small(ring) => Iter::Small(ring.par_iter()),
            Self::Large(tree) => Iter::Large(tree.par_iter()),
        })
    }
}

#[no_mangle]
pub fn split(map: &L1Map<Address, TimeoutSignature>) -> Producer<Iter<'_, Address, TimeoutSignature>> {
    map.entries()
}
