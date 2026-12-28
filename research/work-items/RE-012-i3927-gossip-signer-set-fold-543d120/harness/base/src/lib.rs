//! Clean-room base types for RE-012 #3927 gossip signer-set fold (`0x543d120`). MIT.
#![forbid(unsafe_code)]

use std::collections::{BTreeMap, VecDeque, btree_map, vec_deque};
use std::hint::black_box;

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Debug)]
#[repr(transparent)]
pub struct Address(pub [u8; 20]);

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
#[repr(C)]
pub struct Checkpoint {
    pub rest: [u64; 9],
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
#[repr(C)]
pub struct Context {
    pub prefix: [u64; 26],
}

pub enum L1Map<K, V> {
    Small(VecDeque<(K, V)>),
    Large(BTreeMap<K, V>),
}

pub enum Owned<K, V> {
    Small(vec_deque::IntoIter<(K, V)>),
    Large(btree_map::IntoIter<K, V>),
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

impl<K, V> IntoIterator for L1Map<K, V> {
    type Item = (K, V);
    type IntoIter = Owned<K, V>;

    #[inline]
    fn into_iter(self) -> Owned<K, V> {
        match self {
            Self::Small(r) => Owned::Small(r.into_iter()),
            Self::Large(t) => Owned::Large(t.into_iter()),
        }
    }
}

/// Stand-in for `validator_weights_by_signer` (`0x4224b30`, loaded via GOT `0x64e8d08`).
#[inline(never)]
pub fn weights(checkpoint: &Checkpoint, chain: u8, ctx: &Context) -> L1Map<Address, u64> {
    black_box((checkpoint, chain, ctx));
    L1Map::Small(VecDeque::new())
}
