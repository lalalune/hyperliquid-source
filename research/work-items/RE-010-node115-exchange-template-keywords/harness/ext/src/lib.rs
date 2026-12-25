#![forbid(unsafe_code)]

use std::collections::{BTreeMap, VecDeque, btree_map, vec_deque};
use std::hint::black_box;

pub struct DropGuard(pub u64);

impl Drop for DropGuard {
    #[inline(never)]
    fn drop(&mut self) {
        if black_box(false) {
            panic!();
        }
        black_box(self);
    }
}

#[repr(u16)]
pub enum DispatchError {
    V0 = 0,
    V1(DropGuard) = 1,
    V2(String) = 2,
    V3(Vec<u8>) = 3,
    TagF8 = 0x00f8,
    ErrDrop(String) = 0x0157,
    TooLong = 0x0158,
    Msg(&'static str) = 0x0191,
    Other([u128; 6]) = 417,
}

#[repr(transparent)]
pub struct Unval<T>(pub T);

#[repr(C)]
pub struct PerpDex {
    pub _pad0: [u8; 0x50],
    pub token_50: u64,
    pub _pad1: [u8; 0x4b8],
}

#[derive(Clone)]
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

    fn next(&mut self) -> Option<Self::Item> {
        match self {
            Self::Small(it) => it.next().map(|(k, v)| (k, v)),
            Self::Large(it) => it.next(),
        }
    }

    fn size_hint(&self) -> (usize, Option<usize>) {
        match self {
            Self::Small(it) => it.size_hint(),
            Self::Large(it) => it.size_hint(),
        }
    }
}

impl<K, V> L1Map<K, V> {
    #[inline]
    pub fn len(&self) -> usize {
        match self {
            Self::Small(d) => d.len(),
            Self::Large(m) => m.len(),
        }
    }

    #[inline]
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    #[inline]
    pub fn iter(&self) -> L1MapIter<'_, K, V> {
        match self {
            Self::Small(d) => L1MapIter::Small(d.iter()),
            Self::Large(m) => L1MapIter::Large(m.iter()),
        }
    }

    #[inline]
    pub fn keys(&self) -> impl Iterator<Item = &K> {
        self.iter().map(|(k, _)| k)
    }
}

impl<K, V> Unval<L1Map<K, V>> {
    pub fn validate_10000(&self) -> Result<&L1Map<K, V>, DispatchError> {
        let _keep = String::new();
        if self.0.len() > 10_000 {
            Err(DispatchError::TooLong)
        } else {
            Ok(&self.0)
        }
    }
}
