#![forbid(unsafe_code)]
#![allow(dead_code)]

use std::collections::{BTreeMap, VecDeque};

pub const MAX_ACTION_COLLECTION_LEN: usize = 10_000;

/// Clean-room reconstruction of node #115's 32-byte `L1Map<K, V>`.
/// Variant 0 (`Small(VecDeque<(K, V)>)`) shares the niche tag `0x8000_0000_0000_0000`
/// at offset `+0x00` with variant 1 (`Large(BTreeMap<K, V>)`); both store `len` at `+0x18`.
pub enum L1Map<K, V> {
    Small(VecDeque<(K, V)>),
    Large(BTreeMap<K, V>),
}

impl<K, V> L1Map<K, V> {
    #[inline]
    pub fn len(&self) -> usize {
        match self {
            L1Map::Small(v) => v.len(),
            L1Map::Large(m) => m.len(),
        }
    }

    #[inline]
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

/// Clean-room `#[repr(u16)]` admission outcome carrying node #115's exact wire-validation
/// discriminants: `0x158` (`344`, length-limit rejection) and `0x1a2` (`418`, accepted payload).
#[repr(u16)]
pub enum Outcome<T> {
    TooManyElements = 0x158,
    Ok(T) = 0x1a2,
}
