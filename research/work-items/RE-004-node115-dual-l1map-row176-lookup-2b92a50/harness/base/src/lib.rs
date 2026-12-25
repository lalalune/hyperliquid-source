//! Clean-room `#![forbid(unsafe_code)]` support types for node #115 FDE
//! `0x2b92a50..0x2b92be6` (`406 B`, FDE index `37515`, `LSDA = None`).
//!
//! Models the hybrid `VecDeque<(K, V)>` / `BTreeMap<K, V>` map (`L1Map`),
//! the 176-byte (`0xb0`) value row (`Row176`), the two 8-byte unsigned key
//! wrappers (`KeyA`, `KeyB`), and the fallback error enum (`LookupErr`,
//! discriminant `0x09` on variant `V9`).
//!
//! All crate, module, type, and function names are descriptive placeholders
//! grounded in observed binary layouts and call edges, not recovered private
//! identifiers.

#![forbid(unsafe_code)]

use std::collections::{BTreeMap, VecDeque};

/// 176-byte (`0xb0`), 8-byte-aligned row payload observed in `0x2b92a50`
/// (`LeafNode` key offset `+0x798`, `len` offset `+0x7f2`, `VecDeque` entry
/// stride `0xb8 = 184 B`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Row176(pub [u64; 22]);

/// Primary map 8-byte unsigned key wrapper.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct KeyA(pub u64);

/// Fallback map 8-byte unsigned key wrapper.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct KeyB(pub u64);

/// Error enum whose unit variant `V9` encodes byte `0x09` at `[sret+0x1]`
/// inside `Result<&Row176, LookupErr>` (`size = 24 B`, `sret` in `rdi`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LookupErr {
    V0,
    V1,
    V2,
    V3,
    V4,
    V5,
    V6,
    V7,
    V8,
    V9,
    Wide([u8; 16]),
}

/// Hybrid sorted map backed by `VecDeque<(K, V)>` (capacity `< 2^63`) or
/// `BTreeMap<K, V>` (niche discriminant `0x8000_0000_0000_0000` at word 0).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum L1Map<K, V> {
    Small(VecDeque<(K, V)>),
    Large(BTreeMap<K, V>),
}

impl<K: Ord, V> L1Map<K, V> {
    pub fn get(&self, key: &K) -> Option<&V> {
        match self {
            Self::Small(deque) => deque
                .binary_search_by(|(k, _)| k.cmp(key))
                .ok()
                .and_then(|idx| deque.get(idx).map(|(_, v)| v)),
            Self::Large(map) => map.get(key),
        }
    }
}

/// Non-generic fallback query in its own submodule/CGU: ThinLTO imports
/// `get_fallback` into `lookup_row` at depth 1 while depth-2 import decay
/// keeps `NodeRef::search_tree` and `VecDeque::binary_search_by` out-of-line,
/// reproducing node #115's exact call-edge split (`0x35bf460` / `0x4556410`).
pub mod m1 {
    use super::*;

    pub fn get_fallback(m: &L1Map<KeyB, Row176>, key: KeyB) -> Result<&Row176, LookupErr> {
        m.get(&key).ok_or(LookupErr::V9)
    }
}

/// External callers pinning `BTreeMap<KeyB, Row176>::search_tree` in separate
/// CGUs, matching node #115's 99-caller out-of-line `0x35bf460` instance.
pub mod m2 {
    use super::*;

    #[inline(never)]
    pub fn touch_b1(m: &BTreeMap<KeyB, Row176>, k: &KeyB) -> Option<u64> {
        m.get(k).map(|r| r.0[0])
    }
}

pub mod m3 {
    use super::*;

    #[inline(never)]
    pub fn touch_b2(m: &BTreeMap<KeyB, Row176>, k: &KeyB) -> Option<u64> {
        m.get(k).map(|r| r.0[1])
    }
}
