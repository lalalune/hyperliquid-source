// SPDX-License-Identifier: MIT
//! The ring-or-tree map, as in `src/node115-base/src/l1_map.rs`, and the overflow report.
use std::collections::{BTreeMap, VecDeque};
use std::panic::Location;

pub enum L1Map<K, V> {
    Small(VecDeque<(K, V)>),
    Large(BTreeMap<K, V>),
}

impl<K: Ord, V> L1Map<K, V> {
    pub fn contains_key(&self, key: &K) -> bool {
        match self {
            Self::Small(rows) => rows.binary_search_by(|(k, _)| k.cmp(key)).is_ok(),
            Self::Large(rows) => rows.contains_key(key),
        }
    }
}

/// 0x4524e40 (body not modelled).
#[inline(never)]
pub fn overflow_event(kind: u8, at: &'static Location<'static>) {
    std::hint::black_box((kind, at));
}
