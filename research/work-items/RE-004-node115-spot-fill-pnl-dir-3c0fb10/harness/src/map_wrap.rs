// SPDX-License-Identifier: MIT
//! Separate-CGU lookup wrapper keeping `BTreeMap::<usize, u64>::get` (`0x39005c0`)
//! and `VecDeque::<(usize, u64)>::binary_search_by` (`0x45547e0`) out of line.
#![forbid(unsafe_code)]

use ext::Map;
use std::collections::BTreeMap;

/// Out-of-line boundary matching `alloc::collections::btree::map::BTreeMap::<usize, u64>::get` (`0x39005c0`).
#[inline(never)]
pub fn btree_get<'a>(m: &'a BTreeMap<usize, u64>, k: &usize) -> Option<&'a u64> {
    m.get(k)
}

#[inline]
pub fn get<'a>(m: &'a Map<usize, u64>, k: &usize) -> Option<&'a u64> {
    match m {
        Map::Small(v) => v
            .binary_search_by(|(key, _)| key.cmp(k))
            .ok()
            .and_then(|i| v.get(i))
            .map(|(_, val)| val),
        Map::Large(tree) => btree_get(tree, k),
    }
}
