// SPDX-License-Identifier: MIT
#![forbid(unsafe_code)]

use node115_ex_btfi_dep_w6::{Val32, bt_dep_32};
use std::collections::BTreeMap;
use std::hint::black_box;
use tikv_jemallocator::Jemalloc;

#[global_allocator]
static ALLOC: Jemalloc = Jemalloc;

/// Non-Drop iterator yielding `(u64, Val32)` entries.
pub struct NonDropIter32(pub u64);

impl Iterator for NonDropIter32 {
    type Item = (u64, Val32);
    #[inline(never)]
    fn next(&mut self) -> Option<Self::Item> {
        if self.0 == 0 {
            return None;
        }
        self.0 -= 1;
        Some((self.0, Val32 { tag: self.0, s: String::new() }))
    }
}

/// Exchange `BTreeMap<u64, Val32>::from_iter` over a non-Drop iterator.
#[inline(never)]
pub fn ex_bt_from_nd(it: NonDropIter32) -> BTreeMap<u64, Val32> {
    BTreeMap::from_iter(it)
}

pub fn retain_all() {
    black_box(bt_dep_32 as fn(Vec<(u64, Val32)>) -> BTreeMap<u64, Val32>);
    black_box(ex_bt_from_nd as fn(NonDropIter32) -> BTreeMap<u64, Val32>);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn empty_and_small_iter_builds_sorted_btree() {
        assert!(ex_bt_from_nd(NonDropIter32(0)).is_empty());
        let m = ex_bt_from_nd(NonDropIter32(5));
        assert_eq!(m.len(), 5);
        for k in 0u64..5 {
            assert_eq!(m[&k].tag, k);
        }
    }

    #[test]
    fn large_iter_exercises_driftsort_path() {
        let m = ex_bt_from_nd(NonDropIter32(64));
        assert_eq!(m.len(), 64);
        assert_eq!(m.keys().copied().collect::<Vec<_>>(), (0u64..64).collect::<Vec<_>>());
    }
}
