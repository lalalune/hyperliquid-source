// MIT. Upstream crate for RE-008-node115-l1map-entry-global-layouts: instantiates the same BTreeMap::from_iter so
// the downstream build reuses its driftsort_main through the GOT (see README.md).
#![allow(dead_code)]
use std::collections::{BTreeMap, VecDeque};

#[inline(never)]
pub fn up(v: VecDeque<(([u8; 20], u64), [u64; 4])>) -> BTreeMap<([u8; 20], u64), [u64; 4]> {
    v.into_iter().collect()
}
