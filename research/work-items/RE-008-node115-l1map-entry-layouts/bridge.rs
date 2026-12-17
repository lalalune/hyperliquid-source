// MIT. Upstream crate for RE-008-node115-l1map-entry-layouts: instantiates the same BTreeMap::from_iter so the
// downstream build reuses its driftsort_main through the GOT, as 0x38825b0 does (see README.md).
#![allow(dead_code)]
use std::collections::{BTreeMap, VecDeque};

#[inline(never)]
pub fn up(v: VecDeque<(String, [u8; 20])>) -> BTreeMap<String, [u8; 20]> {
    v.into_iter().collect()
}
