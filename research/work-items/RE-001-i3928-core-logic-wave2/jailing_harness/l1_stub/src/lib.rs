#![forbid(unsafe_code)]
#![allow(dead_code)]

//! Clean-room node #115 `staking` / `c_staking/jailing.rs` helper entrypoints
//! that materialize the 4 Wave 2 first-party FDEs under ThinLTO + `tikv-jemallocator`.

use base_stub::{JailingInfo, L1Map, L1MapIntoIter, Time};
use std::collections::{BTreeMap, VecDeque};
use std::hint::black_box;

#[inline(never)]
pub fn drop_box_into_iter(b: Box<L1MapIntoIter<[u8; 20], Time>>) {
    drop(b);
}

#[inline(never)]
pub fn drop_l1map_unit_jailing(m: L1Map<(), JailingInfo>) {
    drop(m);
}

#[inline(never)]
pub fn probe_btree_unit(bm: &mut BTreeMap<(), JailingInfo>) -> Option<JailingInfo> {
    let _ = black_box(bm.get(&()));
    bm.remove(&())
}

#[inline(never)]
pub fn vd_bsearch_32_by(d: &VecDeque<([u8; 32], u64)>, k: &[u8; 32]) -> Result<usize, usize> {
    d.binary_search_by(|(key, _)| key.cmp(k))
}
