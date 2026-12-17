// SPDX-License-Identifier: MIT
#![forbid(unsafe_code)]

use std::collections::BTreeMap;

/// 32-byte exchange value layout (`u64` tag + `String`).
#[derive(Debug, PartialEq, Eq)]
#[repr(C)]
pub struct Val32 {
    pub tag: u64,
    pub s: String,
}

/// Upstream instantiation so downstream `BTreeMap::from_iter` calls `driftsort_main` via GOT.
#[inline(never)]
pub fn bt_dep_32(v: Vec<(u64, Val32)>) -> BTreeMap<u64, Val32> {
    BTreeMap::from_iter(v)
}
