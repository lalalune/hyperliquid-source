// SPDX-License-Identifier: MIT
#![forbid(unsafe_code)]

use std::collections::BTreeMap;

/// Two-variant discriminant carrying niche value 3 for Option<(u64, Val128)>.
#[derive(Debug, PartialEq, Eq)]
#[repr(u64)]
pub enum E2 {
    A = 0,
    B = 1,
}

/// 128-byte orderbook value layout (Drop, niche at +0x00).
#[derive(Debug, PartialEq, Eq)]
#[repr(C)]
pub struct Val128 {
    pub e: E2,
    pub v: Vec<String>,
    pub m: BTreeMap<u64, String>,
    pub s: String,
    pub rest: [u64; 6],
}

/// Upstream instantiation so downstream `BTreeMap::from_iter` calls `driftsort_main` via GOT.
#[inline(never)]
pub fn bt_dep_128(v: Vec<(u64, Val128)>) -> BTreeMap<u64, Val128> {
    BTreeMap::from_iter(v)
}
