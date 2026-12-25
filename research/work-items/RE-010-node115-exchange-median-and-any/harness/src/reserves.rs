// SPDX-License-Identifier: MIT
//! Scans of a user's reserve rows (key and four words; word 1 is tested by both functions, word 3 by one).
use crate::l1_map::L1Map;

pub struct Row {
    pub a: u64,
    pub b: u64,
    pub c: u64,
    pub d: u64,
}

/// 0x36943f0
pub fn any_open(rows: &L1Map<u64, Row>) -> bool {
    rows.values().any(|r| r.b != 0 || r.d != 0)
}

/// 0x3693030
pub fn any_first(rows: &L1Map<u64, Row>) -> bool {
    rows.values().any(|r| r.b != 0)
}

/// Build device: weight for this module's codegen unit, so that it is not merged with another one.
pub fn weight(x: u64) {
    x10! { x10! { x10! { std::hint::black_box(x); std::hint::black_box(x); std::hint::black_box(x); std::hint::black_box(x); } } }
}
