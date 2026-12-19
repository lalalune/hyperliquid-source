// SPDX-License-Identifier: MIT
// Adapted from RE-001-node115-l1-margin-closure/tiers.rs. Only Value uses Rust field layout.
use std::num::NonZeroU8;
#[repr(C)]
pub struct Tier {
    pub lower: u64,
    pub deduction: u64,
    pub leverage: NonZeroU8,
}
pub struct Value {
    pub leverage: NonZeroU8,
    pub deduction: u64,
    pub upper: Option<u64>,
}
// Share the stable sort instantiation between the upstream and downstream users.
#[inline(always)]
pub fn sort_rows(rows: &mut [(u64, Value)]) {
    rows.sort_by_key(|r| r.0)
}
pub fn sort_snapshot(rows: &mut [(u64, Value)]) {
    sort_rows(rows)
}

const _: () = {
    assert!(std::mem::size_of::<Value>() == 32);
    assert!(std::mem::offset_of!(Value, upper) == 0);
    assert!(std::mem::offset_of!(Value, deduction) == 16);
    assert!(std::mem::offset_of!(Value, leverage) == 24);
};
