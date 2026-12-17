// SPDX-License-Identifier: MIT
use std::num::NonZeroU8;
#[repr(C)]
pub struct Tier {
    pub lower: u64,
    pub deduction: u64,
    pub leverage: NonZeroU8,
}
#[repr(C)]
pub struct Value {
    pub upper: Option<u64>,
    pub deduction: u64,
    pub leverage: NonZeroU8,
}
// Share the stable sort instantiation between the upstream and downstream users.
#[inline(always)]
pub fn sort_rows(rows: &mut [(u64, Value)]) {
    rows.sort_by_key(|r| r.0)
}
pub fn sort_snapshot(rows: &mut [(u64, Value)]) {
    sort_rows(rows)
}
