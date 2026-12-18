// SPDX-License-Identifier: MIT
type Row = (usize, u64);

#[inline(always)]
pub fn order(v: &mut [Row]) {
    v.sort_by_key(|r| r.0);
}

// Also instantiate the same stable sort in this crate.
pub fn ordered(mut v: Vec<Row>) -> Vec<Row> {
    order(&mut v);
    v
}
