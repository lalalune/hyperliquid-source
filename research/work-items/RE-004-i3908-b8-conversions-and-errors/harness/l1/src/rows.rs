#![forbid(unsafe_code)]
//! Build one row per perp asset of a dex.

use std::hint::black_box;
use std::ops::Range;

/// Output row (60 B, 4-aligned).
pub type Row = [u32; 15];

#[repr(C)]
pub struct Perp {
    pub pad00: [u64; 10],
    pub pdi: usize, // +0x50
}

impl Perp {
    pub fn asset(&self, index: usize) -> usize {
        crate::asset::pdi::encode(self.pdi, index)
    }
}

#[repr(C)]
pub struct RowInput<'a> {
    pub a: &'a u64,
    pub asset: &'a usize,
    pub b: &'a u64,
    pub c: &'a u64,
}

/// Boundary for `0x5362120` / `0x22e4810` (bodies not modelled).
#[inline(never)]
pub(crate) fn row(input: &RowInput<'_>) -> Row {
    black_box(input as *const _ as usize);
    black_box([0; 15])
}

#[inline(never)]
pub fn rows_5b72670(perp: &Perp, range: Range<usize>, a: &u64, b: &u64, c: &u64) -> Vec<Row> {
    range.map(|index| perp.asset(index)).map(|asset| row(&RowInput { a, asset: &asset, b, c })).collect()
}

#[inline(never)]
pub fn anchor() {
    black_box(rows_5b72670 as fn(&Perp, Range<usize>, &u64, &u64, &u64) -> Vec<Row>);
}
