// SPDX-License-Identifier: MIT
//! Fill rows and their total.
use crate::qtys::{Notional, Size};
use std::num::NonZeroU64;

/// Asset number, size and notional of one fill.
#[derive(Clone, Copy)]
#[repr(C)]
pub struct Fill {
    pub asset: u64,
    pub size: Size,
    pub notional: Notional,
}
/// 0x278-byte row of the perp path; only the triple at +0x248 is read.
#[repr(C)]
pub struct PerpRow {
    pub before: [u64; 73],
    pub fill: Fill,
    pub after: [u64; 3],
}
/// 0x288-byte row of the spot path; only the triple at +0x258 is read.
#[repr(C)]
pub struct SpotRow {
    pub before: [u64; 75],
    pub fill: Fill,
    pub after: [u64; 3],
}
pub struct Total {
    pub price: NonZeroU64,
    pub size: Size,
    pub notional: Notional,
    pub asset: u64,
}
trait Row {
    fn fill(&self) -> Fill;
}
impl Row for PerpRow {
    #[inline]
    fn fill(&self) -> Fill {
        self.fill
    }
}
impl Row for SpotRow {
    #[inline]
    fn fill(&self) -> Fill {
        self.fill
    }
}

/// Sum of all rows; None when there is no row, when a row has another asset, when size > notional or when size is 0.
#[inline(always)]
fn total<T: Row>(rows: &[T]) -> Option<Total> {
    let (first, rest) = rows.split_first()?;
    let mut sum = first.fill();
    let other = rest.iter().position(|row| {
        let Fill { asset, size, notional } = row.fill();
        sum.size = sum.size + size;
        sum.notional = sum.notional + notional;
        asset != sum.asset
    });
    if other.is_some() {
        return None;
    }
    if sum.size.0 > sum.notional.0 || sum.size.0.wrapping_sub(1) >= sum.notional.0 {
        return None;
    }
    let price = NonZeroU64::new(sum.notional.0 / sum.size.0)?;
    Some(Total { price, size: sum.size, notional: sum.notional, asset: sum.asset })
}

pub fn perp_total(rows: &[PerpRow]) -> Option<Total> {
    total(rows)
}
pub fn spot_total(rows: &[SpotRow]) -> Option<Total> {
    total(rows)
}
