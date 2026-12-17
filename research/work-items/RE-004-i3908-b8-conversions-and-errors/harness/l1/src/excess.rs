#![forbid(unsafe_code)]
//! Excess of an adjusted notional over two limits, as `f64`.

use std::hint::black_box;

use crate::qty::SignedNtl;

/// Optional adjustment: a flag and the amount at `+0x08`.
#[repr(C)]
pub struct Adjustment {
    pub active: bool,
    pub delta: i64,
}

impl Adjustment {
    fn value(&self) -> SignedNtl {
        SignedNtl(self.active.then_some(self.delta).unwrap_or(0))
    }
}

pub struct Excess<'a> {
    pub ntl: &'a u64,
    pub adjustment: &'a Adjustment,
    pub limits: &'a [u64; 2],
}

impl Excess<'_> {
    fn total(&self) -> u64 {
        let total = SignedNtl(i64::try_from(*self.ntl).unwrap()) + self.adjustment.value();
        total.0.max(0) as u64
    }
}

fn over(total: u64, limit: u64) -> f64 {
    if total > limit { (total - limit) as f64 / 1_000_000.0 } else { 0.0 }
}

/// Target `0x2f018d0` (415 B).
#[inline(never)]
pub fn excess_2f018d0(captured: &Excess<'_>) -> [f64; 2] {
    [over(captured.total(), captured.limits[0]), over(captured.total(), captured.limits[1])]
}

#[inline(never)]
pub fn anchor() {
    black_box(excess_2f018d0 as fn(&Excess<'_>) -> [f64; 2]);
}
