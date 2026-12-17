#![forbid(unsafe_code)]
//! External call models. Sampling and reporting have no side effects in this probe.
use std::sync::LazyLock;
#[inline(never)]
pub fn sample_one_in(divisor: std::num::NonZeroUsize) -> bool {
    std::hint::black_box(divisor.get()) == 1
}
#[repr(C)]
pub struct Mode {
    pub opaque: [u64; 9],
    pub tag: u8,
}
pub static MODE: LazyLock<Mode> = LazyLock::new(|| {
    std::hint::black_box(Mode {
        opaque: [0; 9],
        tag: 0,
    })
});
#[inline(never)]
pub fn record(samples: &[u64; 30], mut site: [u64; 3], overlap: f64) {
    std::hint::black_box((samples, &mut site, overlap));
}
pub fn enabled() -> bool {
    matches!(MODE.tag, 14 | 15 | 19 | 20 | 21 | 22 | 32)
}

// The two callers pass denominator 8 and elasticity 2. The helper is an
// external edge of the comparison. Use the fee-history arithmetic model.
#[inline(never)]
pub fn base_fee(used: u64, limit: u64, fee: u64, denom: u128, elasticity: u128) -> u64 {
    if denom == 0 || elasticity == 0 {
        return fee;
    }
    let target = u128::from(limit) / elasticity;
    let used = u128::from(used);
    if target == 0 || used == target {
        return fee;
    }
    let change = used.abs_diff(target) * u128::from(fee) / (target * denom);
    if used > target {
        fee + change.max(1) as u64
    } else {
        fee.saturating_sub(change as u64)
    }
}
