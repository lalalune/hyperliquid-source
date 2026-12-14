#![forbid(unsafe_code)]
//! `l1/src/qtys` relative price adjustment with tick-divisor rounding
//! (`0x5a00e70`, `0x5a00fc0` at 321 B and `0x2891cb0`, `0x2891e00` at 326 B).

use std::hint::black_box;
use std::num::NonZeroU64;

/// Local same-crate callee boundary for `px_divisor` (`0x5a01110`/`0x5a01310`
/// and `0x2891f50`/`0x2892150`; body not modelled).
#[inline(never)]
pub(crate) fn px_divisor(meta: usize, asset: usize, px: u64) -> NonZeroU64 {
    black_box((meta, asset, px));
    black_box(NonZeroU64::MIN)
}

#[inline]
fn clamp_to_u64(x: f64) -> u64 {
    let x = x.max(0.0);
    let y = if x.is_finite() {
        if x > u64::MAX as f64 {
            u64::MAX as f64
        } else {
            x
        }
    } else {
        0.0
    };
    y as u64
}

/// Targets `0x5a00e70` and `0x5a00fc0` (2 x 321 B): relative price shift,
/// `round()` + clamp to `[1, u64::MAX]`, tick-divisor quantization with
/// side-directed rounding, and `saturating_mul(divisor).max(1)`.
#[inline(never)]
pub fn apply_relative_diff_saturating_321(
    meta: usize,
    asset: usize,
    is_bid: bool,
    px: u64,
    diff: f64,
) -> u64 {
    let signed_diff = if is_bid { -diff } else { diff };
    let raw = ((px as f64) * (1.0 + signed_diff)).round();
    let nonzero = clamp_to_u64(raw).max(1);
    let divisor = px_divisor(meta, asset, nonzero).get();
    let q = nonzero / divisor;
    let rounded_q = if is_bid { q.saturating_add(1) } else { q };
    rounded_q.saturating_mul(divisor).max(1)
}

/// Targets `0x2891cb0` and `0x2891e00` (2 x 326 B): same relative shift and
/// tick-divisor quantization using `checked_mul(divisor)` with `u64::MAX`
/// fallback and `.max(1)` on the `Some` path.
#[inline(never)]
pub fn apply_relative_diff_checked_326(
    meta: usize,
    asset: usize,
    is_bid: bool,
    px: u64,
    diff: f64,
) -> u64 {
    let signed_diff = if is_bid { -diff } else { diff };
    let raw = ((px as f64) * (1.0 + signed_diff)).round();
    let nonzero = clamp_to_u64(raw).max(1);
    let divisor = px_divisor(meta, asset, nonzero).get();
    let q = nonzero / divisor;
    let rounded_q = if is_bid { q.saturating_add(1) } else { q };
    match rounded_q.checked_mul(divisor) {
        Some(v) => v.max(1),
        None => u64::MAX,
    }
}

#[inline(never)]
pub fn anchor() {
    black_box(px_divisor as fn(usize, usize, u64) -> NonZeroU64);
    black_box(apply_relative_diff_saturating_321 as fn(usize, usize, bool, u64, f64) -> u64);
    black_box(apply_relative_diff_checked_326 as fn(usize, usize, bool, u64, f64) -> u64);
}
