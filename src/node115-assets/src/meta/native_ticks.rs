//! Native panic paths for the upper #115 price callers. Build with overflow
//! checks enabled as on #115. For fallible input validation use the methods
//! on PerpMeta and SpotMeta instead.
use super::tick_rows::{PerpTicks, SpotTicks};
use crate::five_significant_digits::scale;
use core::num::NonZeroU64;

#[inline(never)]
/// #115 0x5a01110. Panics on invalid PDI, row or precision.
pub fn perp_divisor(meta: &PerpTicks, asset: usize, price: u64) -> NonZeroU64 {
    let limit = scale(price);
    let row = (asset / 10_000 == meta.pdi)
        .then(|| meta.rows.get(asset % 10_000))
        .flatten()
        .unwrap();
    let digits = 6u8 - row[29];
    assert!(row[29] <= 6, "invalid size precision");
    let step = 10u64
        .checked_pow(digits.into())
        .map_or(limit, |p| limit.min(p));
    NonZeroU64::new(step).unwrap()
}

#[inline(never)]
/// #115 0x5a01310. A fixed tick bypasses token validation. Otherwise
/// a missing row or negative precision difference panics.
pub fn spot_divisor(meta: &SpotTicks, pair: usize, price: u64) -> NonZeroU64 {
    if let Some(fixed) = meta.fixed_step(pair) {
        return fixed;
    }
    let limit = scale(price);
    let indices = &meta.pairs[pair];
    let tokens = meta.tokens.as_slice();
    let ids = [indices[0], indices[1]];
    let token = |i: usize| tokens.get(ids[i]).unwrap();
    let quote = token(1).wei;
    let base = token(0).size;
    let digits = quote - base;
    assert!(base <= quote, "negative price precision");
    match NonZeroU64::new(10).unwrap().checked_pow(digits.into()) {
        Some(p) => NonZeroU64::new(limit).unwrap().min(p),
        None => NonZeroU64::new(limit).unwrap(),
    }
}

#[inline(always)]
pub(super) fn adjust_by_tick<E>(
    price: u64,
    diff: f64,
    advance: bool,
    divisor: impl FnOnce(u64) -> Result<u64, E>,
) -> Result<u64, E> {
    // #115 rounds before clamping infinities and choosing the tick.
    let signed = if advance { -diff } else { diff };
    let rounded = (price as f64 * (1.0 + signed)).round().max(0.0);
    let bounded = if !rounded.is_finite() {
        0.0
    } else if rounded > u64::MAX as f64 {
        u64::MAX as f64
    } else {
        rounded
    };
    let raw = (bounded as u64).max(1);
    let step = divisor(raw)?;
    let q = raw / step;
    let ticks = if advance { q.saturating_add(1) } else { q };
    Ok(ticks.saturating_mul(step).max(1))
}

#[inline(never)]
pub fn perp_relative(meta: &PerpTicks, asset: usize, advance: bool, price: u64, diff: f64) -> u64 {
    adjust_by_tick(price, diff, advance, |raw| {
        Ok::<_, core::convert::Infallible>(perp_divisor(meta, asset, raw).get())
    })
    .unwrap()
}

#[inline(never)]
pub fn spot_relative(
    meta: &SpotTicks<'_>,
    pair: usize,
    advance: bool,
    price: u64,
    diff: f64,
) -> u64 {
    adjust_by_tick(price, diff, advance, |raw| {
        Ok::<_, core::convert::Infallible>(spot_divisor(meta, pair, raw).get())
    })
    .unwrap()
}
