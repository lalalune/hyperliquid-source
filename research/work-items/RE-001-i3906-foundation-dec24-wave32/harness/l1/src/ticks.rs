use crate::clearinghouse::Clearinghouse;
use std::num::NonZeroU64;
/// Stand-in for node #115 0x2891f50.
#[inline(never)]
pub fn perp_divisor(dex: &Clearinghouse, asset: u64, px: u64) -> NonZeroU64 {
    let limit = (px / 10).max(1);
    let row = dex.meta.get((asset % 10_000) as usize).unwrap();
    NonZeroU64::new(10u64.checked_pow((6 - row).try_into().unwrap()).map_or(limit, |p| limit.min(p))).unwrap()
}
#[inline]
pub fn to_u64(x: f64) -> u64 {
    let x = x.round().max(0.0);
    let x = if !x.is_finite() { 0.0 } else if x > u64::MAX as f64 { u64::MAX as f64 } else { x };
    x as u64
}
#[inline]
pub fn relative(px: NonZeroU64, diff: f64, down: bool) -> NonZeroU64 {
    let x = px.get() as f64;
    let diff = if down { -diff } else { diff };
    NonZeroU64::new(to_u64(x * (1.0 + diff))).unwrap_or(NonZeroU64::MIN)
}
#[inline]
pub fn moved(px: NonZeroU64, diff: f64) -> NonZeroU64 {
    NonZeroU64::new(to_u64(px.get() as f64 * (1.0 + diff))).unwrap_or(NonZeroU64::MIN)
}
#[inline]
pub fn with_ticks(dex: &Clearinghouse, asset: u64, px: NonZeroU64, diff: f64, down: bool) -> NonZeroU64 {
    let px = relative(px, diff, down);
    let step = perp_divisor(dex, asset, px.get()).get();
    let q = px.get() / step;
    let q = if down { q.saturating_add(1) } else { q };
    NonZeroU64::new(q.saturating_mul(step)).unwrap_or(NonZeroU64::MIN)
}
