//! Spot sizing recovered from #115 0x5a31640..0x5a321b9.
//! The existing MIT perpetual planner establishes the common schedule arithmetic.
//! This module preserves that pinned source and adds the spot notional domain.
use node115_twap_quantity::{Slice, State, TimestampMs, slice_count};
use std::num::NonZeroU64;

fn unsigned_floor(value: f64) -> u64 {
    if value.is_finite() {
        value.floor() as u64
    } else {
        0
    }
}

/// Selected spot calculation; `None` is the no-slice/advance decision, or
/// refusal of timestamps outside the existing planner's qualified domain.
/// Requires a positive already computed price. Diagnostics are assumed to
/// return normally; the selected hardware FMA semantics match the perp planner.
pub fn plan(state: State, limit_price: NonZeroU64, timestamp_ms: u64) -> Option<Slice> {
    TimestampMs::new(timestamp_ms)?;
    let count = slice_count(state.duration);
    let average = state.total as f64 / count as f64;
    let target = if state.slice_index == count {
        state.total
    } else if state.jitter {
        let phase = (timestamp_ms % 40) as f64 / 100.0 - 0.2;
        unsigned_floor(average.mul_add(state.slice_index as f64, phase * average))
    } else {
        unsigned_floor(average * state.slice_index as f64)
    };
    let due = target.checked_sub(state.filled)?;
    let remaining = state.total.saturating_sub(state.filled);
    let price = limit_price.get();
    let mut quantity = remaining;
    // 0x5a31e5b..0x5a31e6e: strict threshold OR full-width product overflow.
    if u128::from(remaining) * u128::from(price) > 3_000_000_000 {
        // 0x5a31e74..0x5a31e9a: quotient plus one only on a remainder.
        let minimum = 1_200_000_000u64.div_ceil(price);
        let cap = unsigned_floor(average).saturating_mul(3).saturating_add(1);
        quantity = due.min(cap).max(minimum).min(remaining);
        if state.slice_index < count && quantity != 0 {
            let step = 10u64.pow((quantity.ilog10() + 1).saturating_sub(5));
            quantity = quantity / step * step;
        }
    }
    (quantity != 0).then_some(Slice {
        quantity,
        target,
        slice_count: count,
    })
}
