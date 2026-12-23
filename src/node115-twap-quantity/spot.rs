//! Node #115 spot TWAP sizing over the perpetual scheduler's public API.
//! Compiled separately against node115_twap_quantity. The base crate source
//! is pinned by RE-006-node115-twap-quantity-source.
#![forbid(unsafe_code)]

use node115_twap_quantity::{Slice, State, TimestampMs, plan};
use std::num::NonZeroU64;

/// Returns the selected spot size, target and count. Requires the already
/// computed spot limit price. Inherits the jitter and diagnostic scope of plan.
pub fn plan_spot(state: State, price: NonZeroU64, timestamp: TimestampMs) -> Option<Slice> {
    // Both markets reject the same schedules. With positive remaining and a
    // valid target, both minima and all trimmed positive quantities are >= 1.
    let mut slice = plan(state, price, timestamp)?;
    let remaining = state.total - state.filled;
    if u128::from(remaining) * u128::from(price.get()) <= 3_000_000_000 {
        slice.quantity = remaining;
    } else {
        // This branch always selected the large path in plan. The spot
        // minimum dominates its perpetual counterpart. Clamping to remaining
        // and rounding down to five digits are monotone, so both distribute
        // over max. Keep the already capped and rounded scheduled amount.
        let mut minimum = 1_200_000_000u64.div_ceil(price.get()).min(remaining);
        if state.slice_index < slice.slice_count {
            let step = 10u64.pow(minimum.ilog10().saturating_sub(4));
            minimum = minimum / step * step;
        }
        slice.quantity = slice.quantity.max(minimum);
    }
    Some(slice)
}
