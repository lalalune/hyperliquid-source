// SPDX-License-Identifier: MIT
//! Node #115, 0x4487241 and 0x4487272. Entry after the optional limit
//! lookup. Names describe the arithmetic, not recovered source types.
use asset_ntl_fold::{total, Cache, St};

/// Offsets from the caller's incoming niche base, excluding the saved
/// continuation word. This enum does not model the full result ABI.
#[derive(Debug, PartialEq, Eq)]
pub enum Decision {
    AssetLimit,
    SizeLimit,
    TotalLimit,
    Continue,
}

pub struct Limits {
    pub asset: Option<u64>,
    pub size: u64,
    pub total: u64,
}

/// The seed is both the amount added to the single-asset product and
/// the initial accumulator passed to the cached fold. The caller also
/// stores it in the unused third cache word. Report saturation via a
/// hook for the overflow event at impl_sz.rs line 39 (kind zero).
pub fn check(
    st: &St,
    cache: &Cache,
    current: i64,
    delta: i64,
    limits: Limits,
    on_overflow: fn(),
) -> Decision {
    let seed = cache.other as i64;
    if let Some(raw) = limits.asset {
        let price = cache.px.map_or(0, |p| p.get()) as i64;
        let Some(value) = price.checked_mul(current).and_then(|v| v.checked_add(seed)) else {
            return Decision::AssetLimit;
        };
        if value > i64::try_from(raw).unwrap() {
            return Decision::AssetLimit;
        }
    }

    let size = current.checked_add(delta).unwrap_or_else(|| {
        on_overflow();
        current.saturating_add(delta)
    });
    if size >= 0 && size as u64 > limits.size {
        return Decision::SizeLimit;
    }

    match total(st, cache, seed) {
        Some(value) if value <= i64::try_from(limits.total).unwrap() => Decision::Continue,
        _ => Decision::TotalLimit,
    }
}
