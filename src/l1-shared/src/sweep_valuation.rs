//! Reductions of the agent-sweep valuation dispatcher, node #115 `0x2c32960` (`[0x2c32960, 0x2c3323d)`).
//!
//! The sweep selection callback `0x24e5f90` calls the dispatcher with tags 0..=4 and keeps an owner
//! when any result is nonzero. This module reconstructs what the dispatcher does with the values its
//! helpers return for tags 0, 1 and 4; the helpers themselves stay inputs here. Evidence:
//! `research/work-items/RE-001-i3914-l1-shared-ownership-dispatch-tags` (the target bytes are
//! interpreted over 1,557 vectors; tags 2 and 3 are covered by the earlier tag2-zero and tag3-net packets).
//!
//! Panics are returned as values so a caller can compare them with the target's panic sites.

/// Largest magnitude a single scaled amount keeps (`0x147ae147ae147ae`, `i64::MAX / 100`).
pub const SCALED_LIMIT: i64 = i64::MAX / 100;

/// Tag-4 values above this (`0x28f5c28f5c28f5c`, `u64::MAX / 100`) are added unscaled.
pub const UNSCALED_ABOVE: u64 = u64::MAX / 100;

/// A target panic, named by its site.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SweepPanic {
    /// `i64::MIN` reached the magnitude test: slot `0x64e00c0`, Location `library/core/src/num/mod.rs:418:5`.
    NegOverflow,
    /// A result that does not fit the signed range: `Result::unwrap` on `Err`, Location `l1/src/qtys/mod.rs:847:1`.
    Unwrap,
    /// The registry has no clearinghouse 0: `Result::unwrap` with error `0x156`,
    /// Location `l1/src/dex_registry/clearinghouses.rs:11:29`.
    NoClearinghouse,
}

/// Result of one reduction plus the number of overflow diagnostics it emitted (slot `0x64e4ea8`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Reduced<T> {
    pub value: T,
    pub diagnostics: u32,
}

/// `value as f64 * rate`, then to `i64`: non-finite products give 0, finite ones saturate.
/// `i64::MIN` panics and everything else is clamped to `±SCALED_LIMIT`.
pub fn scale(value: i64, rate: f64) -> Result<i64, SweepPanic> {
    let product = value as f64 * rate;
    let whole = if product.is_finite() { product as i64 } else { 0 };
    if whole == i64::MIN {
        return Err(SweepPanic::NegOverflow);
    }
    Ok(whole.clamp(-SCALED_LIMIT, SCALED_LIMIT))
}

/// Tag 0: one `(helper amount, clearinghouse rate)` pair per clearinghouse, in registry order.
/// The sum saturates per row; each saturation is one diagnostic (Location `l1/src/qtys/mod.rs:834:1`).
/// The sign of the total is not checked.
pub fn tag0(rows: &[(i64, f64)]) -> Result<Reduced<i64>, SweepPanic> {
    let mut total = 0i64;
    let mut diagnostics = 0;
    for &(value, rate) in rows {
        let part = scale(value, rate)?;
        total = match total.checked_add(part) {
            Some(sum) => sum,
            None => {
                diagnostics += 1;
                total.saturating_add(part)
            }
        };
    }
    Ok(Reduced { value: total, diagnostics })
}

/// Tag 1: the helper result must be nonnegative as `i64`.
pub fn tag1(helper: u64) -> Result<u64, SweepPanic> {
    if (helper as i64) < 0 {
        return Err(SweepPanic::Unwrap);
    }
    Ok(helper)
}

/// Tag 4: `values` are what the collector returns, `rate` is clearinghouse 0's rate and
/// `clearinghouses` the registry length. Values above `UNSCALED_ABOVE` are added as they are; the
/// others are scaled and floored at 0. The sum saturates at `u64::MAX` (one diagnostic each,
/// Location `l1/src/qtys/mod.rs:833:1`) and must end below `2^63`.
pub fn tag4(clearinghouses: usize, values: &[u64], rate: f64) -> Result<Reduced<u64>, SweepPanic> {
    if clearinghouses == 0 {
        return Err(SweepPanic::NoClearinghouse);
    }
    let mut total = 0u64;
    let mut diagnostics = 0;
    for &value in values {
        let part = if value > UNSCALED_ABOVE {
            value
        } else {
            scale(value as i64, rate)?.max(0) as u64
        };
        total = match total.checked_add(part) {
            Some(sum) => sum,
            None => {
                diagnostics += 1;
                u64::MAX
            }
        };
    }
    if (total as i64) < 0 {
        return Err(SweepPanic::Unwrap);
    }
    Ok(Reduced { value: total, diagnostics })
}
