//! Compact funding-rate lookup for the two settlement branches in node #115.
extern crate alloc;
use alloc::collections::VecDeque;

/// Find an unsigned asset or its logical insertion index. The rate deque
/// must have unique keys sorted in logical order across both slices.
#[inline(never)]
pub fn search_rate(rates: &VecDeque<(u64, f64)>, asset: &u64) -> Result<usize, usize> {
    rates.binary_search_by(|row| row.0.cmp(asset))
}

/// Return the rate bits unchanged. Both signed zeros are hits here.
/// Settlement applies its zero-rate shortcut after this lookup.
pub fn lookup_rate(rates: &VecDeque<(u64, f64)>, asset: &u64) -> Option<f64> {
    let index = search_rate(rates, asset).ok()?;
    rates.get(index).map(|row| row.1)
}
