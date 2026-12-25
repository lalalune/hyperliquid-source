//! Addition that stops at `u64::MAX`. It sits in its own codegen unit, so it is inlined only during ThinLTO.
pub fn add_clamped(a: u64, b: u64) -> u64 {
    #[cfg(neg_checked_add)]
    return a.checked_add(b).unwrap_or_else(|| a.saturating_add(b));
    #[cfg(not(neg_checked_add))]
    {
        let (sum, overflowed) = a.overflowing_add(b);
        if overflowed { a.saturating_add(b) } else { sum }
    }
}
