#![no_std]
//! Position producer at 0x2c800df. Inputs are raw post-product words.
//! The overflow result assumes the diagnostic call returns normally.

#[derive(Debug, PartialEq)]
pub struct Margin {
    pub magnitude: u64,
    pub selected: u64,
    pub diagnostic: bool,
    pub display: f64,
}

/// Project the low output lane at +0x68. None denotes a zero-divisor
/// instruction boundary, including for tag 1. It is not a wire null.
pub fn margin(product: i64, tag: u32, divisor: u32, adjustment: i64) -> Option<Margin> {
    let magnitude = product.unsigned_abs();
    let quotient = magnitude.checked_div(u64::from(divisor))?;
    let (selected, diagnostic) = if tag == 1 {
        let sum = product.checked_add(adjustment);
        let bounded = sum.unwrap_or_else(|| product.saturating_add(adjustment));
        (bounded.max(0) as u64, sum.is_none())
    } else {
        (quotient, false)
    };
    Some(Margin {
        magnitude,
        selected,
        diagnostic,
        display: selected as f64 / 1_000_000.0,
    })
}
