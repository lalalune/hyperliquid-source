#![no_std]
//! Normal position response lanes, assuming intervening lookups, price
//! validation and any diagnostics or candidate scan return normally.
use core::num::NonZeroI64;
use node115_position_integer::{project, Observation};

#[derive(Debug, PartialEq)]
pub struct Lanes {
    pub margin: margin::Margin,
    pub ratio: f64,
}

#[derive(Debug, PartialEq)]
pub enum Stop {
    Prefix(Observation),
    ZeroDivisor,
}

/// +0x60 and +0x68 before formatting. The multiplier at input +4
/// also acts as the divisor for the margin selection.
pub fn lanes(
    size: NonZeroI64,
    mark: u64,
    entry: u64,
    tag: u32,
    multiplier: u32,
    adjustment: i64,
) -> Result<Lanes, Stop> {
    let (product, pnl) = match project(size, mark, entry) {
        Observation::Normal {
            product_word,
            pnl_word,
            ..
        } => (product_word as i64, pnl_word as i64),
        stop => return Err(Stop::Prefix(stop)),
    };
    let margin = margin::margin(product, tag, multiplier, adjustment).ok_or(Stop::ZeroDivisor)?;
    let ratio = if entry == 0 {
        0.0
    } else {
        let numerator = pnl.saturating_mul(i64::from(multiplier));
        numerator as f64 / entry as f64
    };
    Ok(Lanes { margin, ratio })
}
