#![no_std]
//! Numeric fields on the normal position response. Requires stable valid
//! asset metadata and normally returning lookups, scan and diagnostics.
use node115_position_integer::{project, Observation};
use selection::Selected;

// Preserve intermediate rounding even for indices beyond the price domain.
const SCALES: [f64; 256] = {
    let mut powers = [1.0; 256];
    let mut i = 1;
    while i < powers.len() {
        powers[i] = powers[i - 1] * 10.0;
        i += 1;
    }
    powers
};

#[derive(Debug, PartialEq)]
pub enum Stop {
    Prefix(Observation),
    EntryDecimals,
    ZeroDivisor,
}

#[derive(Debug, PartialEq)]
pub struct Numeric {
    /// +0/+8. No meaningful payload when absent.
    pub entry_price: Option<f64>,
    /// +0x38 and +0x3c.
    pub tag: u32,
    pub divisor: u32,
    /// Nine consecutive binary64 fields from +0x40 to +0x80.
    pub values: [f64; 9],
}

pub fn numeric(
    p: &Selected,
    entry: u64,
    divisor: u32,
    adjustment: i64,
    tail: [i64; 3],
    decimals: u8,
) -> Result<Numeric, Stop> {
    let (pnl, division) = match project(p.size, p.mark, entry) {
        Observation::Normal {
            product_word: _,
            pnl_word,
            division,
        } => (pnl_word as i64, division),
        other => return Err(Stop::Prefix(other)),
    };
    let entry_price = match division {
        None => None,
        Some(d) => {
            let exponent = 6u8.checked_sub(decimals).ok_or(Stop::EntryDecimals)?;
            Some(d.quotient as f64 / SCALES[exponent as usize])
        }
    };
    let ratio::Lanes { margin, ratio } = ratio::lanes(
        p.size, p.mark, entry, p.tag, divisor, adjustment,
    )
    .map_err(|stop| match stop {
        ratio::Stop::Prefix(o) => Stop::Prefix(o),
        ratio::Stop::ZeroDivisor => Stop::ZeroDivisor,
    })?;
    let units = 1_000_000.0;
    Ok(Numeric {
        entry_price,
        tag: p.tag,
        divisor,
        values: [
            adjustment as f64 / units,
            p.size.get() as f64 / SCALES[decimals as usize],
            margin.magnitude as f64 / units,
            pnl as f64 / units,
            ratio,
            margin.display,
            tail[0] as f64 / units,
            tail[1] as f64 / units,
            tail[2] as f64 / units,
        ],
    })
}
