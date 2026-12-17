#![no_std]
//! Position candidate projection assuming valid asset layout, stable rows,
//! normally returning lookups and diagnostics, and successful final stores.
use node115_position_integer::{project, Observation};
use node115_risk_candidate_scan::{scan, scan_base, Row, Stop};
use selection::Selected;

pub struct Resolved<'a> {
    pub rows: &'a [Row],
    pub helper_result: i64,
    pub adjustment: i64,
}

#[derive(Debug, PartialEq)]
pub enum Boundary {
    Prefix(Observation),
    EntryDecimals,
    ZeroDivisor,
    NegativeAdjustment,
    Scan(Stop),
}

#[derive(Debug, PartialEq)]
pub enum Candidate {
    Bypassed,
    Exhausted,
    Found(f64),
}

impl Candidate {
    /// Response +0x10 and meaningful bits at +0x18. An absent payload
    /// has no defined value here, even though the producer copies a word.
    pub fn words(&self) -> (u64, Option<u64>) {
        match self {
            Self::Found(price) => (1, Some(price.to_bits())),
            Self::Bypassed | Self::Exhausted => (0, None),
        }
    }
}

pub fn candidate(
    position: &Selected,
    entry: u64,
    divisor: u32,
    decimals: u8,
    resolved: Resolved<'_>,
) -> Result<Candidate, Boundary> {
    let product = match project(position.size, position.mark, entry) {
        Observation::Normal {
            product_word,
            division,
            ..
        } => {
            if division.is_some() && decimals >= 7 {
                return Err(Boundary::EntryDecimals);
            }
            product_word as i64
        }
        stop => return Err(Boundary::Prefix(stop)),
    };
    if divisor == 0 {
        return Err(Boundary::ZeroDivisor);
    }
    let Some(word) = position.scan_word else {
        return Ok(Candidate::Bypassed);
    };
    let base = scan_base(resolved.helper_result, word, resolved.adjustment)
        .map_err(|_| Boundary::NegativeAdjustment)?;
    let result = scan(resolved.rows, base, product, position.size.get(), decimals)
        .map_err(Boundary::Scan)?;
    Ok(result.map_or(Candidate::Exhausted, Candidate::Found))
}
