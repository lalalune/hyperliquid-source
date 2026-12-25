//! Tradable assets and the one number line on which the API addresses them.
//! 0..10,000 perpetuals of the first dex; 10,000..110,000 spot pairs; 110,000..100,000,000 perpetuals of the other dexes,
//! shifted by 100,000; from 100,000,000 on spot pairs of outcomes, unshifted.

/// Internal index of an asset. A perpetual counts 10,000 per dex.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Asset { Perp(usize), Spot(usize) }
use Asset::*;

pub const OUTCOME_BASE: usize = 100_000_000;

fn split(number: usize) -> Asset {
    if number >= OUTCOME_BASE {
        Spot(number)
    } else if number < 10_000 {
        Perp(number)
    } else if number < 110_000 {
        Spot(number - 10_000)
    } else {
        Perp(number - 100_000)
    }
}

impl Asset {
    /// The asset of a number. It never fails, but its callers have to unwrap.
    pub fn from_number(number: u32) -> Result<Asset, ()> { Ok(split(number as usize)) }
}
