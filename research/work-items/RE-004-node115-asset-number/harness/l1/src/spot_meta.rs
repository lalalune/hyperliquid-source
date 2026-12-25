//! Spot pairs and the number of an asset.
use crate::outcomes::Outcomes;
use asset::{Asset, OUTCOME_BASE};

/// Pair row (0x20 bytes): the base and the quote token come first.
#[repr(C)]
pub struct Pair { pub tokens: [usize; 2], pub words: [u64; 2] }
#[repr(C)]
pub struct SpotMeta { pub pairs: Vec<Pair>, pub words: [u64; 6], pub outcomes: Outcomes }
const _: [(); 0x48] = [(); std::mem::offset_of!(SpotMeta, outcomes)];

/// Saturating sum that tests the overflow once more.
fn clamped_sum(a: usize, b: usize) -> usize {
    let (sum, overflow) = a.overflowing_add(b);
    if overflow { a.saturating_add(b) } else { sum }
}

impl SpotMeta {
    /// Index of a pair on the number line: 100,000,000 + 10 * outcome + side for an outcome pair, else the pair index.
    fn pair_number(&self, pair: usize) -> usize {
        let token = self.pairs[pair].tokens[0];
        match self.outcomes.side_of(token) {
            Ok(Some((outcome, side))) => clamped_sum(clamped_sum(outcome.saturating_mul(10), side as usize), OUTCOME_BASE),
            _ => pair,
        }
    }
}

/// The number of an asset whose pair index is already on the number line. It must fit 32 bits and lead back to the asset.
#[inline]
fn checked_number(asset: &Asset) -> Option<u32> {
    let asset = *asset;
    let number = match asset {
        Asset::Perp(index) => if index / 10_000 != 0 { index.checked_add(100_000)? } else { index },
        Asset::Spot(index) => if index < OUTCOME_BASE { index + 10_000 } else { index },
    };
    let number = u32::try_from(number).ok()?;
    (Asset::from_number(number).ok().unwrap() == asset).then_some(number)
}

/// Number of an asset (0x46aae30): `u32::MAX` when it has none.
#[inline(never)]
pub fn number(asset: Asset, meta: &SpotMeta) -> u32 {
    let asset = match asset { Asset::Perp(_) => asset, Asset::Spot(pair) => Asset::Spot(meta.pair_number(pair)) };
    match checked_number(&asset) {
        Some(number) => if Asset::from_number(number).ok().unwrap() == asset { number } else { u32::MAX },
        None => u32::MAX,
    }
}
