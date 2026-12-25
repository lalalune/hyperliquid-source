//! Positive continuation of 0x3693bd0 through the store at 0x3693f26.
use super::{Metadata, Outcome, Value, prefix};
use l1_shared::hyperliquidity::price_tick;
use std::collections::{BTreeMap, BTreeSet};

/// Token indices at +0 and +8 of a 32-byte spot asset.
pub struct Asset {
    pub base: usize,
    pub quote: usize,
}

pub struct Spot<'a> {
    pub tokens: &'a [Metadata],
    pub assets: &'a [Asset],
    pub fixed_tick_bases: &'a BTreeSet<usize>,
}

#[derive(Debug, PartialEq)]
pub enum Progress {
    Early(Outcome),
    /// Outside the valid tick metadata domain. No native error tag inferred.
    TickMetadataBoundary,
    BeforeSavedWordBranch {
        saved_word: u64,
        scaled: u64,
        price: u64,
        tick: u64,
        next: u64,
    },
}

/// The asset is entry RDX, independent of the two map keys (RCX and R8).
pub fn through_tick(
    map: &BTreeMap<u64, Value>,
    asset_index: usize,
    first: u64,
    second: u64,
    spot: &Spot<'_>,
) -> Progress {
    let (scaled, saved_word, input) = match prefix(map, first, second, spot.tokens) {
        Outcome::BeforeFloatHelper {
            scaled,
            saved_word,
            input,
        } => (scaled, saved_word, input),
        other => return Progress::Early(other),
    };
    // Positive finite input <= 0.98 * 2^64, so the infinity arm cannot fire.
    let price = (input.round() as u64).max(1);
    let Some(asset) = spot.assets.get(asset_index) else {
        return Progress::TickMetadataBoundary;
    };
    let tick = if spot.fixed_tick_bases.contains(&asset.base) {
        price_tick(price, 0, true)
    } else {
        let (Some(base), Some(quote)) = (spot.tokens.get(asset.base), spot.tokens.get(asset.quote))
        else {
            return Progress::TickMetadataBoundary;
        };
        let Some(diff) = quote.byte49.checked_sub(base.byte48) else {
            return Progress::TickMetadataBoundary;
        };
        price_tick(price, diff, false)
    };
    // The helper always returns >= 1. Even aligned prices advance.
    let next = (price / tick).saturating_add(1).saturating_mul(tick).max(1);
    Progress::BeforeSavedWordBranch {
        saved_word,
        scaled,
        price,
        tick,
        next,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn run(n: u64, asset_index: usize, fixed: bool, quote_decimals: u8) -> Progress {
        let map = BTreeMap::from([
            (
                5,
                Value {
                    tag: 1,
                    saved_word: 71,
                    scale_operand: n,
                },
            ),
            (
                1,
                Value {
                    tag: 7,
                    saved_word: 42,
                    scale_operand: 1,
                },
            ),
        ]);
        let tokens = [
            Metadata {
                byte48: 2,
                byte49: 6,
            },
            Metadata {
                byte48: 3,
                byte49: 3,
            },
            Metadata {
                byte48: 0,
                byte49: quote_decimals,
            },
        ];
        let assets = [Asset { base: 0, quote: 2 }];
        let bases = if fixed {
            BTreeSet::from([0])
        } else {
            BTreeSet::new()
        };
        through_tick(
            &map,
            asset_index,
            5,
            1,
            &Spot {
                tokens: &tokens,
                assets: &assets,
                fixed_tick_bases: &bases,
            },
        )
    }

    #[test]
    fn ties_alignment_and_distinct_asset() {
        for (scaled, fixed, decimals, price, tick, next) in [
            (1, false, 2, 1, 1, 2),
            (25, false, 2, 25, 1, 26),
            (26, false, 2, 25, 1, 26),
            (50_000, true, 1, 49_000, 1_000, 50_000),
            (102_040, false, 5, 99_999, 1, 100_000),
            (102_041, false, 5, 100_000, 10, 100_010),
            (2_000_000, false, 3, 1_960_000, 10, 1_960_010),
            (
                u64::MAX,
                false,
                22,
                18_077_809_192_235_360_256,
                1_000_000_000_000_000,
                18_078_000_000_000_000_000,
            ),
        ] {
            assert_eq!(
                run(scaled, 0, fixed, decimals),
                Progress::BeforeSavedWordBranch {
                    saved_word: 71,
                    scaled,
                    price,
                    tick,
                    next,
                }
            );
        }
    }

    #[test]
    fn zero_bypasses_asset_access() {
        assert_eq!(run(0, 1, false, 2), Progress::Early(Outcome::Word2));
        assert_eq!(run(1, 1, false, 2), Progress::TickMetadataBoundary);
        assert_eq!(run(1, 0, false, 1), Progress::TickMetadataBoundary);
    }
}
