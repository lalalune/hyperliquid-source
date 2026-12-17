//! Funding of perpetual positions, which #115 does in the begin-block work.
//!
//! `0x2bdf8f0` first takes the rate of each market from its samples, moves the
//! payments and clears the samples (guard at +0x4158). Then it adds a sample of
//! the premium of each book (guard at +0x4168). The formulas and the transfers
//! are those of `exchange`. This module stores the samples and feeds the books.

use std::collections::{BTreeMap, BTreeSet};

use exchange::funding_premium::{self, Book, Level, Market, Slot, premium};
use exchange::funding_rate::{self, rate};
use exchange::funding_settlement_user::Timestamp;
use exchange::orchestrator::PerpDexClearinghouse;
use node115_assets::{PerpAsset, Side};
use node115_base::bucket_guard::BucketGuard;
use node115_orderbook::matching::L2Level;

use crate::ledgers::{put, take};
use crate::perp_ledger::exchange_time;
use crate::trades::{Due, Venue, main_dex};

/// What #115 reads from its state for a rate, and the samples. Markets have no
/// values of their own here.
#[derive(Clone, Debug, PartialEq)]
pub struct Funding {
    /// Adds a sample at the start of each bucket.
    pub sample_guard: BucketGuard,
    /// The value in units of 10^-6 USD for which the books are asked, at +0x148
    /// of the funding tracker.
    pub impact_value: u64,
    /// At +0x168: the distance of both prices to the oracle price, instead of
    /// their mean.
    pub by_distance: bool,
    /// Largest correction towards the base rate, at +0x140.
    pub correction_bound: f64,
    pub(crate) samples: BTreeMap<u64, Vec<f64>>,
}

type FundingRow = (((u64, u64), (u64, bool)), (u64, Vec<(u64, Vec<u64>)>));

impl Funding {
    pub fn new(sample_guard: BucketGuard, impact_value: u64, by_distance: bool, correction_bound: f64) -> Self {
        Self { sample_guard, impact_value, by_distance, correction_bound, samples: BTreeMap::new() }
    }

    /// The premiums of `asset` since the last payments.
    pub fn samples(&self, asset: u32) -> &[f64] {
        self.samples.get(&asset.into()).map_or(&[], Vec::as_slice)
    }

    /// One zero byte for `None`.
    pub(crate) fn encode(funding: Option<&Self>) -> Vec<u8> {
        let mut out = Vec::new();
        put(&mut out, funding.is_some());
        if let Some(f) = funding {
            let guard = (f.sample_guard.bucket_millis, f.sample_guard.last_bucket);
            let samples = f.samples.iter().map(|(k, v)| (*k, v.iter().map(|x| x.to_bits()).collect()));
            let row = ((guard, (f.impact_value, f.by_distance)), (f.correction_bound.to_bits(), samples.collect()));
            put::<FundingRow>(&mut out, row);
        }
        out
    }

    pub(crate) fn decode(input: &mut &[u8]) -> Result<Option<Self>, String> {
        if !take::<bool>(input)? {
            return Ok(None);
        }
        let (((bucket_millis, last_bucket), (impact_value, by_distance)), (bound, samples)) =
            take::<FundingRow>(input)?;
        let guard = BucketGuard { bucket_millis, last_bucket };
        let mut out = Self::new(guard, impact_value, by_distance, f64::from_bits(bound));
        let values = |bits: Vec<u64>| bits.into_iter().map(f64::from_bits).collect();
        out.samples = samples.into_iter().map(|(asset, bits)| (asset, values(bits))).collect();
        Ok(Some(out))
    }

    /// The work of one block. `markets` has the decimals of the sizes.
    pub(crate) fn begin_block(&self, venue: &mut Venue, markets: &[u8], due: Due, now_ms: u64) -> Result<(), String> {
        if due.payments {
            self.pay(venue, markets.len() as u64, now_ms)?;
        }
        if due.sample {
            self.sample(venue, markets)?;
        }
        Ok(())
    }

    /// A market without samples has a rate of 0 (`0x2bdfc0c`).
    fn pay(&self, venue: &mut Venue, markets: u64, now_ms: u64) -> Result<(), String> {
        let none = BTreeMap::new();
        let config = funding_rate::Config {
            baselines: &none,
            correction_bounds: &none,
            default_correction_bound: self.correction_bound,
            multipliers: &none,
        };
        let [date, seconds, nanos] = exchange_time(now_ms).ok_or("block time out of range")?.words();
        let date_word = date.try_into().map_err(|_| "block time out of range")?;
        let house = main_dex(venue)?;
        let rate = |asset| (asset, rate(asset, &house.funding_samples, &config).unwrap_or(0.0));
        let rates = (0..markets).map(rate).collect();
        // #115 pays on the oracle price (`0x420565f`). `distribute_funding`
        // takes the prices of the margins, which are mark prices.
        let oracles = (0..markets).map(|asset| oracle_price(house, asset)).collect::<Result<_, _>>()?;
        let marks = std::mem::replace(&mut house.oracle_prices, oracles);
        let paid = house.distribute_funding(&rates, Some(Timestamp { date_word, seconds, nanos }));
        house.oracle_prices = marks;
        paid.map_err(|fault| format!("funding: {fault:?}"))?;
        // The rows stay (`0x2bdffa4`).
        house.funding_samples.values_mut().for_each(Vec::clear);
        Ok(())
    }

    /// A book that is too thin, or a market without a price, gives no sample.
    fn sample(&self, venue: &mut Venue, markets: &[u8]) -> Result<(), String> {
        let config = funding_premium::Config {
            default_notional: self.impact_value,
            notional_overrides: &BTreeMap::new(),
            divide_by_hundred: &BTreeSet::new(),
            impact_mode: self.by_distance,
        };
        for asset in 0..markets.len() as u64 {
            let side = |side| {
                let levels = venue.perp_books.get(&PerpAsset(asset)).map(|book| book.l2_levels(side, usize::MAX));
                // The walk only needs the sum of each level.
                let row = |(index, level): (usize, L2Level)| {
                    let level_row = Level { signed_price: level.px.0 as i64, head: Some(index) };
                    (level_row, Slot::Order { quantity: level.sz.0, next: None })
                };
                levels.into_iter().flatten().enumerate().map(row).unzip::<_, _, Vec<_>, Vec<_>>()
            };
            let (bids, asks) = (side(Side::Bid), side(Side::Ask));
            let house = main_dex(venue)?;
            let oracle = oracle_price(house, asset)? as u64;
            let market = Market { dex: 0, decimals: markets };
            let result = premium(asset, oracle, market, config, book(&bids), book(&asks));
            if let Some(premium) = result.map_err(|fault| format!("premium: {fault:?}"))? {
                house.funding_samples.entry(asset).or_default().push(premium.value);
            }
        }
        Ok(())
    }
}

/// The word at +0 of the price row, as `0x24e5e40` reads it.
fn oracle_price(house: &PerpDexClearinghouse, asset: u64) -> Result<i64, String> {
    let price = house.order_caps.reference_prices.get(&PerpAsset(asset));
    price.and_then(|&price| price.try_into().ok()).ok_or_else(|| "a market without an oracle price".into())
}

fn book((levels, orders): &(Vec<Level>, Vec<Slot>)) -> Book<'_> {
    Book { levels, orders }
}

#[cfg(test)]
impl Funding {
    pub(crate) fn sample_state() -> Self {
        let guard = BucketGuard { bucket_millis: 128, last_bucket: 129 };
        let samples = [(0, vec![0.5, -0.25]), (3, vec![])].into();
        Self { samples, ..Self::new(guard, 130, true, 0.125) }
    }
}
