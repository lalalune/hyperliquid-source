//! The price update of a perp DEX, `0x54cfa90` (`0x54d57b0` for the other state layout).
//!
//! In the order of the node #115 code: the refusal of prices at which the open interest and the book
//! would be worth too much (`0x447ab80`), the price write `0x5aebac0`, one sample of the relative
//! premium (`0x3d73330`) and of the book price (`0x447f950`) of every asset, the stored-order scan
//! `0x591b240` of every book, then the activation `0x58ef750` of the selected orders. Evidence:
//! `research/work-items/RE-010-i3919-perp-price-update/`.
//!
//! Between the price write and the samples the target also closes positions that the new prices put
//! below their margin (`0x4479a20`, `0x446c200`, `0x54db9a0`). That is not done here, and a DEX with
//! a schema of its own (HIP-3) is refused.
use crate::{
    clock::{ce_day, ExchangeTime},
    orchestrator::Exchange,
    perp_stored_scan::PerpStoredScan,
    trading::OrderError,
    Address,
};
use action_dispatch::{
    reference_oracle::{MarkAverage, PerpBook},
    set_referrer::Moment,
};
use clearinghouse::{
    oracle_compute::{compute_price, ComputeInput, Premium, PriceConfig},
    oracle_write::{self, Guard, IssueWindow, PriceRow, PriceSlot},
};
use dex_registry::{registry::Pdi, schema::DexMetadata};
use node115_assets::{
    price_list_retain::{CapContext, Price, Sizes},
    PerpAsset, Px, SpotAsset,
};
use std::{collections::BTreeMap, time::Duration};

/// What the clearinghouse keeps of its prices besides the prices themselves.
#[derive(Clone, Debug, Default)]
pub struct PerpPriceState {
    /// Oracle +0x110. Vote ggg links a perp to a spot pair.
    pub psro: BTreeMap<PerpAsset, SpotAsset>,
    /// Oracle +0x130 and +0x150 in the main clearinghouse. These are the
    /// serialized field names. The iii and ppp votes store nonzero prices.
    pub pmpo: BTreeMap<PerpAsset, Px>,
    pub pmep: BTreeMap<PerpAsset, Px>,
    /// Main clearinghouse +0x1a0. Common and per-key changes from TT.
    pub reference: crate::global_actions::ReferenceOracleSettings,
    /// `(+0x08, +0x10)` of the three price slots of an asset row: the price at the start of the
    /// day and the time of the last write.
    pub slots: BTreeMap<PerpAsset, [(u64, [u32; 3]); 3]>,
    /// `+0x1f8`: book midpoint / oracle price - 1, over a window of 120 seconds.
    pub premiums: BTreeMap<u64, MarkAverage>,
    /// `+0x238`: the book price in USD, over a window of 30 seconds.
    pub averages: BTreeMap<u64, MarkAverage>,
}

/// What an update did.
#[derive(Debug, Default)]
pub struct PriceUpdate {
    /// In the order of the reply: two texts for every price that was refused.
    pub warnings: Vec<String>,
    /// The prices that were not refused, as the target keeps them for the main DEX (`+0x4488`).
    pub lists: [Vec<(u64, u64)>; 3],
    /// The price rows of all assets after the update.
    pub rows: Vec<PriceRow>,
    pub scans: Vec<PerpStoredScan>,
}

/// `(asset, price)` rows for the slots of the asset rows: `+0x00` (`Spot`), `+0x20` (`Mark`) and
/// `+0x40` (`ExternalPerp`).
pub type PriceLists<'a> = [&'a [(u64, u64)]; 3];

const PREMIUM_MAX_AGE: Duration = Duration::from_secs(20);

pub fn moment(time: ExchangeTime) -> Option<Moment> {
    let [date, seconds, nanos] = time.words();
    Moment::new(ce_day(date as i32), seconds, nanos)
}

impl Exchange {
    fn price_book(&self, asset: PerpAsset) -> PerpBook {
        let (bid, ask) = self.perp_books.bbo(&asset);
        let key = |px: Option<Px>| px.map_or(0, |p| p.0 as i64);
        let last = self.perp_books.get(&asset).and_then(|b| b.last_trade_px());
        PerpBook { asset: asset.0 as usize, sides: [-key(bid), key(ask)], last: last.map_or(0, |p| p.0) }
    }

    /// The refusal, the price write and the two samples.
    pub fn write_perp_prices(&mut self, dex: Pdi, lists: PriceLists, now: ExchangeTime) -> Result<PriceUpdate, OrderError> {
        let slot = self.dex_registry.get(dex).map_err(|_| OrderError::InvalidLayout)?;
        if !matches!(slot.metadata, DexMetadata::Main { .. }) {
            return Err(OrderError::InvalidLayout);
        }
        if lists.into_iter().flatten().any(|(asset, _)| asset / 10_000 != dex.0 as u64) {
            return Err(OrderError::InvalidLayout);
        }
        let at = moment(now).ok_or(OrderError::InvalidLayout)?;
        let house = &slot.clearinghouse;
        let base = dex.0 as u64 * 10_000;
        let assets: Vec<_> = (0..house.oracle_prices.len() as u64).map(|i| PerpAsset(base + i)).collect();
        let books: Vec<_> = assets.iter().map(|asset| self.price_book(*asset)).collect();
        let mut digits = vec![];
        for asset in &assets {
            digits.push(house.perp_meta.sz_decimals(*asset).map_err(OrderError::Metadata)?);
        }

        let mut rows: Vec<PriceRow> = vec![];
        for (asset, &mark) in assets.iter().zip(&house.oracle_prices) {
            let spot = house.order_caps.reference_prices.get(asset).copied().unwrap_or(0);
            let external = house.match_bands.get(asset).and_then(|b| b.timed_price);
            let mut kept = house.prices.slots.get(asset).copied().unwrap_or_default();
            if let Some((_, time)) = external {
                kept[2].1 = time.words();
            }
            let px = [spot, mark as u64, external.map_or(0, |(px, _)| px.0)];
            rows.push(std::array::from_fn(|k| PriceSlot { px: px[k], daily_px: kept[k].0, time: kept[k].1 }));
        }

        let mut lists = lists.map(|rows| -> Vec<Price> {
            rows.iter().map(|&(asset, px)| Price { asset, multiplier: px as i64 }).collect()
        });
        let totals: Vec<_> = assets.iter().map(|a| self.perp_books.get(a).map_or(0, |b| b.total_sz().0 as i64)).collect();
        let mut interest = CapContext {
            sizes: Sizes::Tree(&house.funding.absolute_sizes),
            book_totals: Some(&totals),
            cap_word: i64::MIN,
        };
        let mut refused = vec![];
        interest.retain(&mut lists, 0, &mut refused, |_, _| {}).map_err(|_| OrderError::InvalidLayout)?;
        let lists = lists.map(|rows| -> Vec<_> { rows.iter().map(|p| (p.asset, p.multiplier as u64)).collect() });

        let update = oracle_write::Update {
            lists: [&lists[0], &lists[1], &lists[2]],
            guard: &Guard::Absent { held: Default::default() },
            mark_override: &[],
            meta: oracle_write::PerpMeta { dex: dex.0 as u64, sz_decimals: &digits },
            time: now.words(),
            pending_messages: 0,
        };
        let premiums = &house.prices.premiums;
        let compute = |kind: u8, asset: u64, px: u64| {
            let premium = premiums.get(&asset).map(|p| Premium {
                num: p.numerator,
                den: p.denominator,
                window: p.window,
                samples: p.samples,
            });
            let input = ComputeInput {
                asset,
                px,
                kind,
                mode_byte: 0,
                config: PriceConfig { word: 0, value: 0., mode: 0, byte_a: 0, byte_b: 0 },
                books_len: books.len(),
                premium,
                meta_dex: dex.0 as u64,
                meta_len: digits.len(),
                extra: 0,
            };
            // The write skips the rows of unknown assets before it computes a price.
            compute_price(&input, |i| books[i].price()).map_or(px, |done| done.px)
        };
        // No daily limits and no messages: this window stays empty.
        let mut window = IssueWindow { first: [0; 3], last: [0; 3] };
        oracle_write::write_prices(&mut rows, &mut window, &update, compute).map_err(|_| OrderError::InvalidLayout)?;

        let house = &mut self.dex_registry.get_mut(dex).map_err(|_| OrderError::InvalidLayout)?.clearinghouse;
        for (i, asset) in assets.into_iter().enumerate() {
            let [spot, mark, external] = rows[i];
            if spot.time != [0; 3] {
                house.order_caps.reference_prices.insert(asset, spot.px);
            }
            house.oracle_prices[i] = mark.px as i64;
            if let Some(time) = ExchangeTime::from_words(external.time) {
                house.match_bands.entry(asset).or_default().timed_price = Some((Px(external.px), time));
            }
            let state = &mut house.prices;
            state.slots.insert(asset, rows[i].map(|s| (s.daily_px, s.time)));

            // 0x38b74c6, 0x447f9b5: no samples of a halted asset.
            if house.halted_perps.contains(&asset) {
                continue;
            }
            let fresh = ExchangeTime::from_words(spot.time).is_some_and(|t| now <= t.deadline(PREMIUM_MAX_AGE));
            if let Some(mid) = books[i].midpoint().filter(|_| fresh && spot.px != 0) {
                let premium = mid as f64 / spot.px as f64 - 1.;
                state.premiums.entry(asset.0).or_default().sample(at, premium.clamp(-1., 1.));
            }
            let usd = books[i].price() as f64 / 10f64.powi(6 - i32::from(digits[i]));
            let empty = MarkAverage { window: 30., ..Default::default() };
            state.averages.entry(asset.0).or_insert(empty).sample(at, usd);
        }
        Ok(PriceUpdate { warnings: refused.iter().map(ToString::to_string).collect(), lists, rows, scans: vec![] })
    }

    /// The whole update. `activate` gets the selected orders of all books, in the order of the
    /// scan; the scan is over before the first activation, so an order that an earlier
    /// activation closed is still passed.
    pub fn update_perp_prices<E: From<OrderError>>(
        &mut self,
        dex: Pdi,
        lists: PriceLists,
        now: ExchangeTime,
        mut activate: impl FnMut(&mut Self, PerpAsset, Address, u64) -> Result<(), E>,
    ) -> Result<PriceUpdate, E> {
        let mut update = self.write_perp_prices(dex, lists, now)?;
        let count = self.dex_registry.get(dex).map_err(|_| OrderError::InvalidLayout)?.clearinghouse.oracle_prices.len();
        for i in 0..count as u64 {
            update.scans.extend(self.scan_perp_stored(PerpAsset(dex.0 as u64 * 10_000 + i))?);
        }
        for scan in &update.scans {
            for &(user, oid) in &scan.selected {
                activate(self, scan.asset, user, oid)?;
            }
        }
        Ok(update)
    }
}
