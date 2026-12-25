//! The action `setGlobal`, `0x54358a0` (`0x2830710` and `0x5434da0` for the other state layouts).
//!
//! In the order of the node #115 code: the external prices by name, the two prices of every asset, the
//! test that the sender signs for a validator of the active epoch (`0x36c8430`), the conversion to price
//! units (`0x366df10`), the price update of the main DEX (`0x54cfa90`), one row of history
//! (`0x54df490`), and the two single prices (`0x53811a0`). Nothing is undone if a later part fails.
//! Evidence: `research/work-items/RE-010-i3919-set-global/`.
use crate::{
    clock::ExchangeTime,
    orchestrator::Exchange,
    perp_prices::{PriceLists, PriceUpdate},
    trading::OrderError,
    Address,
};
use action_dispatch::{accounts::decimal_f64, selection::{DispatchError, HandlerContext}};
use clearinghouse::oracle_write::PriceRow;
use dex_registry::registry::Pdi;
use l1_shared::decimal_scaler::{scale_perp_w4, Decimal96};
use node115_assets::PerpAsset;
use std::{collections::{BTreeMap, VecDeque}, time::Duration};

pub const TAG_NOT_VALIDATOR: u16 = 0x98;
pub const TAG_ASSET_COUNT: u16 = 0x7a;
pub const TAG_NOT_POSITIVE: u16 = 0x7b;
pub const TAG_TOO_LONG: u16 = 0x158;

const MAX_ROWS: usize = 10_000;
const MAX_TEXT: usize = 100;
/// `0x54df5b7`: older rows go only while there are more than this many.
const HISTORY_ROWS: usize = 100;
const HISTORY_AGE: Duration = Duration::from_secs(300);

#[derive(Clone, Copy, Debug, Default)]
pub struct SetGlobal<'a> {
    /// The oracle price and the mark price of every asset.
    pub pxs: &'a [[Option<&'a str>; 2]],
    /// In ascending order of the names, as in the map of the target. Unknown names are ignored.
    pub external_perp_pxs: &'a [(&'a str, &'a str)],
    pub usdt_usdc_px: Option<&'a str>,
    pub native_px: Option<&'a str>,
}

/// What price updates of the main DEX write outside of its clearinghouse.
#[derive(Clone, Debug, Default)]
pub struct GlobalPrices {
    /// `+0x7a0` and `+0x7a8`.
    pub usdt_usdc_px: f64,
    pub native_px: f64,
    /// `+0x4488`: the last update that was not a repetition.
    pub update: [Vec<(u64, u64)>; 3],
    /// The clearinghouse word `+0x4fc`: when that update came.
    pub updated: Option<ExchangeTime>,
    /// `+0x48e8`: the price rows after each update.
    pub history: VecDeque<(ExchangeTime, Vec<PriceRow>)>,
}

impl GlobalPrices {
    /// `0x54df53f..0x54df853`.
    pub fn record(&mut self, now: ExchangeTime, rows: Vec<PriceRow>) {
        self.history.push_back((now, rows));
        while self.history.len() > HISTORY_ROWS && self.history[0].0.deadline(HISTORY_AGE) < now {
            self.history.pop_front();
        }
    }
}

fn tag(error: DispatchError) -> Result<u16, OrderError> {
    match error {
        DispatchError::Rejected(tag) => Ok(tag),
        _ => Err(OrderError::InvalidLayout),
    }
}

/// A result of the target, or a state that it cannot have.
type Reply<T> = Result<Result<T, u16>, OrderError>;

fn price(text: &str) -> Reply<Decimal96> {
    if text.len() > MAX_TEXT {
        return Ok(Err(TAG_TOO_LONG));
    }
    match HandlerContext::decimal(text) {
        Ok(price) if price.negative || price.mantissa == 0 => Ok(Err(TAG_NOT_POSITIVE)),
        Ok(price) => Ok(Ok(price)),
        Err(error) => tag(error).map(Err),
    }
}

/// `0x53811a0`. The reference prices of validators can hold a price back (`0x366f900`). There are none here.
fn single_price(slot: &mut f64, text: Option<&str>) -> Reply<()> {
    let Some(text) = text else {
        return Ok(Ok(()));
    };
    if text.len() > MAX_TEXT {
        return Ok(Err(TAG_TOO_LONG));
    }
    match decimal_f64(text) {
        Ok(price) if price.is_finite() && price > 0. => *slot = price,
        Ok(_) => return Ok(Err(TAG_NOT_POSITIVE)),
        Err(error) => return tag(error).map(Err),
    }
    Ok(Ok(()))
}

macro_rules! check {
    ($reply:expr) => {
        match $reply? {
            Ok(value) => value,
            Err(tag) => return Ok(Err(tag)),
        }
    };
}

const KINDS: [(&str, &str); 3] = [("oracle", "Spot"), ("oracle", "Mark"), ("external perp", "ExternalPerp")];

struct Converted {
    lists: [Vec<(u64, u64)>; 3],
    warnings: Vec<String>,
}

impl Exchange {
    /// The parts before the first write.
    fn global_prices(&self, action: &SetGlobal, is_validator: bool) -> Reply<Converted> {
        let house = &self.dex_registry.get(Pdi(0)).map_err(|_| OrderError::InvalidLayout)?.clearinghouse;
        if action.external_perp_pxs.len() > MAX_ROWS {
            return Ok(Err(TAG_TOO_LONG));
        }
        let mut external = BTreeMap::new();
        for (name, text) in action.external_perp_pxs {
            if name.len() > MAX_TEXT {
                return Ok(Err(TAG_TOO_LONG));
            }
            if let Ok(asset) = house.perp_meta.asset_by_name(name) {
                external.insert(asset, check!(price(text)));
            }
        }
        if action.pxs.len() > MAX_ROWS {
            return Ok(Err(TAG_TOO_LONG));
        }
        let mut rows = vec![];
        for (asset, texts) in (0..).map(PerpAsset).zip(action.pxs) {
            let mut row = [None, None, external.remove(&asset)];
            for (price_slot, text) in row.iter_mut().zip(texts) {
                if let Some(text) = text {
                    *price_slot = Some(check!(price(text)));
                }
            }
            rows.push((asset, row));
        }
        if !is_validator {
            return Ok(Err(TAG_NOT_VALIDATOR));
        }
        if rows.len() != house.perp_meta.universe.len() {
            return Ok(Err(TAG_ASSET_COUNT));
        }

        let mut out = Converted { lists: Default::default(), warnings: vec![] };
        for (asset, row) in rows {
            let digits = house.perp_meta.sz_decimals(asset).map_err(OrderError::Metadata)?;
            for (kind, decimal) in row.into_iter().enumerate() {
                let (label, name) = KINDS[kind];
                let px = decimal.map(|d| scale_perp_w4(d, digits).ok_or(OrderError::InvalidLayout)).transpose()?;
                if let Some(Ok(px)) = px {
                    out.lists[kind].push((asset.0, px));
                    continue;
                }
                if px.is_some() {
                    out.warnings.push(format!("Invalid {label} price asset={} error=Error converting float to price", asset.0));
                }
                // 0x366e1c0, 0x366e3b0: not for an external price and not for a halted asset.
                if kind < 2 && !house.halted_perps.contains(&asset) {
                    out.warnings.push(format!("Missing price, keeping old oracle price asset={} oracle_kind={name}", asset.0));
                }
            }
        }
        Ok(Ok(out))
    }

    /// The step `refresh_main_perp_dex_stale_oracle` of a block (`0x54b1127`): the last update once more, with
    /// the books of now. The caller tests the guard and the age of the update.
    pub fn refresh_global<E: From<OrderError>>(
        &mut self,
        prices: &mut GlobalPrices,
        now: ExchangeTime,
        activate: impl FnMut(&mut Self, PerpAsset, Address, u64) -> Result<(), E>,
    ) -> Result<Vec<String>, E> {
        let PriceUpdate { warnings, rows, .. } =
            self.update_perp_prices(Pdi(0), prices.update.each_ref().map(Vec::as_slice), now, activate)?;
        prices.record(now, rows);
        Ok(warnings)
    }

    /// The whole action. The inner result has the warnings of the reply, or the tag of the error. `activate`
    /// is that of [`Exchange::update_perp_prices`].
    pub fn set_global<E: From<OrderError>>(
        &mut self,
        prices: &mut GlobalPrices,
        action: &SetGlobal,
        is_validator: bool,
        now: ExchangeTime,
        activate: impl FnMut(&mut Self, PerpAsset, Address, u64) -> Result<(), E>,
    ) -> Result<Result<Vec<String>, u16>, E> {
        let Converted { lists, mut warnings } = check!(self.global_prices(action, is_validator).map_err(E::from));
        let lists: PriceLists = [&lists[0], &lists[1], &lists[2]];
        let PriceUpdate { warnings: more, lists, rows, .. } = self.update_perp_prices(Pdi(0), lists, now, activate)?;
        warnings.extend(more);
        (prices.update, prices.updated) = (lists, Some(now));
        prices.record(now, rows);
        check!(single_price(&mut prices.native_px, action.native_px).map_err(E::from));
        check!(single_price(&mut prices.usdt_usdc_px, action.usdt_usdc_px).map_err(E::from));
        Ok(Ok(warnings))
    }
}
