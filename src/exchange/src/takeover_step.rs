//! What node #115's exchange does around a backstop takeover: `0x2c300a0` (6,254 B) and its copies
//! `0x5570660` and `0x5571e70`.
//!
//! Target binary: Linux x86-64 `hl-node` #115, SHA-256
//! `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
//!
//! Evidence: `research/work-items/RE-007-node115-i3916-takeover-step`, which interprets the target's
//! bytes for the whole call and compares every field below. Names are inferred.

use std::collections::{BTreeMap, BTreeSet};

use clearinghouse::backstop_takeover::{
    accounts_below_backstop, backstop_takeover, BackstopPlan, TakenPosition, TakeoverError, TakeoverRecord,
};
use clearinghouse::margin_user_state::HIP3_PERP_ASSET_STRIDE;
use clearinghouse::oracle_close::PerpClearinghouseState;

use crate::Address;

/// One 648-byte fill, passed to `0x276d4d0`. Both sides carry `number`. No book is involved.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TakeoverFill {
    pub number: u64,
    pub buyer: Address,
    /// The size held before the fill.
    pub buyer_szi: i64,
    pub seller: Address,
    pub seller_szi: i64,
    pub px: u64,
    pub asset: u64,
    pub size: u64,
    pub ntl: u64,
    /// The account that is taken over is the buyer.
    pub short: bool,
    pub isolated: bool,
}

/// Row 10 of the ledger updates, for the account that is taken over; one for each liquidator.
#[derive(Clone, Debug, PartialEq)]
pub struct LiquidationUpdate {
    /// `"Isolated"` or `"Cross"`.
    pub leverage_type: &'static str,
    pub liquidated_ntl: f64,
    pub account_value: f64,
    /// Asset and size in units of the asset. The target writes the asset's name.
    pub positions: Vec<(u64, f64)>,
}

#[derive(Clone, Debug, Default, PartialEq)]
pub struct TakeoverStep {
    pub records: Vec<TakeoverRecord>,
    /// The assets on whose books every order of the account is cancelled, with reason 13. The target
    /// does this after the takeover and before the first fill.
    pub cancelled: Vec<u64>,
    pub fills: Vec<TakeoverFill>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum TakeoverStop {
    /// Returned as it is. Nothing is cancelled.
    Refused(TakeoverError),
    /// `impl_trading.rs:903:14`: price times size above `i64::MAX - 1`.
    Notional,
}

/// `0x2c300a0`.
///
/// `next_trade` and `next_id` are the exchange words at `+0x38` and `+0x40`.
#[allow(clippy::too_many_arguments)]
pub fn takeover_step(
    ch: &mut PerpClearinghouseState,
    next_trade: &mut u64,
    next_id: &mut u64,
    adl_shortfall_remaining: &mut u64,
    user: &Address,
    isolated: Option<u64>,
    plan: &BackstopPlan,
    diags: &mut Vec<&'static str>,
) -> Result<TakeoverStep, TakeoverStop> {
    let records = backstop_takeover(ch, next_id, adl_shortfall_remaining, user, isolated, plan, diags)
        .map_err(TakeoverStop::Refused)?;
    let cancelled = match isolated {
        Some(asset) => vec![asset],
        None => cross_assets(ch, user),
    };
    let mut fills = Vec::new();
    for record in &records {
        for taken in &record.taken {
            // Every position gets its number, also one without size, which gets no fill.
            let number = *next_trade;
            *next_trade = number.saturating_add(1);
            if taken.szi != 0 {
                fills.push(fill(ch, record, taken, number, diags)?);
            }
        }
    }
    Ok(TakeoverStep { records, cancelled, fills })
}

/// `0x2c30630..0x2c307e7`: every asset of the universe, whether the account has an order there or
/// not, but none in which it still has an isolated position.
fn cross_assets(ch: &PerpClearinghouseState, user: &Address) -> Vec<u64> {
    let first = ch.dex_id * HIP3_PERP_ASSET_STRIDE as u64;
    let account = ch.accounts.get(user);
    (first..first + ch.asset_metas.len() as u64)
        .filter(|asset| {
            let position = account.and_then(|account| account.positions.get(asset));
            !position.is_some_and(|position| position.is_isolated && position.szi != 0)
        })
        .collect()
}

/// `0x2c30c4b..0x2c30fe6` with `0x22f6090`.
fn fill(
    ch: &PerpClearinghouseState,
    record: &TakeoverRecord,
    taken: &TakenPosition,
    number: u64,
    diags: &mut Vec<&'static str>,
) -> Result<TakeoverFill, TakeoverStop> {
    let size = taken.szi.unsigned_abs();
    let px = takeover_price(record, taken, diags);
    let ntl = px
        .checked_mul(size)
        .filter(|&ntl| ntl < i64::MAX as u64)
        .ok_or(TakeoverStop::Notional)?;
    let short = taken.szi < 0;
    let (buyer, seller) =
        if short { (record.user, record.liquidator) } else { (record.liquidator, record.user) };
    let bought = if short { 0i64.saturating_sub(taken.szi) } else { taken.szi };
    let sold = if short { taken.szi } else { 0i64.saturating_sub(taken.szi) };
    let mut before = |user, change| {
        let held = ch.accounts.get(user).and_then(|a| a.positions.get(&taken.asset)).map_or(0, |p| p.szi);
        subtract(held, change, diags)
    };
    Ok(TakeoverFill {
        number,
        buyer,
        buyer_szi: before(&buyer, bought),
        seller,
        seller_szi: before(&seller, sold),
        px,
        asset: taken.asset,
        size,
        ntl,
        short,
        isolated: record.isolated.is_some(),
    })
}

/// `0x2c30c77..0x2c30e35`: the price that leaves the account nothing. The position's part of the
/// account value comes off its notional at the mark, and the rest is divided by the size, rounded
/// down. It is never below 1, so a short whose loss is more than it is worth is filled at 1.
fn takeover_price(record: &TakeoverRecord, taken: &TakenPosition, diags: &mut Vec<&'static str>) -> u64 {
    let part = match record.total_ntl {
        0 => 0.0,
        total => taken.ntl.unsigned_abs() as f64 / total as f64,
    };
    // The target's conversion truncates and saturates like this one.
    let part = (part * record.account_value as f64) as i64;
    let rest = subtract(taken.ntl, part, diags);
    let rest = if taken.szi > 0 { rest.max(1) } else { rest.min(-1) };
    (rest.unsigned_abs() / taken.szi.unsigned_abs()).max(1)
}

/// The account that takes over on a named DEX (`0x2bf6e2f`): byte `0x40`, then the DEX's index.
pub fn dex_address(dex_id: u64) -> Address {
    let mut address = [0; 20];
    address[0] = 0x40;
    address[12..].copy_from_slice(&dex_id.to_be_bytes());
    address
}

/// One call of [`takeover_step`] by [`named_dex_backstop`]. The target drops the error.
#[derive(Clone, Debug, PartialEq)]
pub struct BackstopAttempt {
    pub user: Address,
    pub isolated: Option<u64>,
    pub result: Result<TakeoverStep, TakeoverError>,
}

/// Exchange words `+0x38` and `+0x40`, and the clearinghouse's `+0x4b8`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BackstopWords {
    pub next_trade: u64,
    pub next_id: u64,
    pub adl_shortfall_remaining: u64,
}

/// `0x2bf6d66..0x2bf73e0`, the last part of the risk step `0x2bf2ed0` but for the sales of the
/// DEX's own account. `None` if it does nothing: on the main DEX, or if the exchange byte `+0x3850`
/// (`hil.m`) is not 0.
///
/// `candidates` are the accounts that the market liquidations before it looked at. Those below
/// backstop margin are listed once, and each is then taken over by the DEX's own account. `after` runs
/// after each attempt, before the next one.
pub fn named_dex_backstop<E: From<TakeoverStop>>(
    ch: &mut PerpClearinghouseState,
    mode: u8,
    candidates: &BTreeSet<Address>,
    words: &mut BackstopWords,
    diags: &mut Vec<&'static str>,
    mut after: impl FnMut(&mut PerpClearinghouseState, &mut BackstopWords, &BackstopAttempt) -> Result<(), E>,
) -> Result<Option<Vec<BackstopAttempt>>, E> {
    if ch.is_main_dex || mode != 0 {
        return Ok(None);
    }
    let own = dex_address(ch.dex_id);
    let plan = BackstopPlan { liquidators: vec![own], by_asset: BTreeMap::new(), fallback: own };
    let rows = accounts_below_backstop(ch, candidates, diags)
        .map_err(|fault| TakeoverStop::Refused(TakeoverError::Fault(fault)))?;
    let mut attempts = Vec::new();
    for (user, isolated) in rows {
        // 0x2bf7233: an asset that only allows isolated margin is left to auto-deleveraging.
        let only_isolated = isolated
            .is_some_and(|asset| ch.asset_metas[(asset % HIP3_PERP_ASSET_STRIDE as u64) as usize].only_isolated);
        if user == own || only_isolated {
            continue;
        }
        let step = takeover_step(
            ch,
            &mut words.next_trade,
            &mut words.next_id,
            &mut words.adl_shortfall_remaining,
            &user,
            isolated,
            &plan,
            diags,
        );
        let result = match step {
            Ok(step) => Ok(step),
            Err(TakeoverStop::Refused(error)) if !matches!(error, TakeoverError::Fault(_)) => Err(error),
            Err(stop) => return Err(stop.into()),
        };
        let attempt = BackstopAttempt { user, isolated, result };
        after(ch, words, &attempt)?;
        attempts.push(attempt);
    }
    Ok(Some(attempts))
}

/// `0x4201850`: the ledger update for one record. `size_decimals` are the asset's.
pub fn liquidation_update(
    record: &TakeoverRecord,
    size_decimals: impl Fn(u64) -> u8,
) -> LiquidationUpdate {
    LiquidationUpdate {
        leverage_type: if record.isolated.is_some() { "Isolated" } else { "Cross" },
        liquidated_ntl: record.total_ntl as f64 / 1e6,
        account_value: record.account_value as f64 / 1e6,
        positions: record
            .taken
            .iter()
            .map(|t| (t.asset, t.szi as f64 / 10f64.powi(size_decimals(t.asset).into())))
            .collect(),
    }
}

fn subtract(left: i64, right: i64, diags: &mut Vec<&'static str>) -> i64 {
    left.checked_sub(right).unwrap_or_else(|| {
        diags.push("sub_sat");
        left.saturating_sub(right)
    })
}
