//! `0x4473d10` (13,269 B, `clearinghouse.rs:214..221`): the backstop liquidators take over an
//! account's cross positions, or one isolated position, at the mark price.
//!
//! Target binary: Linux x86-64 `hl-node` #115, SHA-256
//! `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
//!
//! Evidence: `research/work-items/RE-007-node115-i3916-backstop-takeover`, which interprets the
//! target's bytes for the whole call and compares every field below. Names are inferred.

use std::collections::{BTreeMap, BTreeSet};

use crate::liquidation::backstop_liquidate_position_allocation;
use crate::margin_user_state::{MarginRequirement, HIP3_PERP_ASSET_STRIDE};
use crate::oracle_close::{
    update_abs_size_and_exposure, update_leverage_index_leverage, ClearinghouseFault,
    PerpClearinghouseState, PerpPosition, PerpUserAccount,
};
use crate::Address;

/// Leverage and margin table given to an empty isolated position that is switched to cross
/// (`0x4203add`, `0x4203afc`), whatever the asset's own table says.
const FORCED_CROSS_LEVERAGE: u32 = 20;
const FORCED_CROSS_TABLE: u32 = 50;

/// The argument in `r9`: who takes what.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct BackstopPlan {
    /// `+0x00`: every account here is switched to cross margin on the whole universe first.
    pub liquidators: Vec<Address>,
    /// `+0x18`: the account that takes an asset.
    pub by_asset: BTreeMap<u64, Address>,
    /// `+0x38`: takes every other asset, and the balance of an account without positions.
    pub fallback: Address,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TakenPosition {
    pub asset: u64,
    pub szi: i64,
    /// Signed notional at the mark price.
    pub ntl: i64,
}

/// One 104-byte row of the result, per liquidator, in address order.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TakeoverRecord {
    /// `+0x00`: the isolated asset, or `None` for the cross account.
    pub isolated: Option<u64>,
    pub taken: Vec<TakenPosition>,
    /// `+0x28`: numbered in the order in which assets first reach a liquidator, not in row order.
    pub id: u64,
    /// `+0x30`: sum of absolute notionals.
    pub total_ntl: u64,
    /// `+0x38`: the part of the account's value that moved with the positions.
    pub account_value: i64,
    pub liquidator: Address,
    pub user: Address,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum TakeoverError {
    /// `0x21`: the account, or that isolated position, is not below its backstop margin.
    NotBelowBackstopMargin { user: Address, isolated: Option<u64> },
    /// `0x22`: a liquidator holds this asset with isolated margin.
    LiquidatorIsolated { asset: u64 },
    /// `0x23`: a liquidator would end with a negative cross account value.
    LiquidatorUnderwater,
    /// A panic of the target.
    Fault(ClearinghouseFault),
}

impl From<ClearinghouseFault> for TakeoverError {
    fn from(fault: ClearinghouseFault) -> Self {
        Self::Fault(fault)
    }
}

/// A row between the collector and the liquidators.
struct Share {
    szi: i64,
    /// What the liquidator's balance gains: the row's part of the account value minus its notional.
    cash: i64,
    ntl: i64,
}

/// `0x4473d10`.
///
/// `next_id` is the counter at `+0x40` of the stack argument. `adl_shortfall_remaining` is the
/// clearinghouse word at `+0x4b8`; it loses the shortfall of an account taken over with a negative
/// value. Auto-deleveraging (`0x446c200`) compares the total shortfall with the same word and
/// names it in a format string.
///
/// Nothing is rolled back: after `LiquidatorIsolated` and `LiquidatorUnderwater` the liquidators
/// already switched to cross margin stay switched, and stay in `touched_users`.
pub fn backstop_takeover(
    ch: &mut PerpClearinghouseState,
    next_id: &mut u64,
    adl_shortfall_remaining: &mut u64,
    user: &Address,
    isolated: Option<u64>,
    plan: &BackstopPlan,
    diags: &mut Vec<&'static str>,
) -> Result<Vec<TakeoverRecord>, TakeoverError> {
    if !below_backstop(ch, user, isolated, diags)? {
        return Err(TakeoverError::NotBelowBackstopMargin { user: *user, isolated });
    }
    for liquidator in &plan.liquidators {
        force_cross(ch, liquidator, diags)?;
    }

    let value = ch.available_margin(
        ch.accounts.get(user),
        isolated.is_some(),
        isolated.unwrap_or(0),
        MarginRequirement::Zero,
        diags,
    )?;
    let mut rows = BTreeMap::new();
    let mut unplaced = 0;
    match isolated {
        // 0x4474533..0x4474824
        Some(asset) => {
            let position = ch.accounts[user].positions[&asset];
            let mark = ch.oracle_mark(asset)?;
            let ntl = mark
                .checked_mul(position.szi)
                .filter(|_| mark >= 0)
                .ok_or(ClearinghouseFault::InvalidMarkOrNotionalOverflow)?;
            rows.insert(asset, Share { szi: position.szi, cash: position.raw_usd, ntl });
        }
        // 0x4474929..0x4474beb
        None => {
            unplaced = value;
            collect_cross(ch, user, value, &mut unplaced, &mut rows, diags)?;
            if let Some(first) = rows.values_mut().next() {
                // Truncation leaves a rest; the row of the lowest asset takes it.
                first.cash = add(first.cash, unplaced, diags);
                unplaced = 0;
            }
        }
    }

    // 0x4474c0b..0x447504f: the liquidators as they would be. Neither the open-order index nor the
    // open interest sees these copies.
    let mut trials: BTreeMap<Address, PerpUserAccount> = BTreeMap::new();
    let route = |asset: &u64| *plan.by_asset.get(asset).unwrap_or(&plan.fallback);
    for (asset, row) in &rows {
        let account = trial(ch, &mut trials, route(asset));
        if !account.positions.contains_key(asset) {
            account.positions.insert(*asset, ch.position_or_default(None, *asset)?);
        }
        let position = account.positions.get_mut(asset).expect("inserted above");
        change_size(position, add(position.szi, row.szi, diags));
        account.cross_balance = add(account.cross_balance, row.cash, diags);
    }
    if unplaced != 0 {
        let account = trial(ch, &mut trials, plan.fallback);
        account.cross_balance = add(account.cross_balance, unplaced, diags);
    }
    // 0x44751a0..0x4475282
    for account in trials.values() {
        let (value, _) = ch.cross_margin_totals(Some(account), MarginRequirement::Zero, 0, diags)?;
        if value < 0 {
            return Err(TakeoverError::LiquidatorUnderwater);
        }
    }

    // 0x44752b6..0x4475936
    let mut records = BTreeMap::new();
    for (&asset, row) in &rows {
        let record = record(&mut records, next_id, route(&asset), user, isolated);
        record.total_ntl = record.total_ntl.checked_add(row.ntl.unsigned_abs()).unwrap_or_else(|| {
            diags.push("record_ntl_sat");
            u64::MAX
        });
        let moved = add(row.ntl, row.cash, diags);
        record.account_value = add(record.account_value, moved, diags);
        record.taken.push(TakenPosition { asset, szi: row.szi, ntl: row.ntl });
    }
    if unplaced != 0 {
        let record = record(&mut records, next_id, plan.fallback, user, isolated);
        record.account_value = add(record.account_value, unplaced, diags);
    }

    for (liquidator, account) in trials {
        commit(ch, liquidator, account, diags)?;
    }
    close_user(ch, user, isolated, diags)?;
    if value < 0 {
        *adl_shortfall_remaining = adl_shortfall_remaining.saturating_sub(value.unsigned_abs());
    }
    Ok(records.into_values().collect())
}

/// `0x3beb390` with the backstop requirement, then the search at `0x4473dd3`/`0x4474598`.
fn below_backstop(
    ch: &PerpClearinghouseState,
    user: &Address,
    isolated: Option<u64>,
    diags: &mut Vec<&'static str>,
) -> Result<bool, ClearinghouseFault> {
    Ok(shortfalls(ch, user, MarginRequirement::Backstop, diags)?.contains(&isolated))
}

/// `0x3beb390`: the isolated assets of an account, or `None` for its cross account, that are below
/// `requirement`. Every margin is computed, so a position without a price stops all of them.
pub(crate) fn shortfalls(
    ch: &PerpClearinghouseState,
    user: &Address,
    requirement: MarginRequirement,
    diags: &mut Vec<&'static str>,
) -> Result<Vec<Option<u64>>, ClearinghouseFault> {
    let account = ch.accounts.get(user);
    let assets = account.into_iter().flat_map(|a| &a.positions).filter(|(_, p)| p.is_isolated);
    let mut found = Vec::new();
    for asset in std::iter::once(None).chain(assets.map(|(&asset, _)| Some(asset))) {
        let margin =
            ch.available_margin(account, asset.is_some(), asset.unwrap_or(0), requirement, diags)?;
        if margin < 0 {
            found.push(asset);
        }
    }
    Ok(found)
}

/// `0x4479a20` with requirement 3, for the accounts that `0x2bf2ed0` gives it.
pub fn accounts_below_backstop(
    ch: &PerpClearinghouseState,
    users: &BTreeSet<Address>,
    diags: &mut Vec<&'static str>,
) -> Result<Vec<(Address, Option<u64>)>, ClearinghouseFault> {
    let mut below = Vec::new();
    for user in users {
        let found = shortfalls(ch, user, MarginRequirement::Backstop, diags)?;
        below.extend(found.into_iter().map(|isolated| (*user, isolated)));
    }
    Ok(below)
}

/// `0x4473eb0..0x447448b` with `0x42038e0`: give the liquidator a cross row for every asset.
fn force_cross(
    ch: &mut PerpClearinghouseState,
    user: &Address,
    diags: &mut Vec<&'static str>,
) -> Result<(), TakeoverError> {
    ch.accounts.entry(*user).or_default();
    for local in 0..ch.asset_metas.len() as u64 {
        let asset = ch.dex_id * HIP3_PERP_ASSET_STRIDE as u64 + local;
        ch.touched_users.insert(*user);
        let old = ch.accounts[user].positions.get(&asset).copied();
        let mut position = match old {
            Some(position) => position,
            None => ch.position_or_default(None, asset)?,
        };
        if position.is_isolated {
            if position.raw_usd != 0 || position.szi != 0 {
                return Err(TakeoverError::LiquidatorIsolated { asset });
            }
            position = PerpPosition {
                leverage: FORCED_CROSS_LEVERAGE,
                margin_table_id: FORCED_CROSS_TABLE,
                ..PerpPosition::default()
            };
        }
        ch.accounts.get_mut(user).expect("inserted above").positions.insert(asset, position);
        notify(ch, user, asset, old, &position, diags)?;
    }
    Ok(())
}

/// `0x4474929..0x4474bdc`: every cross position with a size takes a part of `value` in proportion
/// to its absolute notional.
fn collect_cross(
    ch: &PerpClearinghouseState,
    user: &Address,
    value: i64,
    rest: &mut i64,
    rows: &mut BTreeMap<u64, Share>,
    diags: &mut Vec<&'static str>,
) -> Result<(), ClearinghouseFault> {
    let Some(account) = ch.accounts.get(user) else { return Ok(()) };
    let marks: Vec<i64> = ch.oracle_rows.iter().map(|row| row.mark_px).collect();
    let cross = || account.positions.iter().filter(|(_, p)| !p.is_isolated && p.szi != 0);
    let mut total = 0u64;
    for (&asset, position) in cross() {
        let ntl = ch
            .oracle_mark(asset)?
            .checked_mul(position.szi)
            .ok_or(ClearinghouseFault::InvalidMarkOrNotionalOverflow)?;
        total = total.checked_add(ntl.unsigned_abs()).unwrap_or_else(|| {
            diags.push("total_ntl_sat");
            u64::MAX
        });
    }
    for (&asset, position) in cross() {
        let part = backstop_liquidate_position_allocation(
            asset as usize, position.szi, &marks, total, value, rest,
        )
        .map_err(|_| ClearinghouseFault::InvalidMarkOrNotionalOverflow)?;
        if let Some(part) = part {
            if part.saturated {
                diags.push("allocation_sat");
            }
            rows.insert(asset, Share { szi: part.szi, cash: part.liquidation_pnl, ntl: part.ntli });
        }
    }
    Ok(())
}

/// `0x3f198e0`/`0x3f19270`: the liquidator's copy, made on first use.
fn trial<'a>(
    ch: &PerpClearinghouseState,
    trials: &'a mut BTreeMap<Address, PerpUserAccount>,
    user: Address,
) -> &'a mut PerpUserAccount {
    trials
        .entry(user)
        .or_insert_with(|| ch.accounts.get(&user).cloned().unwrap_or_default())
}

/// `0x3f15740`
fn record<'a>(
    records: &'a mut BTreeMap<Address, TakeoverRecord>,
    next_id: &mut u64,
    liquidator: Address,
    user: &Address,
    isolated: Option<u64>,
) -> &'a mut TakeoverRecord {
    records.entry(liquidator).or_insert_with(|| {
        let id = *next_id;
        *next_id = id.saturating_add(1);
        TakeoverRecord {
            isolated,
            taken: Vec::new(),
            id,
            total_ntl: 0,
            account_value: 0,
            liquidator,
            user: *user,
        }
    })
}

/// `0x4475cbb..0x447666b`: put the copy in place and account for what changed.
fn commit(
    ch: &mut PerpClearinghouseState,
    user: Address,
    account: PerpUserAccount,
    diags: &mut Vec<&'static str>,
) -> Result<(), ClearinghouseFault> {
    let old = ch.accounts.insert(user, account.clone()).unwrap_or_default();
    let assets: BTreeSet<u64> = old.positions.keys().chain(account.positions.keys()).copied().collect();
    for asset in assets {
        if let Some(position) = account.positions.get(&asset) {
            notify(ch, &user, asset, old.positions.get(&asset).copied(), position, diags)?;
        }
    }
    set_active(ch, &user, old.nonzero_position_count(), account.nonzero_position_count());
    Ok(())
}

/// `0x4476738..0x4476ba5`: isolated `0x4201dd0`, cross `0x4205de0` and the balance.
fn close_user(
    ch: &mut PerpClearinghouseState,
    user: &Address,
    isolated: Option<u64>,
    diags: &mut Vec<&'static str>,
) -> Result<(), ClearinghouseFault> {
    let old = ch.accounts.entry(*user).or_default().clone();
    ch.touched_users.insert(*user);
    let mut account = old.clone();
    for (&asset, position) in &mut account.positions {
        if isolated.map_or(position.is_isolated, |wanted| wanted != asset) {
            continue;
        }
        if position.szi != 0 {
            change_size(position, 0);
        }
        if position.is_isolated {
            position.raw_usd = 0;
        }
    }
    if isolated.is_none() {
        account.cross_balance = 0;
    }
    commit(ch, *user, account, diags)
}

/// A new size clears the third funding word, a new sign the second too (`0x42047e8`).
fn change_size(position: &mut PerpPosition, szi: i64) {
    if szi == position.szi {
        return;
    }
    position.funding_c = 0;
    if szi.signum() != position.szi.signum() {
        position.funding_b = 0;
    }
    position.szi = szi;
}

/// Open interest and the open-order margin index after one position changed.
fn notify(
    ch: &mut PerpClearinghouseState,
    user: &Address,
    asset: u64,
    old: Option<PerpPosition>,
    new: &PerpPosition,
    diags: &mut Vec<&'static str>,
) -> Result<(), ClearinghouseFault> {
    if old.is_none_or(|old| old.leverage != new.leverage) {
        update_leverage_index_leverage(ch, user, asset, new.leverage)?;
    }
    let old_szi = old.map_or(0, |old| old.szi);
    update_abs_size_and_exposure(ch, user, asset, old_szi, new.szi, diags)
}

fn set_active(ch: &mut PerpClearinghouseState, user: &Address, before: usize, after: usize) {
    if before == 0 && after != 0 {
        ch.active_users.insert(*user);
    } else if before != 0 && after == 0 {
        ch.active_users.remove(user);
    }
}

fn add(left: i64, right: i64, diags: &mut Vec<&'static str>) -> i64 {
    left.checked_add(right).unwrap_or_else(|| {
        diags.push("add_sat");
        left.saturating_add(right)
    })
}
