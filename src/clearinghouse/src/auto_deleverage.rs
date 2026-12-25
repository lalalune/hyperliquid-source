//! `0x446c200` (24,065 B, `clearinghouse.rs:1832..1903`): auto-deleveraging. Positions of accounts
//! below zero are closed against the highest ranked positions on the other side of the asset.
//!
//! Target binary: Linux x86-64 `hl-node` #115, SHA-256
//! `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
//!
//! Evidence: `research/work-items/RE-007-node115-i3916-adl-whole-call`, which interprets the
//! target's bytes for the whole call and compares every field below. Names are inferred.

use std::cmp::Ordering;
use std::collections::{BTreeMap, BTreeSet};

use crate::backstop_takeover::shortfalls;
use crate::margin_user_state::MarginRequirement;
use crate::oracle_close::{
    apply_trade_leg, debit_side_fee, ClearinghouseFault, OraclePriceRow, PerpClearinghouseState,
};
use crate::position_risk::{compute_position_ratio, PositionRiskRecord};
use crate::Address;

/// One 648-byte record of the result.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AdlTrade {
    pub id: u64,
    pub buyer: Address,
    /// Position size before the trade.
    pub buyer_szi: i64,
    pub seller: Address,
    pub seller_szi: i64,
    pub px: i64,
    pub size: u64,
    pub ntl: u64,
    /// The isolated asset of the account that is closed, or `None` for its cross account.
    pub isolated: Option<u64>,
}

/// An asset and whether the position to close is short.
pub type AdlSide = (u64, bool);

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct AdlOutcome {
    /// `+0x00`
    pub trades: BTreeMap<AdlSide, Vec<AdlTrade>>,
    /// `+0x20`: accounts whose position in the asset had to be closed.
    pub closed: BTreeMap<u64, BTreeSet<Address>>,
    /// `+0x40`: rounds, the last of which made no trade.
    pub rounds: u64,
}

pub struct AdlInput<'a> {
    /// `r8`: prices of the trades, separate from the clearinghouse's own.
    pub prices: Vec<OraclePriceRow>,
    /// Second stack argument: accounts closed whatever the total shortfall is.
    pub immediate: &'a BTreeSet<Address>,
    /// Clearinghouse byte `+0x508`. Without it nothing is traded.
    pub enabled: bool,
    /// Clearinghouse word `+0x4b8`.
    pub adl_shortfall_remaining: u64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum AdlFault {
    /// `clearinghouse.rs:1832:56`: nobody holds the other side.
    NoCounterparty,
    /// `clearinghouse.rs:1903:96`: price times size above `i64::MAX - 1`.
    Notional,
    State(ClearinghouseFault),
}

impl From<ClearinghouseFault> for AdlFault {
    fn from(fault: ClearinghouseFault) -> Self {
        Self::State(fault)
    }
}

/// `(user, asset, value)`: isolated asset or `None`, and the negative value at the mark price.
/// The target keeps these in a tree in this order.
type Deficit = (Address, Option<u64>, i64);

/// `0x446c200`.
///
/// `accounts` (`r9`) lists who is checked for a shortfall; both sides of every trade join it for
/// the next round. `next_id` is the counter at `+0x38` of the context in `rcx`. `collect` stands
/// for the fee distributor `0x4479590` and gets what a closed account has left.
pub fn auto_deleverage(
    ch: &mut PerpClearinghouseState,
    input: AdlInput<'_>,
    accounts: &mut BTreeSet<Address>,
    next_id: &mut u64,
    mut collect: impl FnMut(&mut PerpClearinghouseState, i64),
    diags: &mut Vec<&'static str>,
) -> Result<AdlOutcome, AdlFault> {
    let mut outcome = AdlOutcome::default();
    loop {
        outcome.rounds += 1;
        let deficits = select(ch, &input, accounts, diags)?;
        let required = required_closes(ch, &deficits, &mut outcome.closed);
        let mut ranked = BTreeMap::new();
        for &side in required.keys() {
            ranked.insert(side, rank(ch, side, diags)?);
        }

        let mut trades: BTreeMap<AdlSide, Vec<AdlTrade>> = BTreeMap::new();
        for (&(asset, short), closes) in &required {
            let index = (asset % 10_000) as usize;
            let px = input
                .prices
                .get(index)
                .ok_or(ClearinghouseFault::OracleIndexOutOfBounds { local_index: index, len: input.prices.len() })?
                .mark_px;
            let queue = ranked.get_mut(&(asset, short)).expect("one queue per side");
            for &(isolated, user) in closes {
                let mut left = size(ch, &user, asset);
                while left != 0 {
                    // 0x446dd10: the highest rank, and the highest address among equals.
                    let other = queue.last().ok_or(AdlFault::NoCounterparty)?.user;
                    let available = size(ch, &other, asset);
                    let delta = if available.unsigned_abs() > left.unsigned_abs() {
                        0i64.saturating_sub(left)
                    } else {
                        queue.pop();
                        if available == 0 {
                            continue;
                        }
                        available
                    };
                    let id = *next_id;
                    *next_id = id.saturating_add(1);
                    if input.enabled {
                        close(ch, &input.prices, asset, px, isolated, [&user, &other], delta, diags)?;
                    }
                    let ntl = (px as u64)
                        .checked_mul(delta.unsigned_abs())
                        .filter(|&ntl| ntl < i64::MAX as u64)
                        .ok_or(AdlFault::Notional)?;
                    let (closed, holder) = ((user, left), (other, available));
                    let (buyer, seller) = if short { (closed, holder) } else { (holder, closed) };
                    trades.entry((asset, short)).or_default().push(AdlTrade {
                        id,
                        buyer: buyer.0,
                        buyer_szi: buyer.1,
                        seller: seller.0,
                        seller_szi: seller.1,
                        px,
                        size: delta.unsigned_abs(),
                        ntl,
                        isolated,
                    });
                    left = add(left, delta, diags);
                }
            }
        }
        if !input.enabled {
            return Ok(outcome);
        }
        for &(user, isolated, _) in &deficits {
            settle(ch, isolated, &user, &mut collect, diags)?;
        }
        if trades.is_empty() {
            return Ok(outcome);
        }
        for (side, made) in trades {
            for trade in &made {
                accounts.extend([trade.buyer, trade.seller]);
            }
            outcome.trades.entry(side).or_default().extend(made);
        }
    }
}

/// `0x446c351..0x446cc81`: accounts below zero that must be closed now. A shortfall in an asset
/// that only allows isolated margin, or of an account in `immediate`, always counts. The others
/// count only when their sum reaches `adl_shortfall_remaining`.
fn select(
    ch: &PerpClearinghouseState,
    input: &AdlInput<'_>,
    accounts: &BTreeSet<Address>,
    diags: &mut Vec<&'static str>,
) -> Result<Vec<Deficit>, ClearinghouseFault> {
    let mut all: BTreeSet<Deficit> = BTreeSet::new();
    for user in accounts {
        let Some(account) = ch.accounts.get(user) else { continue };
        let isolated = account.positions.iter().filter(|(_, p)| p.is_isolated).map(|(&a, _)| Some(a));
        for asset in std::iter::once(None).chain(isolated) {
            let value = value(ch, user, asset, diags)?;
            if value < 0 {
                all.insert((*user, asset, value));
            }
        }
    }
    let mut immediate = Vec::new();
    let mut total = 0u64;
    for &(user, asset, value) in &all {
        let only_isolated = match asset {
            Some(asset) => ch.meta_for_asset(asset)?.only_isolated,
            None => false,
        };
        if only_isolated || input.immediate.contains(&user) {
            immediate.push((user, asset, value));
        } else {
            total = total.checked_add(value.unsigned_abs()).unwrap_or_else(|| {
                diags.push("shortfall_sat");
                u64::MAX
            });
        }
    }
    Ok(if total >= input.adl_shortfall_remaining { all.into_iter().collect() } else { immediate })
}

/// `0x446cc81..0x446d410`: the positions behind each shortfall, by asset and side.
fn required_closes(
    ch: &PerpClearinghouseState,
    deficits: &[Deficit],
    closed: &mut BTreeMap<u64, BTreeSet<Address>>,
) -> BTreeMap<AdlSide, Vec<(Option<u64>, Address)>> {
    let mut required: BTreeMap<AdlSide, Vec<_>> = BTreeMap::new();
    for &(user, isolated, _) in deficits {
        let positions = ch.accounts.get(&user).into_iter().flat_map(|a| &a.positions);
        for (&asset, position) in positions {
            let wanted = match isolated {
                Some(wanted) => wanted == asset,
                None => !position.is_isolated && position.szi != 0,
            };
            if wanted {
                closed.entry(asset).or_default().insert(user);
                required.entry((asset, position.szi <= 0)).or_default().push((isolated, user));
            }
        }
    }
    required
}

#[derive(Debug)]
struct Ranked {
    ratio: f64,
    user: Address,
}

/// `0x3c6d620` with `0x446b840`: everyone on the other side of `side`, by leverage times profit.
fn rank(
    ch: &PerpClearinghouseState,
    (asset, short): AdlSide,
    diags: &mut Vec<&'static str>,
) -> Result<Vec<Ranked>, AdlFault> {
    let marks: Vec<i64> = ch.oracle_rows.iter().map(|row| row.mark_px).collect();
    let mut queue = Vec::new();
    for (user, account) in &ch.accounts {
        let Some(p) = account.positions.get(&asset) else { continue };
        if p.szi == 0 || (p.szi > 0) != short {
            continue;
        }
        let cross = if p.is_isolated {
            0
        } else {
            ch.cross_margin_totals(Some(account), MarginRequirement::Zero, 0, diags)?.0
        };
        let record = PositionRiskRecord {
            tag: u32::from(p.is_isolated),
            signed_size: p.szi,
            stored_balance: p.raw_usd,
            entry_ntl: p.entry_ntl as i64,
            divisor: p.leverage,
        };
        let ratio = compute_position_ratio(asset, short, Some(record), &marks, cross)
            .map_err(|_| ClearinghouseFault::InvalidMarkOrNotionalOverflow)?;
        queue.extend(ratio.map(|ratio| Ranked { ratio, user: *user }));
    }
    queue.sort_by(|a, b| {
        a.ratio.partial_cmp(&b.ratio).unwrap_or(Ordering::Equal).then(a.user.cmp(&b.user))
    });
    Ok(queue)
}

/// `0x446e094..0x446eb9f`: both legs at `px`. What an isolated position is worth at `prices` is
/// kept out of it while its own leg runs, so that closing does not release it.
#[allow(clippy::too_many_arguments)]
fn close(
    ch: &mut PerpClearinghouseState,
    prices: &[OraclePriceRow],
    asset: u64,
    px: i64,
    isolated: Option<u64>,
    [user, other]: [&Address; 2],
    delta: i64,
    diags: &mut Vec<&'static str>,
) -> Result<(), ClearinghouseFault> {
    let kept = match isolated {
        Some(_) => value_at(ch, prices, user, isolated, diags)?.max(0),
        None => 0,
    };
    if kept > 0 {
        debit_side_fee(ch, user, asset, kept, diags)?;
    }
    apply_trade_leg(ch, user, asset, px as u64, delta, 0, diags)?;
    if kept > 0 {
        debit_side_fee(ch, user, asset, -kept, diags)?;
    }
    apply_trade_leg(ch, other, asset, px as u64, 0i64.saturating_sub(delta), 0, diags)
}

/// `0x446f068..0x446ff40`: whatever a closed account has left goes to the fee distributor.
fn settle(
    ch: &mut PerpClearinghouseState,
    isolated: Option<u64>,
    user: &Address,
    collect: &mut impl FnMut(&mut PerpClearinghouseState, i64),
    diags: &mut Vec<&'static str>,
) -> Result<(), ClearinghouseFault> {
    let left = value(ch, user, isolated, diags)?;
    if left <= 0 {
        return Ok(());
    }
    match isolated {
        Some(asset) => debit_side_fee(ch, user, asset, left, diags)?,
        None => credit_cross(ch, user, -left, diags),
    }
    collect(ch, left);
    Ok(())
}

/// `0x4479a20` with requirement 2, and the addresses that `0x2bf2ed0` keeps of its result: accounts
/// whose cross margin or any isolated margin is below maintenance. `all` is the clearinghouse byte
/// `+0x140`; without it only active accounts are looked at.
pub fn accounts_below_maintenance(
    ch: &PerpClearinghouseState,
    all: bool,
    diags: &mut Vec<&'static str>,
) -> Result<BTreeSet<Address>, ClearinghouseFault> {
    let users: Vec<_> = if all { ch.accounts.keys().collect() } else { ch.active_users.iter().collect() };
    let mut below = BTreeSet::new();
    for user in users {
        if !shortfalls(ch, user, MarginRequirement::Maintenance, diags)?.is_empty() {
            below.insert(*user);
        }
    }
    Ok(below)
}

/// `0x4477930`: marks the account touched and makes it if it is missing, even for an amount of 0.
pub fn credit_cross(
    ch: &mut PerpClearinghouseState,
    user: &Address,
    amount: i64,
    diags: &mut Vec<&'static str>,
) {
    ch.touched_users.insert(*user);
    let account = ch.accounts.entry(*user).or_default();
    account.cross_balance = add(account.cross_balance, amount, diags);
}

/// `0x3beb700` without a margin requirement, at the clearinghouse's own prices.
fn value(
    ch: &PerpClearinghouseState,
    user: &Address,
    isolated: Option<u64>,
    diags: &mut Vec<&'static str>,
) -> Result<i64, ClearinghouseFault> {
    let (one, asset) = (isolated.is_some(), isolated.unwrap_or(0));
    ch.available_margin(ch.accounts.get(user), one, asset, MarginRequirement::Zero, diags)
}

fn value_at(
    ch: &mut PerpClearinghouseState,
    prices: &[OraclePriceRow],
    user: &Address,
    isolated: Option<u64>,
    diags: &mut Vec<&'static str>,
) -> Result<i64, ClearinghouseFault> {
    let own = std::mem::replace(&mut ch.oracle_rows, prices.to_vec());
    let found = value(ch, user, isolated, diags);
    ch.oracle_rows = own;
    found
}

fn size(ch: &PerpClearinghouseState, user: &Address, asset: u64) -> i64 {
    let account = ch.accounts.get(user);
    account.and_then(|a| a.positions.get(&asset)).map_or(0, |p| p.szi)
}

fn add(left: i64, right: i64, diags: &mut Vec<&'static str>) -> i64 {
    left.checked_add(right).unwrap_or_else(|| {
        diags.push("add_sat");
        left.saturating_add(right)
    })
}
