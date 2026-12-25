//! The step in which node #115 liquidates borrow-lend accounts: `0x2be7d3f..0x2be7db7` of
//! `0x2bdf8f0`, with the check of one account, `0x2c38bc0`.

use std::collections::{BTreeMap, BTreeSet};

use node115_assets::meta::MetaError;
use node115_element_builder::Reserve;

use crate::backstop_withdrawal::{account_value, WithdrawStop};
use crate::bole_position::{LegFault, UserPositions};
use crate::liquidation_plan::{plan_liquidation, LiquidationPlan};
use crate::liquidation_scan::{liquidation_scan, outcome};
use crate::liquidation_trades::{liquidation_trades, LiquidationTrade};
use crate::liquidation_transfer::transfer_positions;
use crate::reserve_vote::SpotView;
use crate::set_bole::LiquidatorToken;
use crate::token_scaling::TokenDecimals;

/// Accounts with their borrow-lend positions.
pub type Accounts = BTreeMap<[u8; 20], UserPositions>;

/// Five counters, kept apart for accounts of which a part is taken and of which everything is.
/// The first and the last go by the result of the check, the others by that of the scan.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Outcomes {
    /// `+0x00`: to be liquidated after the check.
    pub planned: u64,
    /// `+0x08`: not at risk any more when checked.
    pub healthy: u64,
    /// `+0x10`: not at risk any more once the orders were gone.
    pub recovered: u64,
    /// `+0x18`: still at risk without the orders.
    pub confirmed: u64,
    /// `+0x20`: still at risk after the liquidation.
    pub remained: u64,
}

/// Counters at `+0xa78`, and for each account in the map at `+0x9b0`. They saturate.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct LiquidationCounts {
    /// `+0x40`.
    pub checks: u64,
    /// `+0x48`: checks that removed the account's orders.
    pub cancellations: u64,
    /// `+0x50`.
    pub part: Outcomes,
    /// `+0x78`.
    pub everything: Outcomes,
    /// `+0xa0`: counted by the market liquidations of perps, not here.
    pub perps: Outcomes,
}

impl LiquidationCounts {
    fn outcomes(&mut self, part: bool) -> &mut Outcomes {
        if part {
            &mut self.part
        } else {
            &mut self.everything
        }
    }
}

/// What the step reads and does not change.
pub struct LiquidationMarket<'a> {
    pub liquidator_tokens: &'a BTreeMap<u64, LiquidatorToken>,
    pub reserves: &'a BTreeMap<u64, Reserve>,
    pub spot: &'a SpotView<'a>,
    /// The liquidator's spot balances, including what is on hold.
    pub balances: &'a BTreeMap<u64, u64>,
}

/// The part of the exchange state that the step changes.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct LiquidationState {
    /// `+0x7bc`.
    pub enabled: bool,
    pub accounts: Accounts,
    /// `+0x38`.
    pub next_order: u64,
    /// The set at `+0xb78`: accounts that the planner refused. Nothing here removes them.
    pub refused: BTreeSet<[u8; 20]>,
    pub total: LiquidationCounts,
    pub by_account: BTreeMap<[u8; 20], LiquidationCounts>,
}

impl LiquidationState {
    fn count(&mut self, user: &[u8; 20], counter: impl Fn(&mut LiquidationCounts) -> &mut u64) {
        let own = self.by_account.entry(*user).or_default();
        for counts in [&mut self.total, own] {
            let count = counter(counts);
            *count = count.saturating_add(1);
        }
    }
}

/// The rest of the exchange, as far as the step uses it.
pub trait LiquidationHost {
    /// Mode 4 of the account (`0x2a8a770`, byte `+0x3c`) while bit 0 of `+0x7b8` is clear. Only
    /// such accounts are checked before they are planned.
    fn is_checked(&self, user: &[u8; 20]) -> bool;
    /// `0x2a84e60`: whether the account's perps are to be liquidated.
    fn perps_at_risk(&mut self, user: &[u8; 20]) -> bool;
    /// `0x2bf9910` with reason 13.
    fn cancel_orders(&mut self, user: &[u8; 20], accounts: &mut Accounts);
    /// `0x22f09c0`, then `0x241a3c0`. It is not called without trades. `part` is whether only a
    /// part of the account was taken.
    fn settle(&mut self, user: &[u8; 20], trades: &[LiquidationTrade], part: bool);
}

/// Where the target panics.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LiquidationFault {
    Value(LegFault),
    /// The value of the collateral or the debt does not fit a signed word (`0x4215919`).
    Signed,
    Metadata(MetaError),
}

enum Stop {
    /// Borrow-lend is switched off.
    Status,
    Fault(LiquidationFault),
}

impl From<WithdrawStop> for Stop {
    fn from(stop: WithdrawStop) -> Self {
        match stop {
            WithdrawStop::Status(_) => Self::Status,
            WithdrawStop::Fault(fault) => Self::Fault(LiquidationFault::Value(fault)),
        }
    }
}

/// `0x2c38bc0`.
enum Check {
    Healthy,
    Recovered,
    /// With the flag for the planner, or `None` if only the perps are at risk.
    AtRisk(Option<bool>),
}

struct Step<'a, H> {
    market: &'a LiquidationMarket<'a>,
    tokens: Vec<TokenDecimals>,
    state: &'a mut LiquidationState,
    host: &'a mut H,
}

impl<H: LiquidationHost> Step<'_, H> {
    /// Whether the account is at risk, and if so, the flag for the planner.
    fn risk(&self, user: &[u8; 20]) -> Result<Option<bool>, WithdrawStop> {
        let none = UserPositions::new();
        let positions = self.state.accounts.get(user).unwrap_or(&none);
        let value = account_value(positions, self.market.reserves, &self.tokens, None)?;
        Ok(outcome(&value))
    }

    fn check(&mut self, user: &[u8; 20]) -> Result<Check, Stop> {
        self.state.count(user, |counts| &mut counts.checks);
        let perps = self.host.perps_at_risk(user);
        let risk = match self.risk(user) {
            Err(WithdrawStop::Fault(fault)) => return Err(WithdrawStop::Fault(fault).into()),
            risk => risk,
        };
        if !perps && risk == Ok(None) {
            return Ok(Check::Healthy);
        }
        // A status does not keep the orders from being removed.
        self.state.count(user, |counts| &mut counts.cancellations);
        self.host.cancel_orders(user, &mut self.state.accounts);
        let perps = self.host.perps_at_risk(user);
        risk?;
        let risk = self.risk(user)?;
        Ok(if !perps && risk.is_none() {
            Check::Recovered
        } else {
            Check::AtRisk(risk)
        })
    }

    /// The flag for the planner, or `None` if the account is left alone.
    fn confirm(&mut self, user: &[u8; 20], scanned: bool) -> Result<Option<bool>, Stop> {
        let planned = match self.check(user)? {
            Check::Healthy => {
                self.state
                    .count(user, |counts| &mut counts.outcomes(scanned).healthy);
                return Ok(None);
            }
            Check::Recovered => {
                self.state
                    .count(user, |counts| &mut counts.outcomes(scanned).recovered);
                return Ok(None);
            }
            Check::AtRisk(None) => return Ok(None),
            Check::AtRisk(Some(planned)) => planned,
        };
        self.state
            .count(user, |counts| &mut counts.outcomes(scanned).confirmed);
        self.state
            .count(user, |counts| &mut counts.outcomes(planned).planned);
        Ok(Some(planned))
    }

    /// `0x2be8b63..0x2be8d82`. An account that the planner refuses goes into the set.
    fn plan(&mut self, user: &[u8; 20], part: bool) -> Result<Option<LiquidationPlan>, Stop> {
        let (market, state) = (self.market, &mut *self.state);
        let none = UserPositions::new();
        let positions = state.accounts.get(user).unwrap_or(&none);
        let value = account_value(positions, market.reserves, &self.tokens, None)?;
        if value.collateral.max(value.borrowed) > i64::MAX as u64 {
            return Err(Stop::Fault(LiquidationFault::Signed));
        }
        let plan = plan_liquidation(
            state.enabled,
            market.liquidator_tokens,
            market.reserves,
            &state.accounts,
            user,
            part,
            |token| market.balances.get(&token).copied().unwrap_or(0),
            &self.tokens,
        );
        match plan {
            Ok(plan) => Ok(Some(plan)),
            Err(WithdrawStop::Status(_)) => {
                state.refused.insert(*user);
                Ok(None)
            }
            Err(stop) => Err(stop.into()),
        }
    }

    /// `0x2be9141..0x2be9a8e`.
    fn carry_out(
        &mut self,
        user: &[u8; 20],
        plan: &LiquidationPlan,
        part: bool,
        checked: bool,
    ) -> Result<(), Stop> {
        let (market, state) = (self.market, &mut *self.state);
        transfer_positions(&mut state.accounts, user, &plan.split);
        let trades = liquidation_trades(plan, market.reserves, market.spot, &mut state.next_order);
        let trades = trades.map_err(|error| Stop::Fault(LiquidationFault::Metadata(error)))?;
        if !trades.is_empty() {
            self.host.settle(user, &trades, part);
        }
        if self.risk(user)?.is_some() && checked {
            self.state
                .count(user, |counts| &mut counts.outcomes(part).remained);
        }
        Ok(())
    }

    fn run(&mut self) -> Result<(), Stop> {
        let state = &*self.state;
        let found = liquidation_scan(&state.accounts, self.market.reserves, &self.tokens)?;
        let mut plans = Vec::new();
        for (user, scanned) in found {
            let checked = self.host.is_checked(&user);
            let part = if checked {
                self.confirm(&user, scanned)?
            } else {
                Some(scanned)
            };
            let Some(part) = part else { continue };
            if let Some(plan) = self.plan(&user, part)? {
                plans.push((user, plan, part, checked));
            }
        }
        for (user, plan, part, checked) in plans {
            self.carry_out(&user, &plan, part, checked)?;
        }
        Ok(())
    }
}

/// `0x2be7d3f..0x2be7db7`. Every account is planned before the first plan is carried out, so all
/// plans see the liquidator as it was before the step. A status anywhere except in the planner ends
/// the step and switches borrow-lend off, and what was done before it stays.
pub fn liquidate_accounts(
    market: &LiquidationMarket<'_>,
    state: &mut LiquidationState,
    host: &mut impl LiquidationHost,
) -> Result<(), LiquidationFault> {
    if !state.enabled {
        return Ok(());
    }
    let tokens = market.spot.meta.tokens.iter().map(|row| TokenDecimals {
        sz_decimals: row.sz_decimals,
        wei_decimals: row.wei_decimals,
    });
    let mut step = Step {
        market,
        tokens: tokens.collect(),
        state,
        host,
    };
    match step.run() {
        Ok(()) => Ok(()),
        Err(Stop::Status) => {
            state.enabled = false;
            Ok(())
        }
        Err(Stop::Fault(fault)) => Err(fault),
    }
}
