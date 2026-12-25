//! The periodic borrow-lend step of node #115 as a whole: `0x2be79b4..0x2be7fc5` of `0x2bdf8f0`.

use std::collections::BTreeMap;

use node115_assets::meta::MetaError;
use node115_element_builder::Reserve;

use crate::backstop_order::BackstopRequest;
use crate::backstop_repayment::{Pool, SpotWallet};
use crate::backstop_trading::{trade_backstop, BackstopAccount, BackstopStop};
use crate::backstop_withdrawal::{account_value, withdraw, WithdrawStop};
use crate::bole_position::LegFault;
use crate::liquidation_scan::{liquidator_margin, mark_liquidator, MarkFault, Switches};
use crate::liquidation_step::*;
use crate::oracle_refresh::{refresh_reserves, Findings, PriceSources, StepClock};
use crate::set_bole::{LiquidatorToken, SYSTEM_USER};
use crate::token_scaling::{ScalingError, TokenDecimals};

/// The part of the exchange state that the step changes or reads.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BorrowLendState {
    /// `+0x718` and `+0x720`.
    pub clock: StepClock,
    /// `+0x6c8`.
    pub reserves: BTreeMap<u64, Reserve>,
    /// `+0x6e8`.
    pub fee_rate: u64,
    /// With the switch at `+0x7bc` and the accounts at `+0x6f8`.
    pub liquidation: LiquidationState,
    /// `+0x7b0`.
    pub short_limit: u64,
    /// `+0x7bd`.
    pub short: bool,
}

impl BorrowLendState {
    /// `0x2c37ee0` for the liquidator, with the arguments 4 and 6: it repays its debts and supplies
    /// what is left. The statuses of refused operations are dropped.
    pub fn repay_and_supply(
        &mut self,
        tokens: &[TokenDecimals],
        now: [u32; 3],
        wallet: &mut impl SpotWallet,
    ) -> Result<(), StepFault> {
        let mut pool = Pool {
            enabled: self.liquidation.enabled,
            reserves: &mut self.reserves,
            accounts: &mut self.liquidation.accounts,
            fee_rate: self.fee_rate,
            tokens,
            now,
        };
        pool.deposit_all(wallet).map_err(StepFault::Mark)?;
        Ok(())
    }
}

/// The rest of the exchange, as far as the step uses it.
pub trait BorrowLendHost: LiquidationHost + SpotWallet {
    /// The liquidator's spot balances, including what is on hold.
    fn balances(&self) -> &BTreeMap<u64, u64>;
    /// `0x3bfa910`, for an amount that the liquidator withdrew.
    fn credit(&mut self, token: u64, amount: u64);
    /// `0x2c75420`: [`crate::backstop_order::backstop_order`] and the placement of the order.
    fn trade(&mut self, request: &BackstopRequest, state: &mut BorrowLendState);
    /// What follows the trading. The target always does this.
    fn after_trading(
        &mut self,
        state: &mut BorrowLendState,
        tokens: &[TokenDecimals],
        now: [u32; 3],
    ) -> Result<(), StepFault>
    where
        Self: Sized,
    {
        state.repay_and_supply(tokens, now, self)
    }
}

/// Where the target panics.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StepFault {
    Metadata(MetaError),
    Scaling(ScalingError),
    Value(LegFault),
    Mark(MarkFault),
    Liquidation(LiquidationFault),
}

struct Trading<'a, H> {
    state: &'a mut BorrowLendState,
    host: &'a mut H,
    tokens: &'a [TokenDecimals],
    now: [u32; 3],
    fault: Option<LegFault>,
}

impl<H: BorrowLendHost> BackstopAccount for Trading<'_, H> {
    fn balance(&self, token: u64) -> u64 {
        self.host.balances().get(&token).copied().unwrap_or(0)
    }

    fn withdraw(&mut self, token: u64) -> Result<(), u8> {
        let withdrawn = withdraw(
            &mut self.state.reserves,
            &mut self.state.liquidation.accounts,
            &SYSTEM_USER,
            token,
            None,
            self.tokens,
            self.now,
            self.state.fee_rate,
        );
        match withdrawn {
            Ok(Some(amount)) => self.host.credit(token, amount),
            Ok(None) => {}
            Err(WithdrawStop::Status(status)) => return Err(status),
            Err(WithdrawStop::Fault(fault)) => {
                self.fault = Some(fault);
                return Err(0);
            }
        }
        Ok(())
    }

    fn trade(&mut self, token: u64, sell: bool, amount: u64) {
        let request = BackstopRequest {
            token,
            sell,
            amount,
            interval_s: self.state.clock.interval_ms as f64 / 1000.0,
        };
        self.host.trade(&request, self.state);
    }
}

/// `0x2a8a360`, and `0x2a8a000` for the liquidator: whether its account has a value. The second
/// also compares the margin with the one before, but a loss only counts for other accounts.
fn has_value(state: &BorrowLendState, tokens: &[TokenDecimals]) -> Result<bool, StepFault> {
    let none = Default::default();
    let positions = state.liquidation.accounts.get(&SYSTEM_USER);
    match account_value(positions.unwrap_or(&none), &state.reserves, tokens, None) {
        Ok(value) => {
            liquidator_margin(&value).map_err(StepFault::Mark)?;
            Ok(true)
        }
        Err(WithdrawStop::Status(_)) => Ok(false),
        Err(WithdrawStop::Fault(fault)) => Err(StepFault::Value(fault)),
    }
}

/// `0x2be7ba6..0x2be7d3f`. A status switches borrow-lend off.
fn trade<H: BorrowLendHost>(
    state: &mut BorrowLendState,
    tokens: &[TokenDecimals],
    now: [u32; 3],
    host: &mut H,
) -> Result<(), StepFault> {
    if !has_value(state, tokens)? {
        state.liquidation.enabled = false;
        return Ok(());
    }
    let enabled = state.liquidation.enabled;
    let positions = state.liquidation.accounts.get(&SYSTEM_USER).cloned();
    let reserves = state.reserves.clone();
    let mut account = Trading {
        state,
        host,
        tokens,
        now,
        fault: None,
    };
    let positions = positions.unwrap_or_default();
    let traded = trade_backstop(enabled, &positions, &reserves, tokens, &mut account);
    if let Some(fault) = account.fault {
        return Err(StepFault::Value(fault));
    }
    match traded {
        Ok(()) => {}
        Err(BackstopStop::Status(_)) => state.liquidation.enabled = false,
        Err(BackstopStop::Metadata(error)) => return Err(StepFault::Scaling(error)),
    }
    host.after_trading(state, tokens, now)?;
    if !has_value(state, tokens)? {
        state.liquidation.enabled = false;
    }
    Ok(())
}

/// The step, if it is due: new prices, the liquidator's own trading, the liquidations, and whether
/// the liquidator is short. Switched off, it still accrues interest, sets prices and marks the
/// liquidator. The result is what was wrong with the prices, which the target drops.
pub fn borrow_lend_step(
    state: &mut BorrowLendState,
    sources: &PriceSources<'_>,
    liquidator_tokens: &BTreeMap<u64, LiquidatorToken>,
    now: [u32; 3],
    host: &mut impl BorrowLendHost,
) -> Result<Option<Findings>, StepFault> {
    if !state.clock.due(now) {
        return Ok(None);
    }
    let findings = refresh_reserves(&mut state.reserves, sources, now, state.fee_rate)
        .map_err(StepFault::Metadata)?;
    let tokens = sources.spot.meta.tokens.iter().map(|row| TokenDecimals {
        sz_decimals: row.sz_decimals,
        wei_decimals: row.wei_decimals,
    });
    let tokens: Vec<_> = tokens.collect();

    trade(state, &tokens, now, host)?;
    let balances = host.balances().clone();
    let market = LiquidationMarket {
        liquidator_tokens,
        reserves: &state.reserves,
        spot: sources.spot,
        balances: &balances,
    };
    liquidate_accounts(&market, &mut state.liquidation, host).map_err(StepFault::Liquidation)?;

    let mut switches = Switches {
        enabled: state.liquidation.enabled,
        short: state.short,
    };
    let none = Default::default();
    let positions = state.liquidation.accounts.get(&SYSTEM_USER);
    let positions = positions.unwrap_or(&none);
    let limit = state.short_limit;
    mark_liquidator(&mut switches, limit, positions, &state.reserves, &tokens)
        .map_err(StepFault::Mark)?;
    state.liquidation.enabled = switches.enabled;
    state.short = switches.short;
    Ok(Some(findings))
}
