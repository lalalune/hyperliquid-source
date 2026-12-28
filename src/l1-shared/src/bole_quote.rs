//! Deposits and outflows in the #115 portfolio simulation at 0x2c62820.
//! Same-time quotes settle pending fees. For elapsed time, supply the
//! reserve interest calculation for each attempt. The caller resolves
//! the token and passes the rounded minimum in wei for deposits (0x4217e60).

use crate::state_guards::{try_bole_amount, BoleAccess, BoleOperation, BoleSimulationMode};

mod uncapped;
mod update;
pub use update::ReserveMathError;

const SCALE: u64 = 100_000_000_000_000;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Deposit {
    Supply(u64),
    Repay(u64),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Side {
    pub total_shares: u64,
    pub cap: u64,
    pub user_cap: u64,
    pub index: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Reserve {
    pub cash: u64,
    pub realized_fees: u64,
    pub pending_fees: u64,
    pub borrow: Side,
    pub supply: Side,
}

/// The supply leg for a supply, the borrow leg for a repayment.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Leg {
    pub carried: u64,
    pub shares: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Change {
    pub moved: u64,
    pub reserve: Reserve,
    pub leg: Leg,
}

/// The outer quote collapses all exhausted refusals to tag 3.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Refused;

/// Refusal byte at result +8 of the nested settlement path (0x2bb7270).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum SettlementError {
    Unhealthy = 1,
    InsufficientCash = 2,
    Cap = 3,
    Utilization = 4,
    BelowMinimum = 7,
    ExceedsRequest = 8,
    Rejected = 12,
}

impl From<Refused> for SettlementError {
    fn from(_: Refused) -> Self {
        Self::Rejected
    }
}

fn convert(value: u64, multiplier: u64, divisor: u64, up: bool) -> Result<u64, Refused> {
    convert_wide(value, multiplier, divisor.into(), up)
}

fn convert_wide(value: u64, multiplier: u64, divisor: u128, up: bool) -> Result<u64, Refused> {
    let product = u128::from(value) * u128::from(multiplier);
    let mut result = product.checked_div(divisor).ok_or(Refused)?;
    if up && product % divisor != 0 {
        result += 1;
    }
    u64::try_from(result).map_err(|_| Refused)
}

// 0x434f832..0x434f844. The comparison is strict and follows rounding.
fn position_value(wei: u64, price: u64, scale: u64, round_up: bool) -> Result<u64, Refused> {
    let value = convert_wide(wei, price, u128::from(scale) * 100, round_up)?;
    (value < u64::MAX / 100).then_some(value).ok_or(Refused)
}

impl Side {
    fn shares(self, wei: u64, up: bool) -> Result<u64, Refused> {
        convert(wei, SCALE, self.index, up)
    }

    fn wei(self, shares: u64, up: bool) -> Result<u64, Refused> {
        convert(shares, self.index, SCALE, up)
    }

    fn limit_increase(self, request: u64, leg: Leg, minimum: u64) -> Result<u64, Refused> {
        let amount = request
            .min(self.room(self.cap, self.total_shares)?)
            .min(self.room(self.user_cap, leg.shares)?);
        let after = leg.shares.saturating_add(self.shares(amount, false)?);
        Ok(if self.wei(after, false)? < minimum {
            0
        } else {
            amount
        })
    }

    fn limit_decrease(self, request: u64, leg: Leg, minimum: u64) -> Result<u64, Refused> {
        // 0x2c62e37 makes the full-debt decision *before* the
        // remainder is added at 0x2c62e6a. A rounded-up burn
        // can equal the holding while the request is still short.
        if self.shares(request, false)? >= leg.shares {
            return Ok(request);
        }
        let burn = self.shares(request, true)?;
        if self.wei(leg.shares - burn, false)? < minimum {
            let keep = self.shares(minimum, true)?;
            self.wei(leg.shares.saturating_sub(keep), false)
        } else {
            Ok(request)
        }
    }

    fn room(self, cap: u64, used: u64) -> Result<u64, Refused> {
        self.wei(self.shares(cap, false)?.saturating_sub(used), false)
    }
}

impl Reserve {
    // 0x36a0040. Solvency is tested before fees are added back.
    fn equity(self) -> Result<u64, Refused> {
        let borrowed = self.borrow.wei(self.borrow.total_shares, true)?;
        let supplied = self.supply.wei(self.supply.total_shares, false)?;
        let assets = self.cash.saturating_add(borrowed);
        let liabilities = self.pending_fees.saturating_add(supplied);
        let surplus = assets.checked_sub(liabilities).ok_or(Refused)?;
        Ok(surplus
            .saturating_add(self.realized_fees)
            .saturating_add(self.pending_fees))
    }

    fn settle_pending(&mut self) {
        // 0x36a0237 still settles pending fees at equal timestamps.
        let settled = self.pending_fees.min(self.cash);
        self.pending_fees -= settled;
        self.cash -= settled;
        self.realized_fees = self.realized_fees.saturating_add(settled);
    }

    fn check_movement(&self, before: u64, amount: u64) -> Result<(), Refused> {
        if self.balance().abs_diff(before) != amount {
            return Err(Refused);
        }
        Ok(())
    }

    fn balance(self) -> u64 {
        self.cash.saturating_add(self.realized_fees)
    }
}

impl Deposit {
    /// Amount before the scale at 0x2c632e2. Leave enough shares for a
    /// partial repayment, but allow the last share to be repaid in full.
    pub fn capped_amount(self, reserve: &Reserve, leg: Leg, minimum: u64) -> Result<u64, Refused> {
        match self {
            Self::Supply(request) => reserve.supply.limit_increase(request, leg, minimum),
            Self::Repay(request) => reserve.borrow.limit_decrease(request, leg, minimum),
        }
    }

    /// Quote against the registered reserve or an existing simulation override.
    /// A missing registry entry and zero movement both return tag 2 (Ok(None)).
    /// Refused trials discard their copies of the reserve and position.
    pub fn quote_same_time(
        self,
        reserve: Option<&Reserve>,
        leg: Leg,
        minimum: u64,
    ) -> Result<Option<Change>, Refused> {
        let Some(reserve) = reserve else {
            return Ok(None);
        };
        self.settle_same_time(Some(reserve), leg, minimum, None)
            .map_err(|_| Refused)
    }

    /// Deposit calculation at 0x2bb7270 with a resolved reserve.
    /// The operation carries the request bound, independent of the optional
    /// amount at input +0. A supplied amount bypasses the initial limits
    /// and gets one attempt. The update still checks caps and the final
    /// balance change. A missing reserve fails even for a supplied zero.
    pub fn settle_same_time(
        self,
        reserve: Option<&Reserve>,
        leg: Leg,
        minimum: u64,
        supplied: Option<u64>,
    ) -> Result<Option<Change>, SettlementError> {
        self.settle_with_accrual(reserve, leg, minimum, supplied, Reserve::settle_pending)
            .map(|result| result.map(|(change, ())| change))
    }

    /// Accrue on the updated reserve at 0x2bb8d86 after checking equity
    /// and before testing the balance change and the deposit request bound.
    /// Use the original clock for each call to the 0x36a0200 operation.
    /// Only a successful attempt publishes its result and changed reserve.
    pub fn settle_with_accrual<T>(
        self,
        reserve: Option<&Reserve>,
        leg: Leg,
        minimum: u64,
        supplied: Option<u64>,
        mut accrue: impl FnMut(&mut Reserve) -> T,
    ) -> Result<Option<(Change, T)>, SettlementError> {
        let reserve = reserve.ok_or(SettlementError::Rejected)?;
        try_bole_amount(
            supplied,
            || {
                self.capped_amount(reserve, leg, minimum)
                    .map_err(Into::into)
            },
            |amount| self.attempt(*reserve, leg, minimum, amount, &mut accrue),
            |_| true,
        )
    }

    fn attempt<T>(
        self,
        mut reserve: Reserve,
        mut leg: Leg,
        minimum: u64,
        mut amount: u64,
        accrue: &mut impl FnMut(&mut Reserve) -> T,
    ) -> Result<Option<(Change, T)>, SettlementError> {
        if amount == 0 {
            return Ok(None);
        }
        let before = reserve.balance();
        let equity = reserve.equity()?;
        let old = leg.shares;

        let (op, requested) = match self {
            Self::Supply(request) => (BoleOperation::Supply, request),
            Self::Repay(request) => (BoleOperation::Repay, request),
        };
        reserve = reserve.apply_capped(op, false, &mut amount, &mut leg.shares, || {})?;
        if amount == 0 {
            return Ok(None);
        }
        let repay = op == BoleOperation::Repay;
        let side = if repay {
            leg.carried = convert(leg.carried, leg.shares, old, false)?;
            reserve.borrow
        } else {
            leg.carried = leg.carried.saturating_add(amount);
            reserve.supply
        };
        // Minimum and direction checks (0x36939f0 and 0x36945b0).
        let remaining = side.wei(leg.shares, repay)?;
        if remaining != 0 && remaining < minimum {
            return Err(SettlementError::BelowMinimum);
        }
        let prior = side.wei(old, repay)?;
        let wrong_direction = if repay {
            remaining > prior
        } else {
            remaining < prior
        };
        if wrong_direction || reserve.equity()? < equity {
            return Err(SettlementError::Rejected);
        }

        let accrued = accrue(&mut reserve);
        reserve.check_movement(before, amount)?;
        if amount > requested {
            return Err(SettlementError::ExceedsRequest);
        }
        Ok(Some((
            Change {
                moved: amount,
                reserve,
                leg,
            },
            accrued,
        )))
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Outflow {
    Borrow,
    Withdraw,
}

/// One token in an account. The unscaled methods assume equal wei and
/// size decimals. Use [TokenPosition] for mixed decimals. The active leg
/// is the borrow leg for Borrow and the supply leg for Withdraw.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SingleTokenAccount {
    pub borrow: Leg,
    pub supply: Leg,
    pub price: u64,
    pub ltv: Option<u64>,
    pub check_utilization: bool,
}

impl Reserve {
    // 0x36a0fe0 limits the change in shares before converting back to wei.
    fn available(self, op: Outflow, target: u64) -> Result<u64, Refused> {
        let borrowed = self.borrow.wei(self.borrow.total_shares, true)?;
        let supplied = self.supply.wei(self.supply.total_shares, false)?;
        match op {
            Outflow::Borrow => {
                let cap = convert(supplied, target, SCALE, false)?;
                self.borrow.room(cap, self.borrow.total_shares)
            }
            Outflow::Withdraw => {
                let min = convert(borrowed, SCALE, target, true)?;
                let required = self.supply.shares(min, true)?;
                self.supply
                    .wei(self.supply.total_shares.saturating_sub(required), false)
            }
        }
    }

    fn utilization(self) -> Result<u64, Refused> {
        let borrowed = self.borrow.wei(self.borrow.total_shares, true)?;
        let supplied = self.supply.wei(self.supply.total_shares, false)?;
        if supplied == 0 {
            return Ok(0);
        }
        Ok(convert(borrowed, SCALE, supplied, false)?.min(SCALE))
    }
}

#[derive(Clone, Copy, Default)]
struct Valuation {
    debt: u64,
    collateral: u64,
}

impl Valuation {
    fn plus(self, other: Self) -> Self {
        Self {
            debt: self.debt.saturating_add(other.debt),
            collateral: self.collateral.saturating_add(other.collateral),
        }
    }
}

/// A position and its matching reserve, including the native unit conversion
/// for that token. Valuation uses the indices before settlement accrues interest.
#[derive(Clone, Copy)]
pub struct TokenPosition<'a> {
    account: SingleTokenAccount,
    reserve: &'a Reserve,
    scale: u64,
}

impl<'a> TokenPosition<'a> {
    /// Metadata bytes +0x48 and +0x49. Return None for the native panic
    /// cases of reversed decimals or a power of ten that does not fit.
    pub fn new(
        account: SingleTokenAccount,
        reserve: &'a Reserve,
        sz_decimals: u8,
        wei_decimals: u8,
    ) -> Option<Self> {
        let gap = wei_decimals.checked_sub(sz_decimals)?;
        Some(Self {
            account,
            reserve,
            scale: 10u64.checked_pow(gap.into())?,
        })
    }

    // 0x4217e60 multiplies before dividing. Do not round the price itself.
    fn minimum(self) -> Result<u64, Refused> {
        convert(100_000_000, self.scale, self.account.price, true)
    }

    // The quote checks the selected margin threshold, so only that
    // weighted sum and the debt from 0x2bbd0b0 are needed here.
    fn valuation(self, r: &Reserve, mode: BoleSimulationMode) -> Result<Valuation, Refused> {
        let debt = r.borrow.wei(self.account.borrow.shares, true)?;
        let held = r.supply.wei(self.account.supply.shares, false)?;
        // The summary values the unweighted supply even without an LTV.
        position_value(held, self.account.price, self.scale, false)?;
        let weight = mode.collateral_weight(self.account.ltv).unwrap_or(0);
        let weighted = convert(held, weight, SCALE, false)?;
        Ok(Valuation {
            debt: position_value(debt, self.account.price, self.scale, true)?,
            collateral: position_value(weighted, self.account.price, self.scale, false)?,
        })
    }

    fn maximum(
        self,
        op: Outflow,
        mode: BoleSimulationMode,
        others: Valuation,
    ) -> Result<u64, Refused> {
        let r = self.reserve;
        let Valuation { debt, collateral } = self.valuation(r, mode)?.plus(others);
        let available = collateral.saturating_sub(debt).min(1_000_000_000_000_000) * 100;
        let free = convert(available, self.scale, self.account.price, false)?;
        let minimum = self.minimum()?;
        let side = match op {
            Outflow::Borrow => r.borrow,
            Outflow::Withdraw => r.supply,
        };
        // The second health check skips this supply's weight, retaining
        // every debt, including the active token's own borrow.
        let budget = match (op, mode.collateral_weight(self.account.ltv)) {
            (Outflow::Borrow, _) => Some(free),
            (Outflow::Withdraw, Some(weight)) if debt > others.collateral => {
                Some(convert(free, SCALE, weight, false)?)
            }
            _ => None,
        };
        let mut amount = match budget {
            Some(wei) => side.wei(side.shares(wei, false)?, false)?,
            None => side.wei(self.account.supply.shares, true)?,
        }
        .min(r.cash);
        if self.account.check_utilization {
            amount = amount.min(r.available(op, mode.utilization_limit())?);
        }
        match op {
            Outflow::Borrow => side.limit_increase(amount, self.account.borrow, minimum),
            Outflow::Withdraw => side.limit_decrease(amount, self.account.supply, minimum),
        }
    }

    /// Settle against the other positions, each supplied exactly once.
    /// Only the active reserve and selected leg can change.
    pub fn settle_same_time(
        self,
        others: impl IntoIterator<Item = Self>,
        op: Outflow,
        mode: BoleSimulationMode,
        supplied: Option<u64>,
    ) -> Result<Option<Change>, SettlementError> {
        self.settle_with_accrual(others, op, mode, supplied, Reserve::settle_pending)
            .map(|result| result.map(|(change, ())| change))
    }

    /// At 0x2bb8d86 the active reserve accrues after utilization, health,
    /// minimum and equity checks. Other positions retain their input indices.
    /// Use the original clock for each call to the 0x36a0200 operation.
    /// Only a successful attempt publishes its result and changed reserve.
    pub fn settle_with_accrual<T>(
        self,
        others: impl IntoIterator<Item = Self>,
        op: Outflow,
        mode: BoleSimulationMode,
        supplied: Option<u64>,
        mut accrue: impl FnMut(&mut Reserve) -> T,
    ) -> Result<Option<(Change, T)>, SettlementError> {
        if supplied == Some(0) {
            return Ok(None);
        }
        // Round each position before adding. Defer any valuation error
        // until the path actually requires a health check.
        let fixed = others
            .into_iter()
            .try_fold(Valuation::default(), |sum, token| {
                token.valuation(token.reserve, mode).map(|v| sum.plus(v))
            });
        try_bole_amount(
            supplied,
            || self.maximum(op, mode, fixed?).map_err(Into::into),
            |amount| self.attempt(op, mode, amount, fixed, &mut accrue),
            |_| true,
        )
    }

    fn attempt<T>(
        mut self,
        op: Outflow,
        mode: BoleSimulationMode,
        mut amount: u64,
        others: Result<Valuation, Refused>,
        accrue: &mut impl FnMut(&mut Reserve) -> T,
    ) -> Result<Option<(Change, T)>, SettlementError> {
        if amount == 0 {
            return Ok(None);
        }
        let mut r = *self.reserve;
        let equity = r.equity()?;
        let before = r.balance();
        let (operation, leg) = match op {
            Outflow::Borrow => (BoleOperation::Borrow, &mut self.account.borrow),
            Outflow::Withdraw => (BoleOperation::Withdraw, &mut self.account.supply),
        };
        let old = leg.shares;
        r = r.apply_capped(operation, false, &mut amount, &mut leg.shares, || {})?;
        if amount == 0 {
            return Ok(None);
        }
        let remaining = match op {
            Outflow::Borrow => {
                leg.carried = leg.carried.saturating_add(amount);
                r.borrow.wei(leg.shares, true)?
            }
            Outflow::Withdraw => {
                leg.carried = convert(leg.carried, leg.shares, old, false)?;
                r.supply.wei(leg.shares, false)?
            }
        };
        let leg = *leg;
        if self.account.check_utilization && !mode.accepts_utilization(r.utilization()?) {
            return Err(SettlementError::Utilization);
        }
        if op == Outflow::Borrow || self.account.ltv.is_some() {
            let Valuation { debt, collateral } = self.valuation(&r, mode)?.plus(others?);
            if debt > collateral {
                return Err(SettlementError::Unhealthy);
            }
        }
        if remaining != 0 && remaining < self.minimum()? {
            return Err(SettlementError::BelowMinimum);
        }
        if r.equity()? < equity {
            return Err(SettlementError::Rejected);
        }
        let accrued = accrue(&mut r);
        r.check_movement(before, amount)?;
        Ok(Some((
            Change {
                moved: amount,
                reserve: r,
                leg,
            },
            accrued,
        )))
    }
}

impl SingleTokenAccount {
    /// Maximum borrow or withdrawal, including the trial update and
    /// revaluation. The reserve timestamp must equal the simulation time.
    pub fn quote_same_time(
        self,
        reserve: &Reserve,
        op: Outflow,
        mode: BoleSimulationMode,
    ) -> Result<Option<Change>, Refused> {
        self.settle_same_time(Some(reserve), op, mode, None)
            .map_err(|_| Refused)
    }

    /// Settlement at 0x2bb7270. Supplying an amount bypasses the initial
    /// maximum, but the resulting debt, utilization and minimum still
    /// have to pass. The node returns the first failed check on this path.
    pub fn settle_same_time(
        self,
        reserve: Option<&Reserve>,
        op: Outflow,
        mode: BoleSimulationMode,
        supplied: Option<u64>,
    ) -> Result<Option<Change>, SettlementError> {
        let reserve = reserve.ok_or(SettlementError::Rejected)?;
        self.settle_portfolio_same_time(reserve, &[], op, mode, supplied)
    }

    /// Outflow for the active token in a resolved portfolio. Pass every
    /// other token once with its matching reserve. All tokens use equal
    /// size and token decimals and the active clock is unchanged. Only
    /// the active leg and reserve can change. The active token selects
    /// the utilization check for this operation.
    pub fn settle_portfolio_same_time(
        self,
        reserve: &Reserve,
        others: &[(Self, Reserve)],
        op: Outflow,
        mode: BoleSimulationMode,
        supplied: Option<u64>,
    ) -> Result<Option<Change>, SettlementError> {
        let active = TokenPosition {
            account: self,
            reserve,
            scale: 1,
        };
        let others = others.iter().map(|&(account, ref reserve)| TokenPosition {
            account,
            reserve,
            scale: 1,
        });
        active.settle_same_time(others, op, mode, supplied)
    }

    /// Withdrawal and total available outflow at 0x55ded30. The two
    /// simulations share local state. Only the two amounts escape.
    pub fn preview_same_time(
        self,
        reserve: Reserve,
        mode: BoleSimulationMode,
        access: BoleAccess,
    ) -> (u64, u64) {
        self.preview_with_accrual(reserve, mode, access, (), |r, ()| r.settle_pending())
    }

    /// Run both operations with the same target time. The callback receives
    /// the last committed clock and returns the clock for this trial. Only a
    /// successful withdrawal advances the reserve used for borrowing.
    pub fn preview_with_accrual<T: Copy>(
        mut self,
        mut reserve: Reserve,
        mode: BoleSimulationMode,
        access: BoleAccess,
        clock: T,
        mut accrue: impl FnMut(&mut Reserve, T) -> T,
    ) -> (u64, u64) {
        let (withdrawn, next) = self
            .simulate(&mut reserve, Outflow::Withdraw, mode, access, |r| {
                accrue(r, clock)
            })
            .unwrap_or((0, clock));
        let borrowed = self
            .simulate(&mut reserve, Outflow::Borrow, mode, access, |r| {
                accrue(r, next)
            })
            .map_or(0, |(amount, _)| amount);
        (withdrawn, withdrawn.saturating_add(borrowed))
    }

    /// In-place outflow at 0x55defd0 with a resolved reserve. The caller
    /// supplies the override when present. Denied, empty and refused
    /// quotes all leave the account and reserve unchanged and return zero.
    pub fn simulate_same_time(
        &mut self,
        reserve: &mut Reserve,
        op: Outflow,
        mode: BoleSimulationMode,
        access: BoleAccess,
    ) -> u64 {
        self.simulate(reserve, op, mode, access, Reserve::settle_pending)
            .map_or(0, |(amount, ())| amount)
    }

    fn simulate<T>(
        &mut self,
        reserve: &mut Reserve,
        op: Outflow,
        mode: BoleSimulationMode,
        access: BoleAccess,
        accrue: impl FnMut(&mut Reserve) -> T,
    ) -> Option<(u64, T)> {
        let operation = match op {
            Outflow::Borrow => BoleOperation::Borrow,
            Outflow::Withdraw => BoleOperation::Withdraw,
        };
        if !access.can_simulate(operation) {
            return None;
        }
        let position = TokenPosition {
            account: *self,
            reserve,
            scale: 1,
        };
        let (change, next) = position
            .settle_with_accrual([], op, mode, None, accrue)
            .ok()??;
        match op {
            Outflow::Borrow => self.borrow = change.leg,
            Outflow::Withdraw => self.supply = change.leg,
        }
        *reserve = change.reserve;
        Some((change.moved, next))
    }
}
