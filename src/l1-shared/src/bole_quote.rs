//! Deposits and outflows in the #115 portfolio simulation at 0x2c62820.
//! This projection covers an unchanged reserve clock. The caller resolves
//! the token and passes the rounded minimum in wei for deposits (0x4217e60).

use crate::state_guards::{try_bole_amount, BoleAccess, BoleOperation, BoleSimulationMode};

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
    let product = u128::from(value) * u128::from(multiplier);
    let divisor = u128::from(divisor);
    let mut result = product.checked_div(divisor).ok_or(Refused)?;
    if up && product % divisor != 0 {
        result += 1;
    }
    u64::try_from(result).map_err(|_| Refused)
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

    fn finish_same_time(&mut self, before: u64, amount: u64) -> Result<(), Refused> {
        // 0x36a0237 still settles pending fees at equal timestamps.
        let settled = self.pending_fees.min(self.cash);
        self.pending_fees -= settled;
        self.cash -= settled;
        self.realized_fees = self.realized_fees.saturating_add(settled);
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
        let reserve = reserve.ok_or(SettlementError::Rejected)?;
        try_bole_amount(
            supplied,
            || {
                self.capped_amount(reserve, leg, minimum)
                    .map_err(Into::into)
            },
            |amount| self.attempt(*reserve, leg, minimum, amount),
            |_| true,
        )
    }

    fn attempt(
        self,
        mut reserve: Reserve,
        mut leg: Leg,
        minimum: u64,
        mut amount: u64,
    ) -> Result<Option<Change>, SettlementError> {
        if amount == 0 {
            return Ok(None);
        }
        let before = reserve.balance();
        let equity = reserve.equity()?;
        let old = leg.shares;

        // 0x2bbf970 uses floor shares for both deposits. Repaying the
        // final shares rewrites the amount to the rounded-up debt.
        let (side, requested, repay) = match self {
            Self::Supply(request) => {
                let side = &mut reserve.supply;
                let mint = side.shares(amount, false)?;
                leg.shares = old.saturating_add(mint);
                side.total_shares = side.total_shares.saturating_add(mint);
                if side.wei(side.total_shares, true)? > side.cap
                    || side.wei(leg.shares, true)? > side.user_cap
                {
                    return Err(SettlementError::Cap);
                }
                leg.carried = leg.carried.saturating_add(amount);
                (*side, request, false)
            }
            Self::Repay(request) => {
                let side = &mut reserve.borrow;
                let burn = side.shares(amount, false)?.min(old);
                if burn == old {
                    amount = side.wei(old, true)?;
                }
                side.total_shares = side.total_shares.checked_sub(burn).ok_or(Refused)?;
                if amount == 0 {
                    return Ok(None);
                }
                leg.shares -= burn;
                leg.carried = convert(leg.carried, leg.shares, old, false)?;
                (*side, request, true)
            }
        };
        reserve.cash = reserve.cash.saturating_add(amount);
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

        reserve.finish_same_time(before, amount)?;
        if amount > requested {
            return Err(SettlementError::ExceedsRequest);
        }
        Ok(Some(Change {
            moved: amount,
            reserve,
            leg,
        }))
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Outflow {
    Borrow,
    Withdraw,
}

/// One-token account with equal token and size decimals. The active leg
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

impl SingleTokenAccount {
    // The quote checks the selected margin threshold, so only that
    // weighted sum and the debt from 0x2bbd0b0 are needed here.
    fn valuation(self, r: &Reserve, mode: BoleSimulationMode) -> Result<(u64, u64), Refused> {
        let debt = r.borrow.wei(self.borrow.shares, true)?;
        let held = r.supply.wei(self.supply.shares, false)?;
        let weight = mode.collateral_weight(self.ltv).unwrap_or(0);
        let weighted = convert(held, weight, SCALE, false)?;
        Ok((
            convert(debt, self.price, 100, true)?,
            convert(weighted, self.price, 100, false)?,
        ))
    }

    fn maximum(
        self,
        r: &Reserve,
        op: Outflow,
        mode: BoleSimulationMode,
        minimum: u64,
    ) -> Result<u64, Refused> {
        let (debt, collateral) = self.valuation(r, mode)?;
        let free = collateral.saturating_sub(debt).min(1_000_000_000_000_000) * 100 / self.price;
        let side = match op {
            Outflow::Borrow => r.borrow,
            Outflow::Withdraw => r.supply,
        };
        // With the only token excluded, the remaining collateral is zero.
        let budget = match (op, mode.collateral_weight(self.ltv)) {
            (Outflow::Borrow, _) => Some(free),
            (Outflow::Withdraw, Some(weight)) if debt > 0 => {
                Some(convert(free, SCALE, weight, false)?)
            }
            _ => None,
        };
        let mut amount = match budget {
            Some(wei) => side.wei(side.shares(wei, false)?, false)?,
            None => side.wei(self.supply.shares, true)?,
        }
        .min(r.cash);
        if self.check_utilization {
            amount = amount.min(r.available(op, mode.utilization_limit())?);
        }
        match op {
            Outflow::Borrow => side.limit_increase(amount, self.borrow, minimum),
            Outflow::Withdraw => side.limit_decrease(amount, self.supply, minimum),
        }
    }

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
        if supplied == Some(0) {
            return Ok(None);
        }
        let minimum = convert(100_000_000, 1, self.price, true)?;
        try_bole_amount(
            supplied,
            || self.maximum(reserve, op, mode, minimum).map_err(Into::into),
            |amount| self.attempt(*reserve, op, mode, minimum, amount),
            |_| true,
        )
    }

    /// Withdrawal and total available outflow at 0x55ded30. The two
    /// simulations share local state. Only the two amounts escape.
    pub fn preview_same_time(
        mut self,
        mut reserve: Reserve,
        mode: BoleSimulationMode,
        access: BoleAccess,
    ) -> (u64, u64) {
        let withdrawn = self.simulate_same_time(&mut reserve, Outflow::Withdraw, mode, access);
        let borrowed = self.simulate_same_time(&mut reserve, Outflow::Borrow, mode, access);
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
        let operation = match op {
            Outflow::Borrow => BoleOperation::Borrow,
            Outflow::Withdraw => BoleOperation::Withdraw,
        };
        if !access.can_simulate(operation) {
            return 0;
        }
        let Ok(Some(change)) = self.quote_same_time(reserve, op, mode) else {
            return 0;
        };
        match op {
            Outflow::Borrow => self.borrow = change.leg,
            Outflow::Withdraw => self.supply = change.leg,
        }
        *reserve = change.reserve;
        change.moved
    }

    fn attempt(
        mut self,
        mut r: Reserve,
        op: Outflow,
        mode: BoleSimulationMode,
        minimum: u64,
        mut amount: u64,
    ) -> Result<Option<Change>, SettlementError> {
        if amount == 0 {
            return Ok(None);
        }
        let equity = r.equity()?;
        let before = r.balance();
        // Both outgoing operations round shares up at 0x2bbf970.
        let (leg, remaining) = match op {
            Outflow::Borrow => {
                let side = &mut r.borrow;
                let added = side.shares(amount, true)?;
                side.total_shares = side.total_shares.saturating_add(added);
                self.borrow.shares = self.borrow.shares.saturating_add(added);
                let remaining = side.wei(self.borrow.shares, true)?;
                if side.wei(side.total_shares, true)? > side.cap || remaining > side.user_cap {
                    return Err(SettlementError::Cap);
                }
                self.borrow.carried = self.borrow.carried.saturating_add(amount);
                (self.borrow, remaining)
            }
            Outflow::Withdraw => {
                let side = &mut r.supply;
                let old = self.supply.shares;
                let removed = side.shares(amount, true)?.min(old);
                if removed == old {
                    amount = side.wei(old, false)?;
                }
                side.total_shares = side.total_shares.checked_sub(removed).ok_or(Refused)?;
                if amount == 0 {
                    return Ok(None);
                }
                self.supply.shares -= removed;
                self.supply.carried = convert(self.supply.carried, self.supply.shares, old, false)?;
                (self.supply, side.wei(self.supply.shares, false)?)
            }
        };
        r.cash = r
            .cash
            .checked_sub(amount)
            .ok_or(SettlementError::InsufficientCash)?;
        if self.check_utilization && !mode.accepts_utilization(r.utilization()?) {
            return Err(SettlementError::Utilization);
        }
        if op == Outflow::Borrow || self.ltv.is_some() {
            let (debt, collateral) = self.valuation(&r, mode)?;
            if debt > collateral {
                return Err(SettlementError::Unhealthy);
            }
        }
        if remaining != 0 && remaining < minimum {
            return Err(SettlementError::BelowMinimum);
        }
        if r.equity()? < equity {
            return Err(SettlementError::Rejected);
        }
        r.finish_same_time(before, amount)?;
        Ok(Some(Change {
            moved: amount,
            reserve: r,
            leg,
        }))
    }
}
