//! Supply and repayment in the #115 portfolio simulation at 0x2c62820.
//! This projection covers an unchanged reserve clock. The caller resolves
//! the token and passes the rounded minimum in wei (0x4217e60).

use crate::state_guards::try_bole_amount;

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
    Cap = 3,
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

    fn balance(self) -> u64 {
        self.cash.saturating_add(self.realized_fees)
    }
}

impl Deposit {
    /// Amount before the scale at 0x2c632e2. Leave enough shares for a
    /// partial repayment, but allow the last share to be repaid in full.
    pub fn capped_amount(self, reserve: &Reserve, leg: Leg, minimum: u64) -> Result<u64, Refused> {
        match self {
            Self::Supply(request) => {
                let side = reserve.supply;
                let amount = request
                    .min(side.room(side.cap, side.total_shares)?)
                    .min(side.room(side.user_cap, leg.shares)?);
                let after = leg.shares.saturating_add(side.shares(amount, false)?);
                Ok(if side.wei(after, false)? < minimum {
                    0
                } else {
                    amount
                })
            }
            Self::Repay(request) => {
                let side = reserve.borrow;
                // 0x2c62e37 makes the full-debt decision *before* the
                // remainder is added at 0x2c62e6a. A rounded-up burn
                // can equal the holding while the request is still short.
                if side.shares(request, false)? >= leg.shares {
                    return Ok(request);
                }
                let burn = side.shares(request, true)?;
                if side.wei(leg.shares - burn, false)? < minimum {
                    let keep = side.shares(minimum, true)?;
                    side.wei(leg.shares.saturating_sub(keep), false)
                } else {
                    Ok(request)
                }
            }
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

        // 0x36a0237 still settles pending fees at equal timestamps.
        let settled = reserve.pending_fees.min(reserve.cash);
        reserve.pending_fees -= settled;
        reserve.cash -= settled;
        reserve.realized_fees = reserve.realized_fees.saturating_add(settled);
        if reserve.balance().abs_diff(before) != amount {
            return Err(SettlementError::Rejected);
        }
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
