//! The retry closure at #115 0x2bb52a0 with a resolved reserve and one
//! existing token. The minimum constrains the maximum calculation only.
use super::{
    try_bole_amount, BoleOperation, Change, Deposit, Leg, Refused, Reserve, SingleTokenAccount,
};

impl SingleTokenAccount {
    /// The closure passes class zero, no utilization target and no cap
    /// exemption to 0x2bba100. Borrow has no default maximum in this class.
    /// `bound` is the operation payload for supply and repay.
    pub fn uncapped_maximum(
        self,
        reserve: &Reserve,
        op: BoleOperation,
        bound: u64,
    ) -> Result<u64, Refused> {
        if self.price == 0 {
            return Err(Refused);
        }
        let minimum = 100_000_000u64.div_ceil(self.price);
        match op {
            BoleOperation::Supply => {
                Deposit::Supply(bound).capped_amount(reserve, self.supply, minimum)
            }
            BoleOperation::Repay => {
                Deposit::Repay(bound).capped_amount(reserve, self.borrow, minimum)
            }
            BoleOperation::Borrow => Err(Refused),
            BoleOperation::Withdraw => {
                // Even class zero first values both sides at 0x2bbc750.
                let debt = reserve.borrow.wei(self.borrow.shares, true)?;
                let held = reserve.supply.wei(self.supply.shares, false)?;
                super::convert(debt, self.price, 100, true)?;
                super::convert(held, self.price, 100, false)?;
                let available = reserve
                    .supply
                    .wei(self.supply.shares, true)?
                    .min(reserve.cash);
                reserve
                    .supply
                    .limit_decrease(available, self.supply, minimum)
            }
        }
    }

    /// #115 0x2bb52a0. An explicit amount skips the maximum, the holder
    /// and pool caps, and the minimum. The supply or repay bound still
    /// applies to the final movement. Failures collapse to `Refused`.
    pub fn quote_uncapped_same_time(
        self,
        reserve: &Reserve,
        op: BoleOperation,
        bound: u64,
        supplied: Option<u64>,
    ) -> Result<Option<Change>, Refused> {
        try_bole_amount(
            supplied,
            || self.uncapped_maximum(reserve, op, bound),
            |amount| self.uncapped_attempt(*reserve, op, bound, amount),
            |_| true,
        )
    }

    fn uncapped_attempt(
        self,
        mut reserve: Reserve,
        op: BoleOperation,
        bound: u64,
        mut amount: u64,
    ) -> Result<Option<Change>, Refused> {
        if amount == 0 {
            return Ok(None);
        }
        let before = reserve.balance();
        let equity = reserve.equity()?;
        let borrow = matches!(op, BoleOperation::Repay | BoleOperation::Borrow);
        let reduce = matches!(op, BoleOperation::Repay | BoleOperation::Withdraw);
        let mut leg: Leg = if borrow { self.borrow } else { self.supply };
        let old = leg.shares;
        reserve = reserve
            .apply_uncapped(op, &mut amount, &mut leg.shares, || {})
            .map_err(|_| Refused)?;
        if amount == 0 {
            return Ok(None);
        }
        leg.carried = if reduce {
            super::convert(leg.carried, leg.shares, old, false)?
        } else {
            leg.carried.saturating_add(amount)
        };
        let side = if borrow {
            reserve.borrow
        } else {
            reserve.supply
        };
        let prior = side.wei(old, borrow)?;
        let next = side.wei(leg.shares, borrow)?;
        if (reduce && next > prior) || (!reduce && next < prior) || reserve.equity()? < equity {
            return Err(Refused);
        }
        reserve.finish_same_time(before, amount)?;
        if matches!(op, BoleOperation::Supply | BoleOperation::Repay) && amount > bound {
            return Err(Refused);
        }
        Ok(Some(Change {
            moved: amount,
            reserve,
            leg,
        }))
    }
}
