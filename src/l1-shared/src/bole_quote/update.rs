//! Node #115 reserve changes at 0x2bbf970, 0x5a0b300 and 0x5a0b6e0.
//! Caller words survive an error even when the updated pool is discarded.
use super::{BoleOperation, Reserve, SettlementError};

/// Arithmetic failure byte at result +8 in the uncapped update.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum ReserveMathError {
    Overflow = 3,
    Underflow = 5,
    ZeroIndex = 6,
}

fn add(value: &mut u64, delta: u64, alert: &mut impl FnMut()) {
    *value = value.checked_add(delta).unwrap_or_else(|| {
        alert();
        u64::MAX
    });
}

impl Reserve {
    fn move_shares(
        &mut self,
        op: BoleOperation,
        amount: &mut u64,
        held: &mut u64,
        alert: &mut impl FnMut(),
    ) -> Result<(), ReserveMathError> {
        use BoleOperation::*;
        use ReserveMathError::*;

        let side = match op {
            Borrow | Repay => &mut self.borrow,
            Supply | Withdraw => &mut self.supply,
        };
        if side.index == 0 {
            return Err(ZeroIndex);
        }
        let shares = side
            .shares(*amount, matches!(op, Borrow | Withdraw))
            .map_err(|_| Overflow)?;
        if matches!(op, Repay | Withdraw) {
            let removed = shares.min(*held);
            if removed == *held {
                *amount = side.wei(removed, op == Repay).map_err(|_| Overflow)?;
            }
            *held -= removed;
            side.total_shares = side.total_shares.checked_sub(removed).ok_or(Underflow)?;
        } else {
            add(held, shares, alert);
            add(&mut side.total_shares, shares, alert);
        }
        Ok(())
    }

    fn move_cash(
        &mut self,
        op: BoleOperation,
        amount: u64,
        alert: &mut impl FnMut(),
    ) -> Result<(), ReserveMathError> {
        match op {
            BoleOperation::Repay | BoleOperation::Supply => add(&mut self.cash, amount, alert),
            BoleOperation::Borrow | BoleOperation::Withdraw => {
                self.cash = self
                    .cash
                    .checked_sub(amount)
                    .ok_or(ReserveMathError::Underflow)?;
            }
        }
        Ok(())
    }

    /// The by-value flag at 0x2bbf970 and policy byte +10 at 0x5a0b300
    /// skip only the holder limit. A failed cap or cash check leaves
    /// the share update in `held`. A full reduction rewrites `amount`
    /// before subtracting from the reserve. Each saturated sum signals once.
    pub fn apply_capped(
        mut self,
        op: BoleOperation,
        skip_user_cap: bool,
        amount: &mut u64,
        held: &mut u64,
        mut alert: impl FnMut(),
    ) -> Result<Self, SettlementError> {
        self.move_shares(op, amount, held, &mut alert)
            .map_err(|_| SettlementError::Rejected)?;
        let increase = match op {
            BoleOperation::Borrow => Some(self.borrow),
            BoleOperation::Supply => Some(self.supply),
            BoleOperation::Repay | BoleOperation::Withdraw => None,
        };
        if let Some(side) = increase {
            if side.wei(side.total_shares, true)? > side.cap
                || (!skip_user_cap && side.wei(*held, true)? > side.user_cap)
            {
                return Err(SettlementError::Cap);
            }
        }
        self.move_cash(op, *amount, &mut alert)
            .map_err(|_| SettlementError::InsufficientCash)?;
        Ok(self)
    }

    /// The 0x5a0b6e0 update omits both limits and preserves arithmetic
    /// errors. The same partial writes and saturation signals apply.
    pub fn apply_uncapped(
        mut self,
        op: BoleOperation,
        amount: &mut u64,
        held: &mut u64,
        mut alert: impl FnMut(),
    ) -> Result<Self, ReserveMathError> {
        self.move_shares(op, amount, held, &mut alert)?;
        self.move_cash(op, *amount, &mut alert)?;
        Ok(self)
    }
}
