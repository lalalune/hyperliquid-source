//! Shared SystemBole and Bole path at 0x2c74e40. The two rate limits
//! precede the ordinary account windows and survive subsequent errors.
use super::{
    Address, Admission, Book, DispatchError, HandlerArgs, HandlerCall, HandlerContext, Route,
};
use crate::account_windows::{Limits, Record};
use action_wire::user::BorrowLendOperation::{self, *};
use node115_modify_window_admission::{update, PackedTime, Window};
use std::collections::BTreeMap;
use DispatchError::{BorrowLend, InvalidAccountPeriod, InvalidReference, InvalidRows, Rejected};

#[derive(Clone, Copy, Debug)]
pub struct Settings {
    /// User first (+0x758, +0x760), global second (+0x748, +0x750).
    pub limits: Limits,
    /// Exchange +0x7ba..=+0x7bd, read at 0x451d1c0 relative to +0x670.
    pub block_borrow: bool,
    pub require_supply_liquidity: bool,
    pub enabled: bool,
    pub block_borrow_and_withdraw: bool,
}

#[derive(Debug)]
pub struct Windows {
    /// +0x20 of the row at +0x6f8. The position fields live in Book.
    pub users: BTreeMap<Address, Window>,
    /// Exchange +0x768.
    pub global: Window,
}

impl Default for Windows {
    fn default() -> Self {
        Self {
            users: BTreeMap::new(),
            global: Record::default().windows[0],
        }
    }
}

impl Windows {
    fn check(
        &mut self,
        user: Address,
        ctx: &HandlerContext,
        limits: Limits,
    ) -> Result<(), DispatchError> {
        let (days, seconds, nanos) = ctx.now.ok_or(DispatchError::MissingTime)?.parts();
        let now = PackedTime {
            year_ordinal_flags: node115_daycount_date::node115_date_from_ce_days(days),
            seconds,
            nanos,
        };
        // 0x3f180ad initializes a new row with count zero and date 0xf6401a.
        let first = self
            .users
            .entry(user)
            .or_insert_with(|| Record::default().windows[0]);
        for (i, window) in [first, &mut self.global].into_iter().enumerate() {
            if !update(window, now, limits.periods_ms[i], limits.maxima[i])
                .map_err(|_| InvalidAccountPeriod)?
            {
                return Err(BorrowLend(9));
            }
        }
        Ok(())
    }
}

/// Values passed through 0x2761cd0 to the position calculation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Request {
    pub user: Address,
    pub token: usize,
    pub operation: BorrowLendOperation,
    pub amount: Option<u64>,
    /// The second word from 0x269b140 is live only for supply and repay.
    pub available: Option<u64>,
    pub vault_mode_one: bool,
    pub now: PackedTime,
}

/// A tag 0 or 1 result at 0x2761e59. The opaque position update is
/// returned to the same book at the apply boundary.
pub struct Plan<P> {
    pub amount: u64,
    pub check_spot: bool,
    pub update: P,
}

impl Settings {
    fn check(self, operation: BorrowLendOperation, liquidity: u64) -> Result<(), DispatchError> {
        use l1_shared::state_guards::{BoleAccess, BoleOperation};

        let operation = match operation {
            Borrow => BoleOperation::Borrow,
            Supply => BoleOperation::Supply,
            Repay => BoleOperation::Repay,
            Withdraw => BoleOperation::Withdraw,
        };
        BoleAccess {
            block_borrow: self.block_borrow,
            require_supply_liquidity: self.require_supply_liquidity,
            enabled: self.enabled,
            block_borrow_and_withdraw: self.block_borrow_and_withdraw,
        }
        .check(operation, || Some(liquidity))
        .map_err(BorrowLend)
    }
}

impl Admission<'_> {
    /// Resume a checked arm 56 or 74. The calculation supplies the result
    /// at 0x2bb68e0 (Err for tag 3, None for tag 2). Apply supplies the
    /// status byte of 0x2a892f0 with its final flag set to one.
    pub fn resume_bole<B: Book, P>(
        &mut self,
        call: HandlerCall<'_>,
        ctx: &HandlerContext,
        book: &mut B,
        calculate: impl FnOnce(&Self, &B, Request) -> Result<Option<Plan<P>>, u8>,
        apply: impl FnOnce(&mut Self, &mut B, Request, Plan<P>) -> u8,
    ) -> Result<(), DispatchError> {
        let (
            56 | 74,
            HandlerArgs::SystemBole {
                amount,
                token,
                kind,
            },
        ) = (call.arm.index, call.arguments)
        else {
            return Err(InvalidRows);
        };
        let operation = match kind {
            0 => Borrow,
            1 => Supply,
            2 => Repay,
            3 => Withdraw,
            _ => return Err(InvalidRows),
        };
        let user = call.original;
        if *ctx
            .transfer_classes
            .get(&user)
            .ok_or(InvalidReference(0x3c))?
            == 4
            && !ctx.flag_7b8
        {
            return Err(Rejected(0x189));
        }
        let settings = ctx.borrow_lend.ok_or(InvalidReference(0x748))?;
        self.accounts
            .borrow_lend
            .check(user, ctx, settings.limits)?;
        let liquidity = *book.blp_tokens().get(&token).ok_or(BorrowLend(0))?;
        if let Some(vault) = self.accounts.vaults.rows.get(&user) {
            if matches!(operation, Borrow | Repay) || token != 0 || !vault.borrow_lend_enabled {
                return Err(Rejected(0x15));
            }
        }
        // 0x2c7525c has the same spot-only descriptor as a stake deposit.
        // Class four has either exited at 0x2c74ea1 or takes the direct path.
        let route = self.accounts.windows.check(user, ctx)?.map(|class| Route {
            user,
            token,
            class_four: class == 4,
            in_overrides: self.overrides.resolve(&user).is_some(),
        });
        if let Some(route) = &route {
            route.sweep(self, book)?;
            route.prepare_token(self, book, token, None, false)?;
        }

        // The common exit at 0x2c3ed86 decrements the live depth on both
        // success and rejection, before the optional account restoration.
        let count = &mut self.accounts.outcomes.split_count;
        *count = count.saturating_add(1);
        let result = (|| {
            if amount == Some(0) {
                return Ok(());
            }
            let (total, hold) = self
                .accounts
                .rewards
                .spot
                .user_states
                .get(&user)
                .and_then(|row| row.get(&token))
                .map_or((0, 0), |b| (b.total, b.hold));
            let request = Request {
                user,
                token,
                operation,
                amount,
                available: matches!(operation, Supply | Repay).then(|| total.saturating_sub(hold)),
                vault_mode_one: self
                    .accounts
                    .vaults
                    .rows
                    .get(&user)
                    .is_some_and(|v| v.mode == 1),
                now: self.accounts.borrow_lend.global.time,
            };
            settings.check(operation, liquidity)?;
            let plan = calculate(self, book, request)
                .map_err(BorrowLend)?
                .ok_or(Rejected(0xf2))?;
            // 0x3bf4fa0 rejects unsigned wrap as well as insufficient funds.
            if plan.check_spot && hold.checked_add(plan.amount).is_none_or(|n| n > total) {
                return Err(BorrowLend(12));
            }
            if plan.amount == 0 {
                return Err(Rejected(0xf2));
            }
            match apply(self, book, request, plan) {
                0x11 => Ok(()),
                _ => Err(BorrowLend(12)),
            }
        })();
        let count = &mut self.accounts.outcomes.split_count;
        *count = count.saturating_sub(1);
        if let Some(route) = route {
            route.restore_token(self, book, token, None)?;
        }
        result
    }
}
