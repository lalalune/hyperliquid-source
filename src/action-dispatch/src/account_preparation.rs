//! Node #115 account abstraction for vaults, Withdraw3, staking deposits and splits.
//! The checked request carries the original user through preparation, the
//! inner operation and restoration, including ordinary rejection exits.
use crate::{
    accounts::AccountState,
    outcome::UserOutcome,
    selection::{
        Admission, DispatchError, HandlerArgs, HandlerCall, HandlerContext, HandlerResult,
    },
    vault::Step,
};
use action_wire::Address;
use std::collections::BTreeMap;
use vaults::deposit::PROTECTED_VAULT_SET_B;

pub mod borrow_lend;
mod ledger;
mod order;
pub use ledger::{Blp, Ledgers, NamedDex};
pub use node115_quantity_source::{Context as DexLedger, Position as DexPosition};
pub use order::OrderLocation;

#[derive(Clone, Copy, Debug)]
pub struct Dex {
    /// +0x50, +0x58 of the 0x510-byte row. The scan snapshots the indices
    /// and reindexes the live rows, preserving order and duplicates.
    pub index: usize,
    pub token: usize,
}

#[derive(Clone, Copy, Debug, Default)]
pub struct Risk {
    /// Two signed words returned by 0x3beb980 for mode 4. The second
    /// and the +0x48 baseline at +0xa8 are nonnegative in a valid row.
    pub value: i64,
    pub required: i64,
    pub baseline: i64,
    /// Nonzero +0x20 on the +0x60 user record.
    pub has_positions: bool,
}

impl Risk {
    // 0x447c3b0. Both subtractions saturate individually.
    fn available(self, user: Address) -> Result<i64, DispatchError> {
        if self.required < 0 {
            return Err(DispatchError::InvalidReference(0x28));
        }
        let reserve = if PROTECTED_VAULT_SET_B.contains(&user) {
            0
        } else if self.baseline < 0 {
            return Err(DispatchError::InvalidReference(0x48));
        } else {
            (self.baseline as f64 * 1.01) as i64
        };
        Ok(self
            .value
            .saturating_sub(self.required)
            .saturating_sub(reserve))
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Direction {
    ToSpot,
    FromSpot,
}

/// Live external inputs and the two remaining mutation boundaries.
/// The caller maintains coherence with the supplied account state as
/// balances and positions change. A leg rejection still leaves prior
/// writes visible to subsequent reads.
pub trait Book {
    fn dexes(&self) -> &[Dex];
    /// Live +0x60 and +0x4a8 DEX views shared by placement and transfers.
    /// A trace-only book supplies no mutable ledger.
    fn dex_ledger<'a>(
        &'a mut self,
        _accounts: &'a mut AccountState,
        _dex: usize,
    ) -> Option<(&'a mut DexLedger, &'a mut i64)> {
        None
    }
    /// None for +0x378 == i64::MIN, else +0x488 and +0x4a8.
    fn capacity(&self, accounts: &AccountState, dex: usize) -> Option<(i64, i64)>;
    fn risk(
        &self,
        accounts: &AccountState,
        user: Address,
        dex: usize,
    ) -> Result<Risk, DispatchError>;
    /// Token keys at +0x6c8 with the value's +0x48 word.
    fn blp_tokens(&self) -> &BTreeMap<usize, u64>;
    /// Both +8 words in the 16-byte halves of the nested +0x6f8 value.
    fn blp_balances(&self, user: Address, token: usize) -> Option<[u64; 2]>;
    /// 0x2a8bc40 (also inlined), with no requested amount and flags 2, 3.
    /// The wrappers discard the result of each individual operation.
    fn adjust_blp(&mut self, accounts: &mut AccountState, user: Address, token: usize, mode: u8);
    /// 0x2a82ea0. Preparation drops ordinary rejections. A direct USD
    /// class transfer returns the rejection to its caller.
    /// Invalid input state remains visible to the reconstruction caller.
    fn transfer(
        &mut self,
        gate: &mut Admission<'_>,
        user: Address,
        dex: usize,
        direction: Direction,
        amount: u64,
    ) -> Result<(), DispatchError>;
}

struct Route {
    user: Address,
    token: usize,
    class_four: bool,
    in_overrides: bool,
}

impl Route {
    fn dex(book: &impl Book, dex: usize) -> Result<Dex, DispatchError> {
        book.dexes()
            .get(dex)
            .copied()
            .ok_or(DispatchError::InvalidReference(0x7c8))
    }

    fn movement(
        &self,
        gate: &mut Admission<'_>,
        book: &mut impl Book,
        token: usize,
        dex: Option<usize>,
        direction: Direction,
        limit: Option<u64>,
    ) -> Result<(), DispatchError> {
        let (from, to) = match direction {
            Direction::ToSpot => (dex, None),
            Direction::FromSpot => (None, dex),
        };
        self.between(gate, book, token, from, to, limit)
    }

    // 0x2a83ef0. None denotes spot. Class-two placement can select
    // a DEX on both sides. Even a same-endpoint move counts once.
    fn between(
        &self,
        gate: &mut Admission<'_>,
        book: &mut impl Book,
        token: usize,
        from: Option<usize>,
        to: Option<usize>,
        limit: Option<u64>,
    ) -> Result<(), DispatchError> {
        let accounts = &mut *gate.accounts;
        let windows = &mut accounts.windows;
        windows.moves = windows.moves.saturating_add(1);
        let row = windows.users.entry(self.user).or_default();
        row.moves = row.moves.saturating_add(1);
        if from == to || self.in_overrides || accounts.vaults.rows.contains_key(&self.user) {
            return Ok(());
        }
        let room = match to.and_then(|dex| book.capacity(accounts, dex)) {
            Some((cap, used)) if cap >= 0 => cap.saturating_sub(used).max(0) as u64,
            Some(_) => return Err(DispatchError::InvalidReference(0x488)),
            None => u64::MAX,
        };
        let available = if let Some(dex) = from {
            if Self::dex(book, dex)?.token != token {
                return Ok(());
            }
            book.risk(accounts, self.user, dex)?
                .available(self.user)?
                .max(0) as u64
        } else {
            let free = accounts
                .rewards
                .spot
                .user_states
                .get(&self.user)
                .and_then(|tokens| tokens.get(&token))
                .map_or(0, |balance| balance.total.saturating_sub(balance.hold));
            free / 100
        };
        let amount = available.min(room).min(limit.unwrap_or(u64::MAX));
        if amount == 0 {
            return Ok(());
        }
        if let Some(source) = from {
            match book.transfer(gate, self.user, source, Direction::ToSpot, amount) {
                Ok(()) => {}
                Err(DispatchError::Rejected(_)) => return Ok(()),
                Err(fault) => return Err(fault),
            }
        }
        if let Some(destination) = to {
            if Self::dex(book, destination)?.token != token {
                return Ok(());
            }
            match book.transfer(gate, self.user, destination, Direction::FromSpot, amount) {
                Ok(()) => {}
                Err(DispatchError::Rejected(_)) => {
                    // 0x2a846be calls 0x2a83e50 after the second leg failed.
                    if let Some(source) = from {
                        match book.transfer(gate, self.user, source, Direction::FromSpot, amount) {
                            Ok(()) | Err(DispatchError::Rejected(_)) => {}
                            Err(fault) => return Err(fault),
                        }
                    }
                }
                Err(fault) => return Err(fault),
            }
        }
        Ok(())
    }

    fn prepare_token(
        &self,
        gate: &mut Admission<'_>,
        book: &mut impl Book,
        token: usize,
        dex: Option<usize>,
        both: bool,
    ) -> Result<(), DispatchError> {
        if self.class_four && book.blp_tokens().contains_key(&token) {
            book.adjust_blp(gate.accounts, self.user, token, 3);
            if both
                && book
                    .blp_balances(self.user, token)
                    .is_none_or(|v| v[1] == 0)
            {
                book.adjust_blp(gate.accounts, self.user, token, 0);
            }
        }
        self.movement(gate, book, token, dex, Direction::FromSpot, None)
    }

    fn restore_token(
        &self,
        gate: &mut Admission<'_>,
        book: &mut impl Book,
        token: usize,
        dex: Option<usize>,
    ) -> Result<(), DispatchError> {
        self.movement(gate, book, token, dex, Direction::ToSpot, None)?;
        if self.class_four && book.blp_tokens().contains_key(&token) {
            book.adjust_blp(gate.accounts, self.user, token, 2);
            if book
                .blp_balances(self.user, token)
                .is_none_or(|v| v[0] == 0)
            {
                book.adjust_blp(gate.accounts, self.user, token, 1);
            }
        }
        Ok(())
    }

    /// 0x2a84e60 with ecx=0. First collect surplus across DEXes,
    /// then restore all BLP tokens, then fund individual shortfalls.
    fn sweep(&self, gate: &mut Admission<'_>, book: &mut impl Book) -> Result<(), DispatchError> {
        let all = self.class_four && book.blp_tokens().contains_key(&self.token);
        let tokens = if all {
            book.blp_tokens()
                .iter()
                .filter_map(|(&key, &n)| (n != 0).then_some(key))
                .collect()
        } else {
            vec![self.token]
        };
        let ids = |book: &_| {
            Book::dexes(book)
                .iter()
                .map(|dex| dex.index)
                .collect::<Vec<_>>()
        };
        for index in ids(book) {
            let token = Self::dex(book, index)?.token;
            if tokens.contains(&token) {
                self.movement(gate, book, token, Some(index), Direction::ToSpot, None)?;
            }
        }
        if all {
            let keys = book.blp_tokens().keys().copied().collect::<Vec<_>>();
            for token in keys {
                self.restore_token(gate, book, token, None)?;
            }
        }
        for token in tokens {
            let mut prepared = false;
            for index in ids(book) {
                if Self::dex(book, index)?.token != token {
                    continue;
                }
                let risk = book.risk(gate.accounts, self.user, index)?;
                let need = risk.available(self.user)?.saturating_neg().max(0) as u64;
                if !risk.has_positions && need == 0 {
                    continue;
                }
                if all && !prepared {
                    self.prepare_token(gate, book, token, None, true)?;
                    prepared = true;
                }
                self.movement(
                    gate,
                    book,
                    token,
                    Some(index),
                    Direction::FromSpot,
                    Some(need),
                )?;
            }
            if prepared {
                self.restore_token(gate, book, token, None)?;
            }
        }
        Ok(())
    }
}

impl Admission<'_> {
    /// Resume a checked arm 7, 44, 48, 51, 59, 62, 79 or 91 call. USD class
    /// transfers settle directly on DEX 0. The callback completes
    /// a split or pending withdrawal before the restoration pass. The native
    /// wrapper returns the saved inner result even on ordinary failures.
    pub fn resume_account<'a, R, B: Book>(
        &mut self,
        call: HandlerCall<'a>,
        ctx: &HandlerContext,
        book: &mut B,
        finish: impl FnOnce(&mut Self, &mut B, HandlerArgs<'a>) -> Result<R, DispatchError>,
    ) -> Result<HandlerResult<R>, DispatchError> {
        use HandlerArgs::{
            PrepareStakeDeposit, PrepareVault, PrepareWithdraw3, UserOutcome as Outcome,
            VaultWithdrawal,
        };
        use UserOutcome::SplitWithAccountCheck;
        let user = call.original;
        let root_token = || {
            book.dexes()
                .first()
                .map(|root| root.token)
                .ok_or(DispatchError::MissingDexRoot)
        };
        let (class, token, dex, both_sides) = match (call.arm.index, &call.arguments) {
            (
                51 | 59,
                HandlerArgs::UsdClassTransfer {
                    account,
                    amount,
                    direction,
                },
            ) => {
                // 0x2c037e7 receives the selected account, which may be a child.
                // Admission has already inverted the toPerp byte at 0x2c037d4.
                // DEX zero is unwrapped at 0x2a83883 even for a zero amount.
                if book.dexes().is_empty() {
                    return Err(DispatchError::MissingDexRoot);
                }
                let direction = match direction {
                    0 => Direction::FromSpot,
                    1 => Direction::ToSpot,
                    _ => return Err(DispatchError::InvalidRows),
                };
                book.transfer(self, *account, 0, direction, *amount)?;
                return Ok(HandlerResult::Success);
            }
            (7 | 44, PrepareVault(plan)) if user == plan.user => {
                (plan.class, root_token()?, Some(0), false)
            }
            (48, PrepareWithdraw3 { class, .. }) => (*class, root_token()?, Some(0), false),
            (62 | 91, PrepareStakeDeposit { class, token, .. })
                if self.selector.deposit_token == Some(*token) =>
            {
                (*class, *token, None, false)
            }
            (79, Outcome(SplitWithAccountCheck { class, quote, .. })) => {
                (*class, *quote, None, true)
            }
            _ => return Err(DispatchError::InvalidRows),
        };
        let route = Route {
            user,
            token,
            class_four: class == 4,
            in_overrides: self.overrides.resolve(&user).is_some(),
        };
        route.sweep(self, book)?;
        route.prepare_token(self, book, token, dex, both_sides)?;
        let result = match call.arguments {
            PrepareVault(plan) => {
                self.after_vault_preparation(plan, ctx)
                    .and_then(|step| match step {
                        Step::Applied => Ok(HandlerResult::Success),
                        Step::Created(key) => Ok(HandlerResult::VaultCreated(key)),
                        Step::Withdrawal(request) => finish(self, book, VaultWithdrawal(request))
                            .map(HandlerResult::Forwarded),
                        Step::Prepare(_) => unreachable!(),
                    })
            }
            PrepareWithdraw3 { payload, .. } => {
                finish(self, book, HandlerArgs::Borrowed(payload)).map(HandlerResult::Forwarded)
            }
            PrepareStakeDeposit { amount, .. } => self
                .after_stake_preparation(user, amount, ctx)
                .map(|()| HandlerResult::Success),
            Outcome(SplitWithAccountCheck {
                outcome, amount, ..
            }) => self.with_split(user, outcome, token, amount, ctx, |gate, legs| {
                finish(gate, book, Outcome(legs)).map(HandlerResult::Forwarded)
            }),
            _ => unreachable!(),
        };
        route.restore_token(self, book, token, dex)?;
        result
    }
}

#[cfg(test)]
mod tests;
