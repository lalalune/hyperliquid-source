//! Arm 13 through 0x44859a0. Recompute the position on the post-fee
//! account. The margin test ran on an earlier copy.
use super::*;
use crate::fees::{Quotes, Scale};
use crate::vault::{change, converted, State};
use node115_quantity_source::{Position as Row, SPECIAL};

/// Logical outputs consumed from the 0x88-byte fee record at 0x4485d6e.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct Fees {
    /// +0x60 and +0x68, converted to a signed difference before settlement.
    pub debit: u64,
    pub rebate: u64,
    /// +0x70 and the optional +8/+0x10. +0x40 is absent for arm 13.
    pub trial: u64,
    pub referral: Option<(Address, u64)>,
    /// +0x78 and +0x80, summed independently over the two sides.
    pub distribution: [i64; 2],
}

impl Fees {
    fn net(self) -> Result<i64, DispatchError> {
        let signed = |value| i64::try_from(value).map_err(|_| DispatchError::VaultArithmetic);
        Ok(signed(self.debit)? - signed(self.rebate)?)
    }
}

impl From<Position> for Details {
    fn from(row: Position) -> Self {
        Self {
            accumulator: row.accumulator,
            word18: row.word18,
            word20: row.word20,
            word28: row.word28,
            word30: row.word30,
            word38: row.word38,
        }
    }
}

fn store(account: &mut Account, asset: usize, value: Position) -> Row {
    let key = asset as u64;
    let row = Row {
        key,
        tag: value.mode,
        divisor: value.divisor,
        size: value.size,
    };
    match account.positions.binary_search_by_key(&key, |p| p.key) {
        Ok(index) => std::mem::replace(&mut account.positions[index], row),
        Err(index) => {
            account.positions.insert(index, row);
            Row {
                key,
                tag: 0,
                divisor: 0,
                size: 0,
            }
        }
    }
}

impl Netting {
    // 0x4206f70 updates the absolute size in two separate saturating
    // steps, including when the sizes are equal on a fee-only write.
    fn store_position(
        &mut self,
        account: &mut Account,
        user: Address,
        asset: usize,
        position: Position,
    ) -> Result<(u64, u64), DispatchError> {
        let count = self
            .position_counts
            .entry(user)
            .or_insert_with(|| account.positions.iter().filter(|p| p.size != 0).count() as u64);
        let previous = *count;
        let old = store(account, asset, position);
        self.details.insert((user, asset), position.into());
        let (before, after) = (old.size, position.size);
        if before == 0 && after != 0 {
            *count = count.saturating_add(1);
        } else if before != 0 && after == 0 {
            *count = count.saturating_sub(1);
        }
        let total = self.absolute_sizes.entry(asset).or_default();
        *total = total.saturating_sub(before.checked_abs().ok_or(DispatchError::VaultArithmetic)?);
        *total = total.saturating_add(after.checked_abs().ok_or(DispatchError::VaultArithmetic)?);

        if let Some(group) = self.quantities.get_mut(&user) {
            if let Some(row) = group.rows.get_mut(&(asset as u64)) {
                // 0x4483500 adds the new cost before subtracting the old.
                if before != after && row.quantity != after {
                    let cost = row.settled_cost();
                    row.quantity = after;
                    group.aggregate = group
                        .aggregate
                        .saturating_add(row.settled_cost())
                        .saturating_sub(cost);
                }
                // 0x44831a0 subtracts first. A missing position enters
                // with the old divisor register cleared.
                if (old.divisor == 0 || old.divisor != position.divisor)
                    && row.divisor.get() != position.divisor
                {
                    let cost = row.settled_cost();
                    row.divisor = position
                        .divisor
                        .try_into()
                        .map_err(|_| DispatchError::VaultArithmetic)?;
                    group.aggregate = group
                        .aggregate
                        .saturating_sub(cost)
                        .saturating_add(row.settled_cost());
                }
            }
        }
        Ok((previous, *count))
    }

    // 0x4202346 selects account +0x48 or position +8 by the low mode byte.
    fn charge(
        &mut self,
        ledger: &mut Context,
        user: Address,
        asset: usize,
        net: i64,
    ) -> Result<(), DispatchError> {
        let account = ledger.accounts.entry(user).or_default();
        let mut position = self.position(account, user, asset)?;
        let balance = if position.mode as u8 == 0 {
            &mut account.base
        } else {
            &mut position.accumulator
        };
        *balance = balance.saturating_sub(net);
        self.store_position(account, user, asset, position)?;
        Ok(())
    }

    fn apply_side(
        &mut self,
        ledger: &mut Context,
        fill: &Fill,
        index: usize,
        diagnostics: &mut Vec<Diagnostic>,
    ) -> Result<(), DispatchError> {
        use DispatchError::VaultArithmetic;
        let asset = fill.asset;
        let user = fill.sides[index].user;
        let unit = price(&ledger.oracles, asset)?;
        let account = ledger.accounts.entry(user).or_default();
        let (total, required) = totals(&ledger.oracles, account)?;
        // 0x4472168 uses the saturation branch at 0x4472952, unlike
        // the checked subtraction on the preflight path.
        let floor = account
            .base
            .saturating_sub(total.saturating_sub(required).max(0));
        let mut position = self.position(account, user, asset)?;
        let before = position.size;
        let quantity = i64::try_from(fill.quantity).map_err(|_| VaultArithmetic)?;
        let mut reports = Vec::new();
        let balance = position.update(
            Change {
                price: fill.price,
                delta: if index == 0 { quantity } else { -quantity },
                balance: account.base,
                floor,
                cap: unit,
            },
            &mut reports,
        );
        diagnostics.extend(reports.into_iter().map(Diagnostic::Position));
        // 0x42043b6 only commits after the result tag check.
        let balance = balance.map_err(|_| VaultArithmetic)?;
        account.base = balance;
        let (previous, count) = self.store_position(account, user, asset, position)?;
        let difference = position.size.checked_abs().ok_or(VaultArithmetic)?
            - before.checked_abs().ok_or(VaultArithmetic)?;
        let value = i64::try_from(fill.price)
            .map_err(|_| VaultArithmetic)?
            .checked_mul(difference)
            .ok_or(VaultArithmetic)?;
        if self.dex_recipient.is_none() {
            let cell = self.absolute_notionals.entry(asset).or_default();
            *cell = cell.saturating_add(value);
        }
        if previous == 0 && count != 0 {
            self.active_users.insert(user);
        } else if previous != 0 && count == 0 {
            self.active_users.remove(&user);
        }
        Ok(())
    }

    fn scale(&self, asset: usize) -> Scale {
        if self.dex_recipient.is_none() {
            return Scale::default();
        }
        let (multiplier, mode) = match &self.fee_scales {
            None => (5., 0),
            Some(rows) => rows.get(&asset).copied().unwrap_or((1., 1)),
        };
        if mode == 3 {
            Scale::default()
        } else {
            Scale {
                multiplier,
                reduced: mode == 0,
            }
        }
    }

    pub(super) fn settle(
        &mut self,
        vaults: &mut State,
        ledger: &mut Context,
        quotes: &Quotes<'_>,
        fill: &mut Fill,
        diagnostics: &mut Vec<Diagnostic>,
    ) -> Result<(), DispatchError> {
        let mut distribution = [0i64; 2];
        let mut special = false;
        for index in 0..2 {
            let user = fill.sides[index].user;
            if SPECIAL.contains(&user) {
                special = true;
            } else {
                let fees = quotes.quote(
                    user,
                    fill.notional,
                    index == usize::from(fill.later_side),
                    self.scale(fill.asset),
                );
                self.charge(ledger, user, fill.asset, fees.net()?)?;
                for value in [fees.trial, fees.referral.map_or(0, |(_, amount)| amount)] {
                    let value = i64::try_from(value).map_err(|_| DispatchError::VaultArithmetic)?;
                    vaults.aggregate = vaults.aggregate.saturating_sub(value);
                }
                for (total, value) in distribution.iter_mut().zip(fees.distribution) {
                    *total = total.saturating_add(value);
                }
                fill.fees[index] = Some(fees);
            }
            self.apply_side(ledger, fill, index, diagnostics)?;
        }
        let [first, second] = distribution;
        let combined = first.saturating_add(second);
        if !special && combined == 0 {
            self.zero_fee_volume = self.zero_fee_volume.saturating_add(fill.notional);
        }
        // 0x4479590 computes the fee counter on the original sum, even
        // when the first part is paid separately to a DEX recipient.
        let rate = vaults.price.ok_or(DispatchError::InvalidReference(0x4e0))?;
        if let Some(recipient) = self.dex_recipient {
            let remaining = if first >= 0 && second >= 0 {
                change(ledger, recipient, first);
                second
            } else {
                combined
            };
            change(ledger, [0xfe; 20], remaining);
            vaults.fee_value = vaults.fee_value.saturating_add(converted(combined, rate));
        } else {
            if vaults.fee_routes.is_none() {
                return Err(DispatchError::InvalidReference(0x7d8));
            }
            vaults.pay_fee(ledger, combined, rate, false);
        }
        Ok(())
    }
}
