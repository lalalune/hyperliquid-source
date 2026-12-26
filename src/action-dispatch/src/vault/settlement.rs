//! Vault distribution and withdrawal admission in the original caller's name.
use super::*;
use l1_shared::decimal_scaler::{decimal_from_f64, scale_decimal_to_u64, ScalerMode};
use vaults::{
    distribute::{distribute_vault, VaultDistributeOutcome, VaultFollowerDistributeState},
    withdraw::{
        evaluate_withdraw_gate, GateDateTime, WithdrawDepositor, WithdrawGateOutcome,
        WithdrawGateRequest,
    },
};

fn unlock(bytes: &[u8; 12], lockup: u32) -> Result<GateDateTime, DispatchError> {
    let date = load(bytes, 0, 4)? as u32;
    let y = (date as i32 >> 13) - 1;
    let days = y * 365 + y.div_euclid(4) - y.div_euclid(100)
        + y.div_euclid(400)
        + ((date >> 4) & 511) as i32;
    let seconds = load(bytes, 4, 4)? as u32;
    let nanos = load(bytes, 8, 4)? as u32;
    if date == 0
        || node115_daycount_date::node115_date_from_ce_days(days) != date
        || seconds >= 86400
        || nanos >= 1_000_000_000
    {
        return Err(InvalidReference(0x24));
    }
    let seconds = u64::from(seconds) + u64::from(lockup);
    let (date_days, seconds, nanos) = (
        days + (seconds / 86400) as i32,
        (seconds % 86400) as u32,
        nanos,
    )
        .min((95_745_399, 86_399, 999_999_999));
    Ok(GateDateTime {
        date_days,
        seconds,
        nanos,
    })
}

impl State {
    pub(super) fn withdraw(
        &self,
        ledger: &Context,
        user: Address,
        key: Address,
        amount: u64,
        ctx: &HandlerContext,
    ) -> Result<Withdrawal, DispatchError> {
        let row = &self.rows[&key];
        let equity = self.total(ledger, row);
        if equity <= 0 {
            return Err(Rejected(0xa));
        }
        let entry = row.entries.get(&user).ok_or(Rejected(0xb))?;
        let now = ctx.now.ok_or(MissingTime)?;
        let (date_days, seconds, nanos) = now.parts();
        let request_time = GateDateTime {
            date_days,
            seconds,
            nanos,
        };
        let unlock_time = if row.mode == 1 {
            request_time
        } else {
            unlock(&entry.timestamp_aux, row.lockup_seconds)?
        };
        if request_time < unlock_time {
            return Err(Rejected(0xc));
        }
        let available =
            vaults::lifecycle::max_withdrawable_for_user(equity, entry.weight, user == row.leader)
                .min(self.base(ledger, row.address).max(0) as u64);
        // 0x60dc48 / 0x60dc5c, also entries six and seven of set B.
        let minimum = match ctx.mode_b9a {
            mode @ (2 | 3) if key == vaults::deposit::PROTECTED_VAULT_SET_B[mode as usize + 4] => {
                self.minimum
            }
            _ => None,
        };
        let min_remaining_vault = if let Some((base, rate)) = minimum {
            if base < 0 {
                return Err(VaultArithmetic);
            }
            vaults::finite_clamp_i64(base as f64 * (1.0 - rate))
        } else {
            0
        };
        let locked_amount = if row.mode == 1 {
            0
        } else {
            quantity(ledger, row.address)
                .map_err(Quantity)?
                .min(i64::MAX as u64) as i64
        };
        let req = WithdrawGateRequest {
            vault_tag: row.mode.into(),
            vault_leader_key: row.address,
            self_leader_key: row.leader,
            depositor: user,
            child_vaults: row.children.iter().copied().collect(),
            request_time,
            mode: u64::from(amount != 0),
            requested_amount: amount,
            available_amount: available,
            enforce_min_remaining: minimum.is_some(),
            min_remaining_vault,
            locked_amount,
            kind_flag: row.always_close_on_withdraw,
        };
        let entries = BTreeMap::from([(
            user,
            WithdrawDepositor {
                share_fraction: entry.weight,
                unlock_time,
            },
        )]);
        match evaluate_withdraw_gate(&req, &entries, |addr| self.equity(ledger, addr)) {
            WithdrawGateOutcome::Rejected { code } => Err(Rejected(code)),
            WithdrawGateOutcome::Admitted {
                kind,
                taken,
                ratio,
                shown_ratio,
                ..
            } => Ok(Withdrawal {
                user,
                now,
                key,
                taken,
                ratio_bits: ratio.to_bits(),
                close_ratio_bits: if kind == 1 {
                    shown_ratio.map(f64::to_bits)
                } else {
                    None
                },
            }),
            _ => Err(VaultArithmetic),
        }
    }

    // 0x44ac610. Reserve 100 USD divided by the leader weight, rounded
    // via the six-digit decimal scaler. Limit by the signed DEX 0 base.
    fn max_distribution(
        &self,
        ledger: &Context,
        row: &Vault,
        equity: i64,
    ) -> Result<u64, DispatchError> {
        let Some(leader) = row.entries.get(&row.leader) else {
            return Ok(0);
        };
        let Some(minimum) = vaults::checked_ratio(100.0, leader.weight) else {
            return Ok(0);
        };
        let Ok(value) = decimal_from_f64(minimum)
            .and_then(|v| scale_decimal_to_u64(v, ScalerMode::RoundHalfEven, 6))
        else {
            return Ok(0);
        };
        let reserve = i64::try_from(value.value).map_err(|_| VaultArithmetic)?;
        Ok(equity
            .saturating_sub(reserve)
            .min(self.base(ledger, row.address))
            .max(0) as u64)
    }
}

fn accumulate(deltas: &mut BTreeMap<Address, i64>, key: Address, amount: i64) {
    let slot = deltas.entry(key).or_default();
    *slot = slot.saturating_add(amount);
}

impl Admission<'_> {
    pub(crate) fn distribute_vault<R>(
        &mut self,
        action: &ActionView<'_>,
        user: Address,
    ) -> Result<HandlerResult<R>, DispatchError> {
        let key = address(action, 0x10)?;
        let amount = load(action.bytes, 8, 8)?;
        if amount >= LIMIT {
            return Err(Overflow(amount));
        }
        let tracker = &mut self.accounts.vaults;
        let row = tracker.rows.get(&key).ok_or(UnknownVault(key))?;
        if row.closed {
            return Err(Rejected(8));
        }
        if row.leader != user {
            return Err(Rejected(0x11));
        }
        if self.state.dexes.is_empty() {
            return Err(MissingDexRoot);
        }
        let ledger = self.accounts.weight_ledger.as_mut().ok_or(MissingDexRoot)?;
        if amount != 0 && quantity(ledger, key).map_err(Quantity)? < amount {
            return Err(Rejected(0x12));
        }
        let equity = tracker.total(ledger, row);
        let maximum = if amount >= vaults::distribute::VAULT_DISTRIBUTE_MIN_USD {
            tracker.max_distribution(ledger, row, equity)?
        } else {
            0
        };
        let available = quantity(ledger, row.address).map_err(Quantity)?;
        let mut followers = Vec::with_capacity(row.entries.len());
        for (&user, entry) in &row.entries {
            followers.push(VaultFollowerDistributeState {
                user,
                weight_fraction: entry.weight,
                vault_entry_usd: i64::try_from(entry.deposited_u64).map_err(|_| VaultArithmetic)?,
                net_deposit: entry.net_i64,
            })
        }
        let (paid, residual, payouts) = match distribute_vault(
            (amount != 0).then_some(amount),
            equity,
            maximum,
            available,
            row.commission,
            &mut followers,
        ) {
            VaultDistributeOutcome::Rejected { tag } => return Err(Rejected(tag)),
            VaultDistributeOutcome::Ok {
                distributed_usd,
                leader_residual,
                payouts,
                ..
            } => (
                i64::try_from(distributed_usd).map_err(|_| VaultArithmetic)?,
                leader_residual,
                payouts,
            ),
        };
        let price = tracker.price.ok_or(InvalidReference(0x4e0))?;
        if residual < 0 {
            quantity(ledger, user).map_err(Quantity)?;
        }
        change(ledger, row.address, -paid);
        tracker.aggregate = tracker.aggregate.saturating_sub(paid);
        // 0x44a9f34 sets the flag before follower and residual credits.
        let closed = tracker.total(ledger, row) == 0;
        let row = tracker.rows.get_mut(&key).unwrap();
        row.closed = closed;
        let mut deltas = BTreeMap::from([(row.address, -paid)]);
        for (f, payout) in followers.into_iter().zip(payouts) {
            let slot = row.entries.get_mut(&f.user).unwrap();
            slot.net_i64 = f.net_deposit;
            slot.deposited_u64 = f.vault_entry_usd.max(0) as u64;
            for (to, credit, delta) in [
                (
                    payout.user,
                    payout.transfer_to_user,
                    payout.user_ledger_change,
                ),
                (row.leader, payout.commission_usd, payout.commission_usd),
            ] {
                change(ledger, to, credit);
                tracker.aggregate = tracker.aggregate.saturating_add(credit);
                accumulate(&mut deltas, to, delta);
            }
        }
        // The arithmetic helper reports usd - sum. 0x44aa8e0 returns
        // under-allocation to +0x8c. Only the opposite sign debits +0xa0.
        if residual > 0 {
            change(ledger, row.address, residual);
            tracker.aggregate = tracker.aggregate.saturating_add(residual);
            accumulate(&mut deltas, row.address, residual);
        } else if residual < 0
            && quantity(ledger, user).map_err(Quantity)? >= residual.unsigned_abs()
        {
            change(ledger, user, residual);
            tracker.aggregate = tracker.aggregate.saturating_add(residual);
            accumulate(&mut deltas, user, residual);
            // 0x44aaa8e looks the leader up again after the debit. Apply
            // the shortfall to the already updated net, preserving the basis.
            let leader = row.entries.get_mut(&user).unwrap();
            leader.net_i64 = leader.net_i64.saturating_add(residual);
        }
        for (addr, amount) in deltas {
            let value = converted(amount, price);
            record(self.state, addr, if addr == key { value } else { 0 }, value);
        }
        Ok(HandlerResult::Success)
    }
}
