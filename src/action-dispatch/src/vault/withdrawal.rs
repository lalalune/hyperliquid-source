//! Arm 44 after 0x44ab4a0. The gate fixes the ratios, cancellations may
//! change the reserve, and inserts may change positions before settlement.
use super::*;
use node115_mid_market_plan::{plan, Family, Market as TickMarket, Time};
use node115_quantity_source::SPECIAL;
use vaults::split::{execute_vault_split, SplitEntry, SplitOutcome, SplitRequest, SplitState};

pub use node115_mid_market_plan::Plan as CloseOrder;

/// One 40-byte projection from 0x233c1b0. The book supplies rows in
/// market and user-index visitation order before the stable sort.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RestingOrder {
    pub price: u64,
    pub asset: u64,
    pub size: u64,
    pub id: u64,
    pub sell: bool,
}

/// Live order-book effects of a withdrawal. The host applies order
/// changes before returning, including any changes to DEX 0 and equity.
pub trait WithdrawalBook {
    fn orders(&self, user: Address) -> Vec<RestingOrder>;
    /// 0x23cdb30. The caller rechecks the reserve only on return byte 2.
    fn cancel(
        &mut self,
        user: Address,
        order: RestingOrder,
        reason: u8,
        ledger: &mut Context,
    ) -> u8;
    /// 0x2419810 after the cancellation loop.
    fn finish_cancellations(&mut self, ledger: &mut Context);
    /// Best pair from the live book and the size-decimal table for this DEX.
    fn market(&self, asset: u64) -> ((u64, u64), &[u8]);
    /// 0x23ebea0 and its post-processing. A failed insert does not
    /// replace the withdrawal's own result.
    fn insert(
        &mut self,
        order: CloseOrder,
        ledger: &mut Context,
        equity: &mut BTreeMap<Address, Equity>,
    );
}

impl Withdrawal {
    pub fn key(&self) -> Address {
        self.key
    }
    pub fn taken(&self) -> i64 {
        self.taken
    }
    pub fn ratio(&self) -> f64 {
        f64::from_bits(self.ratio_bits)
    }
    pub fn close_ratio(&self) -> Option<f64> {
        self.close_ratio_bits.map(f64::from_bits)
    }

    // The first probe at 0x2c40887 uses the requested key. Later
    // 0x44af82b and 0x44afb76 use the stored address.
    pub(super) fn shortfall(&self, ledger: &Context) -> Result<u64, DispatchError> {
        let free = quantity(ledger, self.key).map_err(Quantity)?;
        Ok((self.taken.max(0) as u64).saturating_sub(free))
    }

    fn cancel(&self, ledger: &mut Context, book: &mut impl WithdrawalBook, shortfall: u64) {
        let mut orders = book.orders(self.key);
        let positions = ledger.accounts.get(&self.key);
        // 0x26c9440 for 2..=20 and 0x4f9e290 for longer lists.
        // A failed product is the None branch of the ordering.
        orders.sort_by_key(|order| {
            let size = positions
                .and_then(|a| a.positions.iter().find(|p| p.key == order.asset))
                .map_or(0, |p| p.size);
            let reduces = (size > 0) == order.sell && order.size <= size.unsigned_abs();
            let notional = order
                .price
                .checked_mul(order.size)
                .filter(|&product| product < i64::MAX as u64);
            (reduces, notional)
        });
        let reserve = |ctx: &Context| {
            if SPECIAL.contains(&self.key) {
                0
            } else {
                ctx.reserves.get(&self.key).copied().unwrap_or(0)
            }
        };
        let before = reserve(ledger);
        for order in orders {
            if book.cancel(self.key, order, 7, ledger) == 2
                && before.saturating_sub(reserve(ledger)) >= shortfall
            {
                break;
            }
        }
        book.finish_cancellations(ledger);
    }

    fn close(
        &self,
        ratio: f64,
        ledger: &mut Context,
        equity: &mut BTreeMap<Address, Equity>,
        state: &TradingState,
        book: &mut impl WithdrawalBook,
    ) -> Result<(), DispatchError> {
        // 0x4478685 excludes both endpoints. The snapshot at 0x2c40dcb
        // precedes the first insert, including on the multi-position path.
        if !(ratio > 0.0 && ratio < 1.0) {
            return Ok(());
        }
        let Some(account) = ledger.accounts.get(&self.key) else {
            return Ok(());
        };
        let positions: Vec<_> = account
            .positions
            .iter()
            .filter_map(|position| {
                let units = vaults::finite_clamp_i64(position.size as f64 * ratio);
                (units != 0).then_some((position.key, (units > 0) as u8, units.unsigned_abs()))
            })
            .collect();
        let oracles = ledger.oracles.clone();
        let (days, seconds, nanos) = self.now.parts();
        let date = node115_daycount_date::node115_date_from_ce_days(days);
        let time = Time {
            year: (date as i32) >> 13,
            ordinal: ((date >> 4) & 511) as u16,
            seconds,
            nanos,
        };
        for (asset, side, size) in positions {
            let local = (asset % 10_000) as usize;
            let oracle = *oracles.get(local).ok_or(InvalidReference(0x148))?;
            // 0x2c40ed8 uses unsigned MUL. Overflow or an out-of-range
            // product goes to the same builder as a sufficiently large one.
            if size
                .checked_mul(oracle as u64)
                .is_some_and(|n| n < 10_000_000)
            {
                continue;
            }
            let dex = asset / 10_000;
            if state
                .dexes
                .get(dex as usize)
                .is_none_or(|d| local >= d.market_count)
            {
                return Err(InvalidReference(0x3ac0));
            }
            let (pair, decimals) = book.market(asset);
            let market = TickMarket {
                count: state.dexes.len() as u64,
                selected_dex: dex,
                decimals,
            };
            if let Some(order) = plan(
                asset,
                market,
                pair,
                side,
                size,
                self.key,
                Family::Narrow,
                time,
            )
            .map_err(|_| InvalidReference(0x1d))?
            {
                book.insert(order, ledger, equity);
            }
        }
        Ok(())
    }
}

impl Admission<'_> {
    /// Resume arm 44 with the order book for the same exchange. The
    /// clock, limit windows and admission gate have already run.
    pub fn finish_vault_withdrawal(
        &mut self,
        pending: Withdrawal,
        book: &mut impl WithdrawalBook,
    ) -> Result<(), DispatchError> {
        let ledger = self.accounts.weight_ledger.as_mut().ok_or(MissingDexRoot)?;
        let vaults = &mut self.accounts.vaults;
        let shortfall = pending.shortfall(ledger)?;
        if shortfall != 0 {
            pending.cancel(ledger, book, shortfall);
        }
        if let Some(ratio) = pending.close_ratio() {
            pending.close(ratio, ledger, &mut vaults.equity_inputs, self.state, book)?;
        }
        vaults.settle(self.state, ledger, pending)
    }
}

impl State {
    pub(super) fn settle(
        &mut self,
        state: &mut TradingState,
        ledger: &mut Context,
        pending: Withdrawal,
    ) -> Result<(), DispatchError> {
        let key = pending.key;
        let row = self.rows.get(&key).ok_or(UnknownVault(key))?;
        let liquid = quantity(ledger, row.address).map_err(Quantity)? as i64;
        let req = SplitRequest {
            vault_tag: row.mode.into(),
            vault: row.address,
            leader: row.leader,
            depositor: pending.user,
            child_vaults: row.children.iter().copied().collect(),
            ratio: pending.ratio(),
            commission_rate: row.commission,
            limit: pending.taken,
            first_balance: liquid,
            // No DEX mutation occurs between the two probes.
            second_balance: liquid,
        };
        let mut split = SplitState {
            counter: self.aggregate,
            entries: row
                .entries
                .iter()
                .map(|(&address, entry)| {
                    (
                        address,
                        SplitEntry {
                            share_fraction: entry.weight,
                            basis_units: entry.deposited_u64 as i64,
                            net_slot: entry.net_i64,
                        },
                    )
                })
                .collect(),
        };
        let mut movement = MoveState {
            global_balance: self.aggregate,
            entries: row.entries.clone(),
        };
        let mut invalid = false;
        let out = execute_vault_split(
            &req,
            &mut split,
            |address| self.equity(ledger, address),
            |_, depositor, delta, total| {
                invalid = total.checked_add(delta).is_none();
                rebalance(&mut movement, depositor, delta, total, pack(pending.now));
            },
        );
        let receipt = match out {
            // 0x2c4114c skips the event and returns ordinary success.
            SplitOutcome::None | SplitOutcome::InsufficientLiquidBalance => return Ok(()),
            SplitOutcome::Settled(receipt) if !invalid => receipt,
            _ => return Err(VaultArithmetic),
        };
        let price = self.price.ok_or(InvalidReference(0x4e0))?;
        let updated = &split.entries[&pending.user];
        let entry = movement
            .entries
            .get_mut(&pending.user)
            .ok_or(VaultArithmetic)?;
        entry.deposited_u64 = updated.basis_units as u64;
        entry.net_i64 = updated.net_slot;
        self.rows.get_mut(&key).unwrap().entries = movement.entries;
        self.aggregate = split.counter;
        change(ledger, receipt.vault, -receipt.debit_spend);
        if let Some(leader) = receipt.leader_recipient {
            change(ledger, leader, receipt.leader_payout_raw);
        }
        change(ledger, pending.user, receipt.depositor_keep_raw.max(0));
        // 0x44b00bd writes the signed keep, read back at 0x2c41168.
        let value = converted(receipt.depositor_keep_raw, price);
        record(state, key, -value, -value);
        record(state, pending.user, 0, value);
        Ok(())
    }
}
