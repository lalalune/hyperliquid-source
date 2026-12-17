//! Perpetual order consumers before group placement. Node #115, RE-010.
//! 0x447df40 changes the same balances and positions as funding settlement.

use crate::{
    builder_fees::OrderAccounts,
    funding_settlement::{FundingAccount, FundingLedger},
    orchestrator::{Exchange, PerpDexClearinghouse},
    trading::{OrderContext, OrderError, PerpOrder},
    Address,
};
use action_dispatch::{accounts::AccountState, order_batch::Batch};
use clearinghouse::{
    leverage_aggregate,
    margin_user_state::{
        available_margin_cross, available_margin_isolated, MarginRequirement, MarginTableStore,
        PositionMarginInput,
    },
};
use dex_registry::registry::Pdi;
use node115_assets::PerpAsset;
use node115_funding_settlement_user::Position;
use std::collections::BTreeMap;
use vaults::{
    amount::{base_entry_amount, ConversionMode, ConversionRow},
    deposit::PROTECTED_VAULT_SET_B,
};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PositionTerms {
    pub leverage: u32,
    pub table_id: u32,
}

#[derive(Clone, Debug, Default)]
pub struct MarginState {
    /// Current IDs at market +0x18, indexed within this DEX.
    pub table_ids: Vec<u32>,
    /// Decoded tiers at clearinghouse +0x30. Each table is in ascending lower-bound order.
    pub trade_tiers: BTreeMap<u32, Vec<crate::perp_trade_limits::TradeTier>>,
    /// Clearinghouse +0x509, applied to cross positions for an isolated trade.
    pub max_cross_leverage: u8,
    /// Position +4 and +0x38. Keys use the same global asset IDs as funding.
    pub terms: BTreeMap<(Address, PerpAsset), PositionTerms>,
    /// Clearinghouse +0xa8, maintained on position creation or leverage change.
    pub leverage_index: BTreeMap<Address, leverage_aggregate::User>,
}

#[derive(Debug, PartialEq, Eq)]
pub enum PerpSubmissionError {
    Preparation(OrderError),
    /// The consumer returns one market name for the entire rejected batch.
    MarginChange {
        market: String,
    },
    /// Missing snapshot data or an excluded arithmetic fault.
    InvalidState,
}

impl PerpSubmissionError {
    pub fn status(&self) -> Option<u16> {
        match self {
            Self::Preparation(error) => error.status(),
            Self::MarginChange { .. } => Some(0x52),
            Self::InvalidState => None,
        }
    }
}

use PerpSubmissionError::InvalidState;

impl MarginState {
    // 0x3beb700, mode 1. Isolated positions do not consume cross margin.
    fn available(
        &self,
        user: Address,
        account: &FundingAccount,
        asset: PerpAsset,
        pos: &Position,
        terms: PositionTerms,
        prices: &[i64],
    ) -> Result<i64, PerpSubmissionError> {
        if pos.margin_mode == 1 {
            let input = PositionMarginInput {
                is_isolated: true,
                leverage: terms.leverage,
                raw_usd: pos.isolated_balance,
                szi: pos.size,
                margin_table_id: terms.table_id,
            };
            return available_margin_isolated(
                asset.0 as usize,
                Some(&input),
                prices,
                MarginRequirement::Initial,
                0,
                &MarginTableStore::new(),
            )
            .map(|(amount, _)| amount)
            .map_err(|_| InvalidState);
        }
        let mut value = account.cross_balance;
        let mut required = 0_u64;
        for (&key, position) in &account.positions {
            match position.margin_mode {
                1 => continue,
                0 => (),
                _ => return Err(InvalidState),
            }
            let market = PerpAsset(key);
            let terms = self.terms.get(&(user, market)).ok_or(InvalidState)?;
            let price = *prices
                .get(market.local_index() as usize)
                .ok_or(InvalidState)?;
            let amount = base_entry_amount(
                ConversionRow {
                    tag: 0,
                    divisor: terms.leverage.into(),
                    offset: 0,
                    multiplier: position.size,
                    precision: 0,
                },
                price as u64,
                ConversionMode::DirectDivisor,
                0,
                |_, _, _| unreachable!(),
            )
            .map_err(|_| InvalidState)?;
            // The target saturates after each position in key order.
            value = value.saturating_add(amount.first);
            required = required.saturating_add(amount.second);
        }
        available_margin_cross(value, required.try_into().map_err(|_| InvalidState)?)
            .map(|(amount, _)| amount)
            .map_err(|_| InvalidState)
    }

    // 0x42019b0. The default position from 0x420adb0 always starts
    // with leverage <= 20 and zero balance, so its final terms are fixed.
    fn protected_position(
        &mut self,
        user: Address,
        ledger: &mut FundingLedger,
        asset: PerpAsset,
    ) -> Result<(), PerpSubmissionError> {
        const TERMS: PositionTerms = PositionTerms {
            leverage: 20,
            table_id: 50,
        };
        let account = ledger.accounts.entry(user).or_default();
        let (old_leverage, size, keep_isolated) =
            if let Some(pos) = account.positions.get_mut(&asset.0) {
                let old = self.terms.get(&(user, asset)).ok_or(InvalidState)?.leverage;
                match pos.margin_mode {
                    0 => (),
                    1 if old > TERMS.leverage => (),
                    1 => {
                        account.cross_balance =
                            account.cross_balance.saturating_add(pos.isolated_balance);
                        pos.margin_mode = 0;
                        // +8 is inactive after the switch and retains its old bits.
                    }
                    _ => return Err(InvalidState),
                }
                (Some(old), pos.size, pos.margin_mode == 1)
            } else {
                account.positions.insert(
                    asset.0,
                    Position {
                        margin_mode: 0,
                        isolated_balance: 0,
                        size: 0,
                        funding_accumulators: [0; 3],
                    },
                );
                (None, 0, false)
            };
        if !keep_isolated {
            // The +4 write survives a later size or secondary failure.
            self.terms.insert((user, asset), TERMS);
            ledger.zero_leverage.remove(&(user, asset.0));
        }
        // Even the isolated skip at 0x4201c36 joins 0x4201c95. Equal
        // sizes suppress the size notification, but the two writes at
        // 0x4207010 and 0x420702e can still saturate independently.
        let total = ledger.absolute_sizes.entry(asset.0).or_default();
        let magnitude = size.checked_abs().ok_or(InvalidState)?;
        *total = total.saturating_sub(magnitude).saturating_add(magnitude);
        if !keep_isolated && old_leverage != Some(TERMS.leverage) {
            // 0x4201cd1 and the funding residual at 0x4204018 notify
            // the same +0xa8 store. Select a complete user as settlement
            // does, even when only the funding snapshot supplied it.
            let index = if self.leverage_index.contains_key(&user) {
                &mut self.leverage_index
            } else {
                &mut ledger.leverage_users
            };
            leverage_aggregate::update(index, &user, asset.0, TERMS.leverage)
                .map_err(|_| InvalidState)?;
        }
        Ok(())
    }
}

impl PerpDexClearinghouse {
    fn accept_table(
        &mut self,
        user: Address,
        asset: PerpAsset,
        protected: bool,
    ) -> Result<(), PerpSubmissionError> {
        let local = asset.local_index() as usize;
        let market = self.perp_meta.universe.get(local).ok_or(InvalidState)?;
        if protected {
            self.funding.touched.insert(user);
            return self
                .margin
                .protected_position(user, &mut self.funding, asset);
        }
        let account = self.funding.accounts.entry(user).or_default();
        let Some(pos) = account.positions.get(&asset.0) else {
            return Ok(());
        };
        let table_id = *self.margin.table_ids.get(local).ok_or(InvalidState)?;
        let key = (user, asset);
        let terms = *self.margin.terms.get(&key).ok_or(InvalidState)?;
        if terms.table_id == table_id {
            return Ok(());
        }
        if self
            .margin
            .available(user, account, asset, pos, terms, &self.oracle_prices)?
            < 0
        {
            return Err(PerpSubmissionError::MarginChange {
                market: market.name.clone(),
            });
        }
        self.funding.touched.insert(user);
        self.margin
            .terms
            .insert(key, PositionTerms { table_id, ..terms });
        Ok(())
    }
}

impl Exchange {
    /// 0x2c2916b and its two timed variants run in order. A later
    /// rejection preserves earlier writes, even across DEX boundaries.
    pub fn accept_perp_margin_tables(
        &mut self,
        user: Address,
        rows: &[PerpOrder],
    ) -> Result<(), PerpSubmissionError> {
        let protected = PROTECTED_VAULT_SET_B.contains(&user);
        for row in rows {
            let dex = self
                .dex_registry
                .get_mut(Pdi(row.asset.pdi().0 as usize))
                .map_err(|_| InvalidState)?;
            if protected || !row.reduce_only {
                dex.clearinghouse.accept_table(user, row.asset, protected)?;
            }
        }
        Ok(())
    }

    /// Consume a dispatcher-checked batch through the handoff to group
    /// placement. All row, builder and priority checks precede account writes.
    pub fn admit_perp_orders(
        &mut self,
        batch: &Batch,
        context: &OrderContext,
        accounts: &OrderAccounts<'_>,
        state: &AccountState,
    ) -> Result<Vec<PerpOrder>, PerpSubmissionError> {
        let rows = self
            .validate_perp_orders(batch, context, accounts, state)
            .map_err(PerpSubmissionError::Preparation)?;
        self.accept_perp_margin_tables(context.user, &rows)?;
        Ok(rows)
    }
}
