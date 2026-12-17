//! Perpetual order consumers before group placement. Node #115, RE-010.
//! 0x447df40 changes the same balances and positions as funding settlement.

use crate::{
    builder_fees::OrderAccounts,
    funding_settlement::FundingAccount,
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
        account: &mut FundingAccount,
        zero_leverage: &mut std::collections::BTreeSet<(Address, u64)>,
        asset: PerpAsset,
    ) -> Result<(), PerpSubmissionError> {
        const TERMS: PositionTerms = PositionTerms {
            leverage: 20,
            table_id: 50,
        };
        let old_leverage = if let Some(pos) = account.positions.get_mut(&asset.0) {
            let old = self.terms.get(&(user, asset)).ok_or(InvalidState)?.leverage;
            match pos.margin_mode {
                0 => (),
                1 if old > TERMS.leverage => return Ok(()),
                1 => {
                    account.cross_balance =
                        account.cross_balance.saturating_add(pos.isolated_balance);
                    pos.margin_mode = 0;
                    // +8 is inactive after the switch and retains its old bits.
                }
                _ => return Err(InvalidState),
            }
            Some(old)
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
            None
        };
        self.terms.insert((user, asset), TERMS);
        // 0x4201c73 writes the same +4 word tested by funding. Preserve
        // the write even if the secondary update subsequently fails.
        zero_leverage.remove(&(user, asset.0));
        if old_leverage != Some(TERMS.leverage) {
            leverage_aggregate::update(&mut self.leverage_index, &user, asset.0, TERMS.leverage)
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
        let account = self.funding.accounts.entry(user).or_default();
        if protected {
            self.funding.touched.insert(user);
            return self.margin.protected_position(
                user,
                account,
                &mut self.funding.zero_leverage,
                asset,
            );
        }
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
