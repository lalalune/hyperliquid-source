//! Shared DEX state at the order-account boundary.
//! RE-010-node115-exchange-perp-ledgers, Linux node #115.
use crate::{orchestrator::Exchange, trading::OrderError, Address};
use action_dispatch::{
    account_preparation::{Book, DexPosition},
    accounts::AccountState,
};
use dex_registry::registry::Pdi;
use node115_assets::PerpAsset;

/// The transfer and matching views represent the same native +0x48
/// and +0x4a8 words. Only publish rows changed by a transfer. In
/// particular a denied admission must not create an account.
#[derive(Default)]
pub(crate) struct TransferBalances(Vec<(usize, i64, i64)>);

impl TransferBalances {
    pub fn read(book: &mut impl Book, accounts: &mut AccountState, user: Address) -> Self {
        let mut rows = Vec::new();
        for dex in 0..book.dexes().len() {
            if let Some((ledger, aggregate)) = book.dex_ledger(accounts, dex) {
                let cash = ledger.accounts.get(&user).map_or(0, |r| r.base);
                rows.push((dex, cash, *aggregate));
            }
        }
        Self(rows)
    }

    pub fn apply(
        self,
        ex: &mut Exchange,
        book: &mut impl Book,
        accounts: &mut AccountState,
        user: Address,
    ) -> Result<(), OrderError> {
        for (dex, old_cash, old_total) in self.0 {
            let (ledger, total) = book
                .dex_ledger(accounts, dex)
                .ok_or(OrderError::InvalidLayout)?;
            let cash = ledger.accounts.get(&user).map_or(0, |r| r.base);
            if old_cash == cash && old_total == *total {
                continue;
            }
            let house = &mut ex
                .dex_registry
                .get_mut(Pdi(dex))
                .map_err(|_| OrderError::InvalidLayout)?
                .clearinghouse;
            if old_cash != cash {
                house
                    .funding
                    .accounts
                    .entry(user)
                    .or_default()
                    .cross_balance = cash;
                house.funding.touched.insert(user);
            }
            house.fill_fee_counters.aggregate = *total;
        }
        Ok(())
    }
}

/// Publish the changed market before another maker attempt or a withdrawal
/// through 0x447c3b0. Preserve every other position in visitation order.
pub(crate) fn publish_user(
    ex: &Exchange,
    book: &mut impl Book,
    accounts: &mut AccountState,
    asset: PerpAsset,
    user: Address,
) -> Result<(), OrderError> {
    let dex = asset.pdi().0 as usize;
    let Some((ledger, aggregate)) = book.dex_ledger(accounts, dex) else {
        return Ok(());
    };
    let house = &ex
        .dex_registry
        .get(Pdi(dex))
        .map_err(|_| OrderError::InvalidLayout)?
        .clearinghouse;
    if dex != 0 {
        *aggregate = house.fill_fee_counters.aggregate;
    }
    if let Some(index) = house.exposure_user(&user) {
        ledger.reserves.insert(user, index.aggregate);
    } else {
        ledger.reserves.remove(&user);
    }
    if let Some(account) = house.funding.accounts.get(&user) {
        let target = ledger.accounts.entry(user).or_default();
        target.base = account.cross_balance;
        if let Some(position) = account.positions.get(&asset.0) {
            let terms = house
                .margin
                .terms
                .get(&(user, asset))
                .ok_or(OrderError::InvalidLayout)?;
            let updated = DexPosition {
                key: asset.0,
                tag: position.margin_mode.into(),
                divisor: terms.leverage,
                size: position.size,
            };
            match target.positions.binary_search_by_key(&asset.0, |p| p.key) {
                Ok(index) => target.positions[index] = updated,
                Err(index) => target.positions.insert(index, updated),
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod isolated_reduction;
