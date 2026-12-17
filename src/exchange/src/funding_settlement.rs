//! Cross-user reduction and residual funding adjustment in #115 0x44770f0.
//! See RE-010-node115-exchange-funding for the native address sort.

use crate::begin_block::{Bucket, FundingBatch, FundingRow, FundingStop};
use crate::clock::ExchangeTime;
use crate::orchestrator::{Exchange, PerpDexClearinghouse};
use crate::Address;
use clearinghouse::leverage_aggregate;
use node115_funding_settlement_user::{settle, Fault, Largest, Position, Record, Timestamp};
use std::collections::{BTreeMap, BTreeSet};

#[derive(Clone, Debug, Default)]
pub struct FundingAccount {
    pub cross_balance: i64,
    /// Live entries. The selected native position tags are 0 (cross) and 1 (isolated).
    pub positions: BTreeMap<u64, Position>,
}

#[derive(Clone, Debug, Default)]
pub struct FundingLedger {
    /// The order at 0x3d73430 follows an ascending address sort.
    pub accounts: BTreeMap<Address, FundingAccount>,
    /// None selects every account (+0x140 nonzero). Otherwise the mapper
    /// visits only members of the tree at +0x110, including the empty case.
    pub active_users: Option<BTreeSet<Address>>,
    /// Address set at clearinghouse +0x128.
    pub touched: BTreeSet<Address>,
    /// Signed sum of absolute sizes per asset, rooted at +0xf0.
    pub absolute_sizes: BTreeMap<u64, i64>,
    /// Live (user, asset) keys whose position +4 leverage word is zero.
    /// Unlisted positions have unchanged nonzero leverage during settlement.
    pub zero_leverage: BTreeSet<(Address, u64)>,
    /// Secondary store at clearinghouse +0xa8, independent of live positions.
    pub leverage_users: BTreeMap<Address, leverage_aggregate::User>,
}

#[derive(Debug, Default)]
pub struct Distribution {
    /// Original 72-byte record fields, before any residual adjustment.
    pub records: Vec<Record>,
    pub total_payment: i64,
    /// Present exactly when the adjustment at 0x44776fd was called.
    pub adjustment: Option<Largest>,
    /// Observed overflows in the outer sum, adjustment and size accounting.
    pub saturations: usize,
}

/// Rust diagnostics. The adjustment happens after the per-user mutations.
/// Earlier writes survive a later fault.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DistributionFault {
    User {
        user: Address,
        cause: Fault,
    },
    AbsoluteSize {
        user: Address,
        asset: u64,
    },
    Leverage {
        user: Address,
        asset: u64,
        cause: leverage_aggregate::Fault,
    },
}

fn subtract(balance: &mut i64, amount: i64, overflows: &mut usize) {
    *overflows += usize::from(balance.checked_sub(amount).is_none());
    *balance = balance.saturating_sub(amount);
}

fn add(balance: &mut i64, amount: i64, overflows: &mut usize) {
    *overflows += usize::from(balance.checked_add(amount).is_none());
    *balance = balance.saturating_add(amount);
}

impl FundingLedger {
    /// Reduce complete per-user settlements in collection order. The
    /// per-user helper supplies both the signed total and the largest item.
    pub fn distribute(
        &mut self,
        rates: &BTreeMap<u64, f64>,
        prices: &[u64],
        time: Option<Timestamp>,
    ) -> Result<Distribution, DistributionFault> {
        let mut batch = Distribution::default();
        let mut selected: Option<Largest> = None;
        for (&user, account) in &mut self.accounts {
            if self
                .active_users
                .as_ref()
                .is_some_and(|users| !users.contains(&user))
            {
                continue;
            }
            let result = settle(
                &mut account.positions,
                rates,
                prices,
                &mut account.cross_balance,
                user,
                time,
            )
            .map_err(|cause| DistributionFault::User { user, cause })?;
            add(
                &mut batch.total_payment,
                result.total_payment,
                &mut batch.saturations,
            );
            // The paired scan at 0x4477326 and its odd tail at 0x44773c6
            // retain the earlier user on an unsigned tie.
            if let Some(candidate) = result.largest {
                if selected
                    .as_ref()
                    .is_none_or(|best| candidate.absolute_notional > best.absolute_notional)
                {
                    selected = Some(candidate);
                }
            }
            batch.records.extend(result.records);
        }

        if batch.total_payment == 0 {
            return Ok(batch);
        }
        if let Some(largest) = selected {
            let user = largest.user;
            let account = self.accounts.get_mut(&user).unwrap();
            let asset = largest.asset;
            self.touched.insert(user);
            // The candidate was emitted for this live position in this call.
            // Neither the scan nor settle removes keys.
            let pos = account.positions.get_mut(&asset).unwrap();
            let balance = if pos.margin_mode == 1 {
                &mut pos.isolated_balance
            } else {
                &mut account.cross_balance
            };
            subtract(balance, batch.total_payment, &mut batch.saturations);
            // 0x4206f70 runs even for equal, nonzero before/after sizes.
            // Separate saturating writes can change the result at the limits.
            let total = self.absolute_sizes.entry(asset).or_default();
            let size = pos
                .size
                .checked_abs()
                .ok_or(DistributionFault::AbsoluteSize { user, asset })?;
            subtract(total, size, &mut batch.saturations);
            add(total, size, &mut batch.saturations);
            // Funding leaves the position leverage unchanged. Only a zero
            // previous word reaches 0x4204018 after the size writes.
            if self.zero_leverage.contains(&(user, asset)) {
                leverage_aggregate::update(&mut self.leverage_users, &user, asset, 0)
                    .map_err(|cause| DistributionFault::Leverage { user, asset, cause })?;
            }
            batch.adjustment = Some(largest);
        }
        Ok(batch)
    }
}

impl PerpDexClearinghouse {
    /// The oracle is read as an unsigned word. A signed price outside
    /// the supported range is rejected by the per-user helper when used.
    pub fn distribute_funding(
        &mut self,
        rates: &BTreeMap<u64, f64>,
        time: Option<Timestamp>,
    ) -> Result<Distribution, DistributionFault> {
        let prices: Vec<u64> = self.oracle_prices.iter().map(|&word| word as u64).collect();
        self.funding.distribute(rates, &prices, time)
    }
}

impl Exchange {
    /// Normal existing-position path with a nonzero timestamp. The returned
    /// distributions correspond to the paired DEX rows in registry order.
    pub fn begin_block_and_settle(
        &mut self,
        height: u64,
        now: ExchangeTime,
        bucket: &mut Bucket,
        rows: &[FundingRow<'_>],
    ) -> Result<Option<(FundingBatch, Vec<Distribution>)>, FundingStop<DistributionFault>> {
        let [date, seconds, nanos] = now.words();
        let time = Timestamp {
            date_word: date.try_into().unwrap(),
            seconds,
            nanos,
        };
        let mut distributions = Vec::new();
        let result = self.begin_block_with_funding(
            height,
            now.unix_millis(),
            bucket,
            rows,
            |_, ch, rates| {
                distributions.push(ch.distribute_funding(rates, Some(time))?);
                Ok(())
            },
        )?;
        Ok(result.map(|batch| (batch, distributions)))
    }
}
