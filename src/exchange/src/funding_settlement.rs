//! Cross-user reduction and residual funding adjustment in #115 0x44770f0.
//! See RE-010-node115-exchange-funding for the native address sort.

use crate::begin_block::{Bucket, FundingBatch, FundingRow, FundingStop};
use crate::clock::ExchangeTime;
use crate::margin_acceptance::MarginState;
use crate::orchestrator::{Exchange, PerpDexClearinghouse};
use crate::Address;
use clearinghouse::leverage_aggregate;
use node115_funding_settlement_user::{
    settle, settle_compact, Fault, Largest, Position, Record, Settlement, Timestamp,
};
use std::collections::{BTreeMap, BTreeSet, VecDeque};

pub type FundingAccount = Account<BTreeMap<u64, Position>>;
pub type FundingLedger = Ledger<BTreeMap<u64, Position>>;

/// Compact accounts carry unique assets in ascending logical order, including
/// when the physical storage wraps. Settlement never sorts or promotes them.
pub type CompactFundingAccount = Account<VecDeque<(u64, Position)>>;
pub type CompactFundingLedger = Ledger<VecDeque<(u64, Position)>>;

#[derive(Clone, Debug, Default)]
pub struct Account<P> {
    pub cross_balance: i64,
    /// Live entries. The selected native position tags are 0 (cross) and 1 (isolated).
    pub positions: P,
}

#[derive(Clone, Debug, Default)]
pub struct Ledger<P> {
    /// The order at 0x3d73430 follows an ascending address sort.
    pub accounts: BTreeMap<Address, Account<P>>,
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
        self.distribute_with_margin(rates, prices, time, None)
    }

    fn distribute_with_margin(
        &mut self,
        rates: &BTreeMap<u64, f64>,
        prices: &[u64],
        time: Option<Timestamp>,
        margin: Option<&mut MarginState>,
    ) -> Result<Distribution, DistributionFault> {
        self.reduce(
            margin,
            |user, account| {
                settle(
                    &mut account.positions,
                    rates,
                    prices,
                    &mut account.cross_balance,
                    user,
                    time,
                )
            },
            |positions, asset| positions.get_mut(&asset),
        )
    }
}

impl CompactFundingLedger {
    /// Apply the serial user pass and residual to the same compact stores.
    pub fn distribute(
        &mut self,
        rates: &BTreeMap<u64, f64>,
        prices: &[u64],
        time: Option<Timestamp>,
    ) -> Result<Distribution, DistributionFault> {
        self.reduce(
            None,
            |user, account| {
                settle_compact(
                    &mut account.positions,
                    rates,
                    prices,
                    &mut account.cross_balance,
                    user,
                    time,
                )
            },
            compact_position,
        )
    }
}

/// Per-account representation at entry to 0x4205370. Compact keys must be
/// strictly increasing in logical order.
#[derive(Clone, Debug)]
pub enum FundingPositions {
    Compact(VecDeque<(u64, Position)>),
    Tree(BTreeMap<u64, Position>),
}

impl Default for FundingPositions {
    fn default() -> Self {
        Self::Compact(VecDeque::new())
    }
}

pub type MixedFundingLedger = Ledger<FundingPositions>;

impl FundingPositions {
    fn compact_small_tree(&mut self) {
        // 0x3cd25ef tests the entire map length before looking up the
        // key on both insertion and residual lookup.
        if let Self::Tree(rows) = self {
            if rows.len() < 32 {
                *self = Self::Compact(std::mem::take(rows).into_iter().collect());
            }
        }
    }

    /// Insert or replace a live position (0x3cd9410). This projects the
    /// position map only. Leverage and size accounting belong to the caller.
    pub fn insert(&mut self, asset: u64, position: Position) -> Option<Position> {
        self.compact_small_tree();
        match self {
            Self::Tree(rows) => rows.insert(asset, position),
            Self::Compact(rows) => match rows.binary_search_by_key(&asset, |row| row.0) {
                Ok(i) => Some(std::mem::replace(&mut rows[i].1, position)),
                Err(i) if rows.len() < 64 => {
                    rows.insert(i, (asset, position));
                    None
                }
                // 0x3cd2726 skips promotion on an occupied key even at 64.
                Err(_) => {
                    let mut tree: BTreeMap<_, _> = std::mem::take(rows).into_iter().collect();
                    let old = tree.insert(asset, position);
                    *self = Self::Tree(tree);
                    old
                }
            },
        }
    }

    fn residual(&mut self, asset: u64) -> Option<&mut Position> {
        self.compact_small_tree();
        match self {
            Self::Compact(rows) => compact_position(rows, asset),
            Self::Tree(rows) => rows.get_mut(&asset),
        }
    }
}

fn compact_position(rows: &mut VecDeque<(u64, Position)>, asset: u64) -> Option<&mut Position> {
    let index = rows.binary_search_by_key(&asset, |row| row.0).ok()?;
    Some(&mut rows[index].1)
}

impl MixedFundingLedger {
    /// Install a live position in an existing funding account. The native
    /// row carries leverage at +4, so its zero test must travel with the
    /// replacement even when the position map changes representation.
    /// Returns the incoming position unchanged if the account is absent.
    /// The caller owns size accounting and any separate secondary updates.
    pub fn insert_position(
        &mut self,
        user: Address,
        asset: u64,
        position: Position,
        leverage: u32,
    ) -> Result<Option<Position>, Position> {
        let Some(account) = self.accounts.get_mut(&user) else {
            return Err(position);
        };
        let previous = account.positions.insert(asset, position);
        if leverage == 0 {
            self.zero_leverage.insert((user, asset));
        } else {
            self.zero_leverage.remove(&(user, asset));
        }
        Ok(previous)
    }

    /// Reduce in address order across both representations. A tie can
    /// cross storage kinds, so the stores cannot be settled in two batches.
    pub fn distribute(
        &mut self,
        rates: &BTreeMap<u64, f64>,
        prices: &[u64],
        time: Option<Timestamp>,
    ) -> Result<Distribution, DistributionFault> {
        self.reduce(
            None,
            |user, account| match &mut account.positions {
                FundingPositions::Compact(rows) => {
                    settle_compact(rows, rates, prices, &mut account.cross_balance, user, time)
                }
                FundingPositions::Tree(rows) => {
                    settle(rows, rates, prices, &mut account.cross_balance, user, time)
                }
            },
            FundingPositions::residual,
        )
    }
}

impl<P> Ledger<P> {
    fn reduce(
        &mut self,
        margin: Option<&mut MarginState>,
        settle_user: impl Fn(Address, &mut Account<P>) -> Result<Settlement, Fault>,
        lookup: impl Fn(&mut P, u64) -> Option<&mut Position>,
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
            let result = settle_user(user, account)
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
            let pos = lookup(&mut account.positions, asset).unwrap();
            // Position documents zero as cross and any other byte as
            // isolated, matching settle_rows; the residual must land in
            // the same balance the per-user charge used.
            let balance = if pos.margin_mode != 0 {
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
            // Both consumers read the same native position +4 and user
            // index at +0xa8. Prefer decoded terms per key and the complete
            // margin user when present. Funding-only snapshots can supply
            // either projection independently.
            let zero = margin
                .as_ref()
                .and_then(|state| state.terms.get(&(user, node115_assets::PerpAsset(asset))))
                .map_or_else(
                    || self.zero_leverage.contains(&(user, asset)),
                    |t| t.leverage == 0,
                );
            if zero {
                let index = match margin {
                    Some(state) if state.leverage_index.contains_key(&user) => {
                        &mut state.leverage_index
                    }
                    _ => &mut self.leverage_users,
                };
                leverage_aggregate::update(index, &user, asset, 0)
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
        self.funding
            .distribute_with_margin(rates, &prices, time, Some(&mut self.margin))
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

#[cfg(test)]
mod tests {
    use super::*;

    fn account(size: i64, margin_mode: u8) -> FundingAccount {
        FundingAccount {
            cross_balance: 100,
            positions: BTreeMap::from([(
                0,
                Position {
                    margin_mode,
                    isolated_balance: 100,
                    size,
                    funding_accumulators: [0; 3],
                },
            )]),
        }
    }

    #[test]
    fn residual_uses_isolated_balance_for_any_nonzero_margin_mode() {
        let mut ledger = FundingLedger {
            accounts: BTreeMap::from([
                ([7; 20], account(2, 2)),
                ([8; 20], account(2, 0)),
                ([9; 20], account(1, 0)),
            ]),
            ..Default::default()
        };
        let time = Some(Timestamp {
            date_word: 0xfd0016.try_into().unwrap(),
            seconds: 1,
            nanos: 10,
        });
        let result = ledger
            .distribute(&BTreeMap::from([(0, 0.5)]), &[5], time)
            .unwrap();
        assert_eq!(result.total_payment, -12);
        assert_eq!(result.adjustment.unwrap().user, [7; 20]);
        // Charge 5 and residual +12 both hit the isolated balance.
        assert_eq!(
            ledger.accounts[&[7; 20]].positions[&0].isolated_balance,
            107
        );
        assert_eq!(ledger.accounts[&[7; 20]].cross_balance, 100);
    }
}
