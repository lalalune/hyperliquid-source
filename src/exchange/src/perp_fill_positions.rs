//! Position commits for an accepted node #115 perpetual fill at 0x44859a0.
//! See RE-010-node115-exchange-perp-fill-positions.
use crate::{
    funding_settlement::FundingAccount,
    margin_acceptance::PositionTerms,
    orchestrator::{Exchange, PerpDexClearinghouse},
    perp_fill_fees::{FillCharge, PerpFillFees},
    perp_fill_margin::PerpFill,
    perp_rest_risk::margin,
    trading::OrderError,
    Address,
};
use action_dispatch::{
    accounts::AccountState,
    vault::netting::position::{Change, Position, Report},
};
use clearinghouse::{
    leverage_aggregate::{Row, User},
    margin_user_state::{MarginRequirement, MarginTableStore},
};
use dex_registry::{registry::Pdi, schema::DexMetadata};
use node115_assets::PerpAsset;
use node115_funding_settlement_user::Position as FundedPosition;
use OrderError::InvalidLayout;

/// Work left for the fee distributor, and arithmetic diagnostics in side order.
#[derive(Debug, PartialEq, Eq)]
pub struct AppliedPerpFill {
    pub fees: PerpFillFees,
    pub reports: Vec<Report>,
}

struct AccountWrite {
    user: Address,
    balance: i64,
    position: FundedPosition,
    terms: PositionTerms,
    index: Option<(Row, u64)>,
    recent_oi: Option<i64>,
    absolute_size: i64,
}

// 0x420700b and 0x4207029 report separately. Even a fee-only write
// removes the old magnitude before adding it back.
fn replace_size(total: i64, old: i64, new: i64, reports: &mut Vec<Report>) -> i64 {
    let remaining = total.checked_sub(old).unwrap_or_else(|| {
        reports.push(Report::Size);
        i64::MIN
    });
    remaining.checked_add(new).unwrap_or_else(|| {
        reports.push(Report::Size);
        i64::MAX
    })
}

impl PerpDexClearinghouse {
    // Both snapshots represent the clearinghouse +0xa8 index. Select the
    // user before looking up the asset, as in the order reserve calculation.
    pub(crate) fn exposure_user(&self, user: &Address) -> Option<&User> {
        self.margin
            .leverage_index
            .get(user)
            .or_else(|| self.funding.leverage_users.get(user))
    }

    // 0x4206f70 -> 0x4483500 and 0x44831a0. The open-order index can
    // carry a different quantity and leverage than the position record.
    fn updated_exposure(
        &self,
        user: Address,
        asset: PerpAsset,
        new: &Position,
        created: bool,
        charged: bool,
        changed: bool,
    ) -> Result<Option<(Row, u64)>, OrderError> {
        let Some(index) = self.exposure_user(&user) else {
            return Ok(None);
        };
        let Some(mut row) = index.assets.get(&asset.0).cloned() else {
            return Ok(None);
        };
        let mut total = index.aggregate;
        // A fee charge creates the position before the quantity change.
        // An exempt user first creates it during the quantity change.
        let change_leverage = |row: &mut Row, total: u64| -> Result<u64, OrderError> {
            if row.leverage == new.divisor {
                return Ok(total);
            }
            let old = margin(row)?;
            row.leverage = new.divisor;
            Ok(total.saturating_sub(old).saturating_add(margin(row)?))
        };
        if created && charged {
            total = change_leverage(&mut row, total)?;
        }
        if changed && row.size != new.size {
            let old = margin(&row)?;
            row.size = new.size;
            total = total.saturating_add(margin(&row)?).saturating_sub(old);
        }
        if created && !charged {
            total = change_leverage(&mut row, total)?;
        }
        Ok(Some((row, total)))
    }

    fn plan_fill_side(
        &self,
        fill: &PerpFill,
        index: usize,
        charge: Option<FillCharge>,
        mut absolute_size: i64,
        recent_oi: Option<i64>,
        reports: &mut Vec<Report>,
    ) -> Result<AccountWrite, OrderError> {
        let side = &fill.sides[index];
        let user = side.user;
        let asset = fill.asset;
        let empty = FundingAccount::default();
        let account = self.funding.accounts.get(&user).unwrap_or(&empty);
        let current = self.trade_position(account, user, asset)?;
        if current.szi != side.before {
            return Err(InvalidLayout);
        }
        let previous = account.positions.get(&asset.0);
        let [a, b, c] = previous.map_or([0; 3], |p| p.funding_accumulators);
        let mut position = Position {
            mode: u32::from(current.is_isolated),
            divisor: current.leverage,
            accumulator: current.raw_usd,
            size: current.szi,
            word18: a as u64,
            word20: b as u64,
            word28: c as u64,
            word38: u64::from(current.margin_table_id),
            ..Default::default()
        };
        let old_abs = position.size.checked_abs().ok_or(InvalidLayout)?;
        let mut cash = account.cross_balance;
        if let Some(charge) = charge {
            let balance = if current.is_isolated {
                &mut position.accumulator
            } else {
                &mut cash
            };
            // 0x4202443 reports before the fee-only size update.
            *balance = balance.checked_sub(charge.net).unwrap_or_else(|| {
                reports.push(Report::Accumulator);
                balance.saturating_sub(charge.net)
            });
            // 0x4202384 updates the size sum even with two identical sizes.
            absolute_size = replace_size(absolute_size, old_abs, old_abs, reports);
        }
        // 0x44720f6 folds cross positions starting from post-charge cash.
        let (value, required) = self.cross_margin_from(
            account,
            user,
            asset,
            MarginRequirement::Initial,
            &MarginTableStore::new(),
            cash,
            || reports.push(Report::Accumulator),
        )?;
        // 0x44728f9 reports even when the positive-part clamp at
        // 0x4472127 will discard the saturated negative difference.
        let available = value.checked_sub(required).unwrap_or_else(|| {
            reports.push(Report::Notional);
            i64::MIN
        });
        let floor = cash.saturating_sub(available.max(0));
        let unit = *self
            .oracle_prices
            .get(asset.local_index() as usize)
            .filter(|&&v| v >= 0)
            .ok_or(OrderError::MissingOracle(asset))?;
        let lots = i64::try_from(fill.lots).map_err(|_| InvalidLayout)?;
        let balance = position
            .update(
                Change {
                    price: fill.price,
                    delta: if index == 0 { lots } else { -lots },
                    balance: cash,
                    floor,
                    cap: unit as u64,
                },
                reports,
            )
            .map_err(|_| InvalidLayout)?;
        let new_abs = position.size.checked_abs().ok_or(InvalidLayout)?;
        absolute_size = replace_size(absolute_size, old_abs, new_abs, reports);
        let notional_change = (new_abs - old_abs)
            .checked_mul(fill.price as i64)
            .ok_or(InvalidLayout)?;
        // 0x44729a7 runs before the next side starts. Keep this write
        // staged alongside the size total until both plans succeed.
        let recent_oi = recent_oi.map(|total| {
            total.checked_add(notional_change).unwrap_or_else(|| {
                reports.push(Report::Notional);
                total.saturating_add(notional_change)
            })
        });
        let index = self.updated_exposure(
            user,
            asset,
            &position,
            previous.is_none(),
            charge.is_some(),
            current.szi != position.size,
        )?;
        Ok(AccountWrite {
            user,
            balance,
            absolute_size,
            index,
            recent_oi,
            position: FundedPosition {
                margin_mode: position.mode as u8,
                isolated_balance: position.accumulator,
                size: position.size,
                funding_accumulators: [
                    position.word18 as i64,
                    position.word20 as i64,
                    position.word28 as i64,
                ],
            },
            terms: PositionTerms {
                leverage: position.divisor,
                table_id: position.word38 as u32,
            },
        })
    }

    /// The row that a lookup of #115 makes for a user without a position.
    pub(crate) fn make_position(&mut self, user: Address, asset: PerpAsset) -> Result<(), OrderError> {
        let empty = FundingAccount::default();
        let account = self.funding.accounts.get(&user).unwrap_or(&empty);
        if account.positions.contains_key(&asset.0) {
            return Ok(());
        }
        let new = self.trade_position(account, user, asset)?;
        let position = FundedPosition {
            margin_mode: u8::from(new.is_isolated),
            isolated_balance: 0,
            size: 0,
            funding_accumulators: [0; 3],
        };
        self.funding.accounts.entry(user).or_default().positions.insert(asset.0, position);
        self.funding.touched.insert(user);
        let terms = PositionTerms { leverage: new.leverage, table_id: new.margin_table_id };
        self.margin.terms.insert((user, asset), terms);
        Ok(())
    }

    fn commit_fill_side(&mut self, asset: PerpAsset, write: AccountWrite) {
        let user = write.user;
        let account = self.funding.accounts.entry(user).or_default();
        account.cross_balance = write.balance;
        let active = write.position.size != 0;
        let was_active = account
            .positions
            .insert(asset.0, write.position)
            .is_some_and(|p| p.size != 0);
        self.margin.terms.insert((user, asset), write.terms);
        self.funding
            .absolute_sizes
            .insert(asset.0, write.absolute_size);
        if let Some(recent) = write.recent_oi {
            self.order_caps.recent_oi.insert(asset, recent);
        }
        if let Some((row, aggregate)) = write.index {
            let index = self
                .margin
                .leverage_index
                .get_mut(&user)
                .or_else(|| self.funding.leverage_users.get_mut(&user))
                .expect("planned on this index");
            index.assets.insert(asset.0, row);
            index.aggregate = aggregate;
        }
        self.funding.touched.insert(user);
        if let Some(users) = &mut self.funding.active_users {
            if was_active != active
                && !account
                    .positions
                    .iter()
                    .any(|(&key, p)| key != asset.0 && p.size != 0)
            {
                if active {
                    users.insert(user);
                } else {
                    users.remove(&user);
                }
            }
        }
    }
}

impl Exchange {
    /// Apply the account and DEX writes from a prepared fill. Recipient
    /// distribution and consumption of the resting order follow this call.
    pub fn apply_perp_fill_positions(
        &mut self,
        fill: &PerpFill,
        accounts: &AccountState,
        mode: u8,
    ) -> Result<AppliedPerpFill, OrderError> {
        let counters = self
            .dex_registry
            .get(Pdi(fill.asset.pdi().0 as usize))
            .map_err(|_| InvalidLayout)?
            .clearinghouse
            .fill_fee_counters;
        let fees = self.perp_fill_fees(fill, accounts, mode, counters)?;
        self.commit_perp_positions(fill, fees)
    }

    /// `0x4472010` for the only side with an account, without a fee.
    pub(crate) fn settle_perp_position(
        &mut self,
        fill: &PerpFill,
        side: usize,
    ) -> Result<AppliedPerpFill, OrderError> {
        let asset = fill.asset;
        let pdi = Pdi(asset.pdi().0 as usize);
        let slot = self.dex_registry.get_mut(pdi).map_err(|_| InvalidLayout)?;
        let main = matches!(slot.metadata, DexMetadata::Main { .. });
        let house = &mut slot.clearinghouse;
        let total = house.funding.absolute_sizes.get(&asset.0).copied().unwrap_or(0);
        let recent = main.then(|| house.order_caps.recent_oi.get(&asset).copied().unwrap_or(0));
        let mut reports = Vec::new();
        let write = house.plan_fill_side(fill, side, None, total, recent, &mut reports)?;
        house.commit_fill_side(asset, write);
        let fees = PerpFillFees { counters: house.fill_fee_counters, ..Default::default() };
        Ok(AppliedPerpFill { fees, reports })
    }

    pub(crate) fn commit_perp_positions(
        &mut self,
        fill: &PerpFill,
        fees: PerpFillFees,
    ) -> Result<AppliedPerpFill, OrderError> {
        if fill.sides[0].user == fill.sides[1].user {
            return Err(InvalidLayout);
        }
        let asset = fill.asset;
        let pdi = Pdi(asset.pdi().0 as usize);
        let slot = self.dex_registry.get(pdi).map_err(|_| InvalidLayout)?;
        let main = matches!(slot.metadata, DexMetadata::Main { .. });
        let house = &slot.clearinghouse;
        let mut reports = Vec::new();
        let total = house
            .funding
            .absolute_sizes
            .get(&asset.0)
            .copied()
            .unwrap_or(0);
        // Different users, one ordered asset accumulator. Check both plans
        // before publishing so malformed inputs never leave a half-written pair.
        let recent = main.then(|| house.order_caps.recent_oi.get(&asset).copied().unwrap_or(0));
        let bid = house.plan_fill_side(fill, 0, fees.charges[0], total, recent, &mut reports)?;
        let ask = house.plan_fill_side(
            fill,
            1,
            fees.charges[1],
            bid.absolute_size,
            bid.recent_oi,
            &mut reports,
        )?;
        let house = &mut self
            .dex_registry
            .get_mut(pdi)
            .map_err(|_| InvalidLayout)?
            .clearinghouse;
        house.commit_fill_side(asset, bid);
        house.commit_fill_side(asset, ask);
        house.fill_fee_counters = fees.counters;
        Ok(AppliedPerpFill { fees, reports })
    }
}
