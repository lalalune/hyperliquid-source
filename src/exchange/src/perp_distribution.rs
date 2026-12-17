//! Perpetual fee distribution at 0x4479590 on node #115.
//! RE-010-node115-exchange-perp-distribution.
use crate::{
    funding_settlement::FundingLedger, orchestrator::Exchange, perp_fill_margin::PerpFill,
    perp_fill_positions::AppliedPerpFill, trading::OrderError, Address,
};
use action_dispatch::accounts::AccountState;
use dex_registry::{registry::Pdi, schema::DexMetadata};
use node115_assets::{Ntl, OverflowSink, PerpAsset};
use node115_fees::{scale_fill_fee_component, FeeDistributionRecord, SecondarySplitRow};
use OrderError::InvalidLayout;

#[derive(Debug, PartialEq, Eq)]
pub struct PerpDistribution {
    /// Ordered calls to 0x4477930. Recipients can repeat.
    pub payments: Vec<(Address, i64)>,
    /// Fee tracker +0x178 after conversion of the original combined amount.
    pub fee_value: i64,
}

impl PerpDistribution {
    /// 0x4477b45 updates the account base even if the payment is zero.
    pub fn credit(&self, ledger: &mut FundingLedger) {
        for &(user, amount) in &self.payments {
            ledger.touched.insert(user);
            let account = ledger.accounts.entry(user).or_default();
            account.cross_balance = account.cross_balance.saturating_add(amount);
        }
    }
}

#[derive(Debug, PartialEq, Eq)]
pub struct SettledPerpFill {
    pub applied: AppliedPerpFill,
    pub distribution: PerpDistribution,
}

impl Exchange {
    /// Drain the two tag-8 fee records after placement (0x2419ee5).
    /// The side's settled pool includes any tier reward. Never requote here.
    pub(crate) fn credit_perp_fill(
        &mut self,
        accounts: &mut AccountState,
        fill: &PerpFill,
        settled: &SettledPerpFill,
        sink: &mut impl OverflowSink,
    ) -> Result<(), OrderError> {
        if fill.price == 0 {
            return Ok(());
        }
        let pdi = fill.asset.pdi().0 as usize;
        let slot = self.dex_registry.get(Pdi(pdi)).map_err(|_| InvalidLayout)?;
        let key = slot.clearinghouse.quote_token.0;
        let price = match &slot.metadata {
            DexMetadata::Main { .. } => accounts.vaults.price,
            DexMetadata::Hip3 { .. } => slot.clearinghouse.hip3_fee_price,
        }
        .ok_or(InvalidLayout)?;
        let scale = match self.perp_fee_scale(fill.asset)? {
            Some((_, 0)) => node115_fees::HIP3_NON_GROWTH_FACTOR,
            _ => 1.,
        };
        let extra = scale_fill_fee_component(fill.notional, scale, price);
        let raw = scale_fill_fee_component(fill.notional, 1., price);
        for (side, charge) in fill.sides.iter().zip(settled.applied.fees.charges) {
            if let Some(charge) = charge {
                let secondary = match (charge.builder_amount, &side.builder) {
                    (Some(amount), Some(builder)) => {
                        let rows = builder
                            .shares
                            .iter()
                            .map(|r| SecondarySplitRow {
                                recipient: r.builder,
                                numerator: r.share,
                            })
                            .collect();
                        Some((rows, amount, builder.builder))
                    }
                    (None, None) => None,
                    _ => return Err(InvalidLayout),
                };
                let record = FeeDistributionRecord {
                    primary: charge.fees.referral,
                    secondary,
                    gross: charge.fees.debit,
                    rebate: charge.fees.rebate,
                    protocol: charge.fees.trial,
                };
                // 0x4489b71 precedes both the checked scaler and distribution.
                self.fee_volume_credit(accounts, side.user, key, extra, sink);
                let scaled = record.scale_x100().map_err(|_| InvalidLayout)?;
                self.fee_ledger.distribute(side.user, key, &scaled, sink);
            }
            // Tag 2 skips the fee but rejoins at 0x4489dbd. Both sides add
            // to the DEX user's scaled (+0x50) and raw (+0x58) volume.
            let volumes = &mut self.open_orders.volumes.perpetual;
            if volumes.len() <= pdi {
                volumes.resize_with(pdi + 1, Default::default);
            }
            let totals = volumes[pdi].entry(side.user).or_default();
            totals.scaled = Ntl(totals.scaled).sat_add(Ntl(extra), sink).0;
            totals.raw = Ntl(totals.raw).sat_add(Ntl(raw), sink).0;
        }
        Ok(())
    }

    pub fn perp_fee_distribution(
        &self,
        asset: PerpAsset,
        accounts: &AccountState,
        [first, second]: [i64; 2],
    ) -> Result<PerpDistribution, OrderError> {
        let slot = self
            .dex_registry
            .get(Pdi(asset.pdi().0 as usize))
            .map_err(|_| InvalidLayout)?;
        let total = first.saturating_add(second);
        let tracker = &accounts.vaults;
        let mut payments = Vec::new();
        let price = match &slot.metadata {
            DexMetadata::Main { .. } => {
                let routes = tracker.fee_routes.as_ref().ok_or(InvalidLayout)?;
                routes.distribute(total, |user, amount| payments.push((user, amount)));
                tracker.price
            }
            DexMetadata::Hip3 { schema, .. } => {
                let remaining = if first >= 0 && second >= 0 {
                    let user = schema.fee_recipient.unwrap_or(schema.deployer);
                    payments.push((user, first));
                    second
                } else {
                    total
                };
                payments.push(([0xfe; 20], remaining));
                slot.clearinghouse.hip3_fee_price
            }
        }
        .ok_or(InvalidLayout)?;
        const LIMIT: i64 = 0x147ae147ae147ae;
        let converted = vaults::finite_clamp_i64(total as f64 * price);
        // 0x44799a4 branches to a non-returning call before clamping MIN.
        if converted == i64::MIN {
            return Err(InvalidLayout);
        }
        let fee_value = tracker
            .fee_value
            .saturating_add(converted.clamp(-LIMIT, LIMIT));
        Ok(PerpDistribution {
            payments,
            fee_value,
        })
    }

    /// 0x23ed1bb through return from 0x44859a0. The main DEX's aggregate
    /// is shared with vault actions. The named DEXes hold their own totals.
    pub fn settle_perp_fill(
        &mut self,
        fill: &PerpFill,
        accounts: &mut AccountState,
        mode: u8,
    ) -> Result<SettledPerpFill, OrderError> {
        let pdi = Pdi(fill.asset.pdi().0 as usize);
        let slot = self.dex_registry.get(pdi).map_err(|_| InvalidLayout)?;
        let main = matches!(slot.metadata, DexMetadata::Main { .. });
        let mut counters = slot.clearinghouse.fill_fee_counters;
        if main {
            counters.aggregate = accounts.vaults.aggregate;
        }
        let fees = self.perp_fill_fees(fill, accounts, mode, counters)?;
        let distribution = self.perp_fee_distribution(fill.asset, accounts, fees.distribution)?;
        let applied = self.commit_perp_positions(fill, fees)?;
        let house = &mut self
            .dex_registry
            .get_mut(pdi)
            .map_err(|_| InvalidLayout)?
            .clearinghouse;
        distribution.credit(&mut house.funding);
        accounts.vaults.fee_value = distribution.fee_value;
        if main {
            accounts.vaults.aggregate = fees.counters.aggregate;
        }
        Ok(SettledPerpFill {
            applied,
            distribution,
        })
    }
}

#[cfg(test)]
mod volume;
