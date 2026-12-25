//! Perpetual insertion risk at 0x44868f0.
//! See RE-010-node115-exchange-perp-caps on node #115.
use crate::{
    orchestrator::{Exchange, PerpDexClearinghouse},
    perp_pretrade::PerpRiskOrder,
    placement_accounts::AccountMarket,
    trading::{OrderContext, OrderError},
};
use dex_registry::{
    registry::Pdi,
    schema::{DexMetadata, Hip3Limits, Hip3Schema},
};
use node115_assets::{PerpAsset, Side};
use std::{
    collections::{BTreeMap, BTreeSet},
    num::NonZeroU64,
};

/// Decoded inputs. The main DEX's four serialized blobs are opaque in
/// DexMetadata. The reference price is word zero of the local oracle row.
#[derive(Clone, Debug, Default)]
pub struct OrderCapState {
    pub reference_prices: BTreeMap<PerpAsset, u64>,
    pub recent_oi: BTreeMap<PerpAsset, i64>,
    pub override_per_second: BTreeMap<PerpAsset, u64>,
    pub reset_interval_ms: Option<NonZeroU64>,
    pub at_cap: BTreeSet<PerpAsset>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CapOverflow {
    RecentInterest,
    AssetSize,
}

struct HipCaps {
    limits: Hip3Limits,
    asset: Option<i64>,
}

fn amount(raw: u64) -> Result<i64, OrderError> {
    i64::try_from(raw).map_err(|_| OrderError::InvalidLayout)
}

/// What the open-interest test reads of a DEX besides its metadata.
#[derive(Clone, Copy)]
pub struct OpenInterest<'a> {
    pub pdi: u64,
    /// The size of the universe.
    pub assets: usize,
    /// Lane 1, word 0 of each price row, by local index.
    pub prices: &'a [i64],
    /// The map at row +0xf0. An asset without a position has no entry.
    pub sizes: &'a BTreeMap<u64, i64>,
}

impl OpenInterest<'_> {
    fn asset(&self, local: usize) -> PerpAsset {
        PerpAsset(self.pdi * 10_000 + local as u64)
    }

    fn price(&self, asset: PerpAsset) -> Result<i64, OrderError> {
        self.prices
            .get(asset.local_index() as usize)
            .copied()
            .ok_or(OrderError::MissingOracle(asset))
    }

    /// 0x37c1480. The preliminary test starts at zero. The post-order
    /// check starts with the order increment and replaces a single price.
    fn total(
        &self,
        initial: i64,
        repriced: Option<(PerpAsset, i64)>,
    ) -> Result<Option<i64>, OrderError> {
        let mut sum = initial;
        for asset in (0..self.assets).map(|local| self.asset(local)) {
            let price = match repriced {
                Some((current, px)) if current == asset && px != 0 => px,
                _ => self.price(asset)?,
            };
            let Some(&size) = self.sizes.get(&asset.0) else {
                continue;
            };
            let Some(next) = price.checked_mul(size).and_then(|v| sum.checked_add(v)) else {
                return Ok(None);
            };
            if price < 0 {
                return Ok(None);
            }
            sum = next;
        }
        Ok(Some(sum))
    }

    fn near_cap(&self, asset: PerpAsset, caps: &HipCaps) -> Result<bool, OrderError> {
        // 0x44883f0. The 90% threshold rounds through binary64.
        let threshold = |cap: i64| (cap as f64 * 0.9) as i64;
        if let Some(cap) = caps.asset {
            let px = self.price(asset)?;
            let size = self.sizes.get(&asset.0).copied().unwrap_or(0);
            if px < 0 || px.checked_mul(size).is_none_or(|v| v > threshold(cap)) {
                return Ok(true);
            }
        }
        let total = threshold(amount(caps.limits.total_oi_cap2)?);
        Ok(self.total(0, None)?.is_none_or(|v| v > total))
    }

    /// The local indices of the assets at their open-interest cap (0x2eec960), which
    /// `perpsAtOpenInterestCap` and the web data name. Main has a stored set; of a created DEX
    /// every asset is tested. See RE-012-i11361-capped-perps.
    pub fn at_cap(&self, metadata: &DexMetadata) -> Result<Vec<usize>, OrderError> {
        let mut found = Vec::new();
        for local in 0..self.assets {
            let asset = self.asset(local);
            let at_cap = match metadata {
                DexMetadata::Main {
                    assets_at_open_interest_cap,
                    ..
                } => assets_at_open_interest_cap.contains(&asset.0),
                DexMetadata::Hip3 { limits, schema, .. } => {
                    self.near_cap(asset, &HipCaps::new(asset, limits, schema)?)?
                }
            };
            if at_cap {
                found.push(local);
            }
        }
        Ok(found)
    }
}

impl HipCaps {
    fn new(asset: PerpAsset, limits: &Hip3Limits, schema: &Hip3Schema) -> Result<Self, OrderError> {
        let cap = schema.asset_to_oi_cap.get(&asset.0).copied();
        Ok(Self {
            limits: *limits,
            asset: cap.map(amount).transpose()?,
        })
    }
}

impl PerpDexClearinghouse {
    fn open_interest(&self) -> OpenInterest<'_> {
        OpenInterest {
            pdi: self.perp_meta.pdi.0 as u64,
            assets: self.perp_meta.universe.len(),
            prices: &self.oracle_prices,
            sizes: &self.funding.absolute_sizes,
        }
    }
}

impl Exchange {
    /// Run the common open-interest checks on the effective size and the
    /// crossing decision from check_perp_limit. The result is read-only.
    pub fn check_perp_caps(
        &self,
        order: &PerpRiskOrder,
        context: &OrderContext,
        mut report: impl FnMut(CapOverflow),
    ) -> Result<(), OrderError> {
        if order.user != context.user {
            return Err(OrderError::InvalidLayout);
        }
        let asset = order.asset;
        let slot = self
            .dex_registry
            .get(Pdi(asset.pdi().0 as usize))
            .map_err(|_| OrderError::InvalidLayout)?;
        let house = &slot.clearinghouse;
        let state = &house.order_caps;
        let reject = |v| asset.rejection((1_u64 << 63) | v);
        let caps = match &slot.metadata {
            DexMetadata::Main { .. } => None,
            DexMetadata::Hip3 { limits, schema, .. } => {
                if order.risk_flag && !order.reduce_only {
                    return Err(reject(17));
                }
                Some(HipCaps::new(asset, limits, schema)?)
            }
        };
        let near = if let Some(ref caps) = caps {
            house.open_interest().near_cap(asset, caps)?
        } else {
            state.at_cap.contains(&asset)
        };
        if near && !order.immediate {
            let reference = *state
                .reference_prices
                .get(&asset)
                .ok_or(OrderError::MissingOracle(asset))?;
            let change = order.price as f64 / reference as f64 - 1.0;
            let signed = if order.side == Side::Ask {
                -change
            } else {
                change
            };
            if signed > 0.01 {
                return Err(reject(13));
            }
        }
        if !order.crosses || order.reduce_only {
            return Ok(());
        }
        let position = house
            .funding
            .accounts
            .get(&order.user)
            .and_then(|account| account.positions.get(&asset.0))
            .map_or(0, |pos| pos.size);
        let closing = match order.side {
            Side::Bid => position < 0,
            Side::Ask => position > 0,
        };
        let opening = if closing {
            if order.lots <= position.unsigned_abs() {
                return Ok(());
            }
            order.lots - position.unsigned_abs()
        } else {
            order.lots
        };
        if caps.is_none() && near {
            return Err(reject(if closing { 12 } else { 11 }));
        }

        // 0x4486c50 doubles in binary64 before conversion to signed lots.
        let doubled = (amount(opening)? as f64 * 2.0) as i64;
        let price = (house.open_interest().price(asset)? as u64).max(order.price);
        let value = i64::try_from(price).map_err(|_| reject(14))?;
        let delta = value.checked_mul(doubled).ok_or_else(|| reject(14))?;
        if let Some(caps) = caps {
            let current = house
                .funding
                .absolute_sizes
                .get(&asset.0)
                .copied()
                .unwrap_or(0);
            if let Some(cap) = caps.asset {
                let projected = current
                    .checked_mul(value)
                    .and_then(|n| n.checked_add(delta));
                if projected.is_none_or(|n| n > cap) {
                    return Err(reject(15));
                }
            }
            let size = current.checked_add(doubled).unwrap_or_else(|| {
                report(CapOverflow::AssetSize);
                i64::MAX
            });
            if size >= 0 && size as u64 > caps.limits.oi_sz_cap_per_perp {
                return Err(reject(16));
            }
            let total = house.open_interest().total(delta, Some((asset, value)))?;
            if total.is_none_or(|n| n > caps.limits.total_oi_cap2 as i64) {
                return Err(reject(17));
            }
        } else {
            let recent = state.recent_oi.get(&asset).copied().unwrap_or(0);
            let cap = if let Some(&limit) = state.override_per_second.get(&asset) {
                amount(limit)?
            } else {
                let tier = context
                    .markets
                    .get(&asset)
                    .ok_or(OrderError::MissingRisk(asset))?
                    .first_tier_leverage;
                match tier.unwrap_or(0) {
                    25.. => 40_000_000_000_000,
                    10.. => 15_000_000_000_000,
                    5.. => 2_500_000_000_000,
                    _ => 700_000_000_000,
                }
            };
            let projected = recent.checked_add(delta).unwrap_or_else(|| {
                report(CapOverflow::RecentInterest);
                i64::MAX
            });
            if cap == 0 {
                return Err(reject(14));
            }
            let interval = state.reset_interval_ms.ok_or(OrderError::InvalidLayout)?;
            if projected as f64 / cap as f64 > interval.get() as f64 / 1000.0 {
                return Err(reject(14));
            }
        }
        Ok(())
    }
}
