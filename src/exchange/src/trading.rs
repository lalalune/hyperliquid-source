//! Perpetual row preparation after shared order admission on node #115.
//! See RE-010-node115-exchange-perp-orders for the three consumer paths.

use crate::{clock::ExchangeTime, orchestrator::Exchange, Address};
use action_dispatch::{checks::Market, order_batch::Batch};
use action_wire::user::orders::{Builder, Grouping};
use dex_registry::registry::Pdi;
use node115_assets::{MetaError, PerpAsset, Side};
use node115_orderbook::{
    mid_market_order_builder::tick_size,
    order_band_gates::{perp_outcome, GateOutcome},
    order_group_admission::{admit, PreparedRow},
};
use std::collections::BTreeMap;
use vaults::deposit::{PROTECTED_VAULT_SET_A, PROTECTED_VAULT_SET_B};

/// User-specific projection of 0x2753840 and 0x4488820 when the word at
/// clearinghouse +0x378 differs from the signed minimum.
#[derive(Clone, Copy, Debug)]
pub struct AccountGate {
    /// First dword of this account's market entry, or the default byte
    /// from market +0x1c when the entry is absent.
    pub enabled: bool,
    /// Membership in the address set at +0x110.
    pub present: bool,
    pub count: u64,
    pub limit: u64,
}

#[derive(Clone, Copy, Debug)]
pub struct OrderRisk {
    /// First tier's byte at +0x18. An empty table uses the lowest cap.
    pub first_tier_leverage: Option<u8>,
    pub account_gate: Option<AccountGate>,
}

/// The caller supplies the observed clock, configuration and effective
/// margin/account lookups for one user. Market metadata, halt status and
/// oracle prices come from the exchange's own registry.
#[derive(Clone, Debug)]
pub struct OrderContext {
    pub user: Address,
    pub markets: BTreeMap<PerpAsset, OrderRisk>,
    pub band: f64,
    pub account_mode: u8,
    pub now: ExchangeTime,
    pub activation_time: ExchangeTime,
    pub activation_counter: u64,
    pub counter: u64,
    pub base_counter: u64,
}

impl OrderContext {
    /// 0x2c6f290. Only ALO can continue with codes zero and one.
    pub(crate) fn trading_mode(&self) -> u8 {
        if self.now >= self.activation_time && self.counter >= self.activation_counter {
            2
        } else {
            u8::from(self.counter >= self.base_counter.saturating_add(5000))
        }
    }
}

/// Live rejection fields. The scalar at +8 is kept as bits, including
/// binary64 payloads. Invalid input layouts and missing state have no tag.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OrderError {
    Status(u16),
    AssetOutOfRange(PerpAsset),
    SpotAssetOutOfRange(node115_assets::SpotAsset),
    SpotCancel { external: u32, reason: u8 },
    MissingMidpoint {
        external: u32,
    },
    Market {
        external: u32,
        reason: u64,
    },
    /// 0x23ec622 maps both sides into display prices on an ALO rejection.
    PostOnlyCross {
        external: u32,
        bid_bits: u64,
        ask_bits: u64,
    },
    PerpMinimum {
        external: u32,
        limit_bits: u64,
    },
    Notional {
        limit_bits: u64,
    },
    Band {
        percent_bits: u64,
    },
    TradingMode(u8),
    InvalidLayout,
    AccountState(action_dispatch::selection::DispatchError),
    /// Internal 0x1a3 reply before the adjusted placement wrapper.
    SpotSettlement(u8),
    /// Active fields after deferred single-book processing at 0x22e9fc7.
    SpotBook {
        external: u32,
        flag: bool,
        reason: crate::spot_book_replies::SpotBookReason,
    },
    /// Live error payload from a single spot book at 0x22e9fc7.
    SpotMarket {
        external: u32,
        flag: bool,
        words: [u64; 4],
    },
    SpotBatch,
    PerpBatch,
    OutcomePaused(u8),
    /// 0x22f0470 copies the selected quote token's name into the market error.
    MinimumNotional {
        external: u32,
        quote: node115_assets::Token,
        limit_bits: u64,
    },
    UnsupportedSpot(&'static str),
    MissingOracle(PerpAsset),
    MissingRisk(PerpAsset),
    Metadata(MetaError),
}

impl OrderError {
    pub fn status(self) -> Option<u16> {
        Some(match self {
            Self::Status(word) => word,
            Self::AccountState(action_dispatch::selection::DispatchError::BorrowLend(_)) => 0xf1,
            Self::AssetOutOfRange(_) => 0x64,
            Self::SpotAssetOutOfRange(_) => 0x66,
            Self::SpotCancel { .. } => 0xc9,
            Self::SpotSettlement(_) => 0x1a3,
            Self::SpotMarket { flag: true, .. } | Self::SpotBook { flag: true, .. } => 0x188,
            Self::SpotMarket { flag: false, .. } | Self::SpotBook { flag: false, .. } => 0xc8,
            Self::MissingMidpoint { .. } => 0x196,
            Self::Market { .. }
            | Self::PostOnlyCross { .. }
            | Self::PerpMinimum { .. }
            | Self::MinimumNotional { .. } => 0xc8,
            Self::OutcomePaused(_) => 0x193,
            Self::Notional { .. } => 0x6c,
            Self::Band { .. } => 0x63,
            Self::TradingMode(_) => 0x78,
            Self::UnsupportedSpot(_) => 0x104,
            _ => return None,
        })
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PreparedType {
    Limit(u8),
    Trigger { price: u64, market: bool, kind: u8 },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PreparedOrder<A> {
    pub lots: u64,
    pub order_type: PreparedType,
    pub price: u64,
    pub asset: A,
    pub side: Side,
    pub reduce_only: bool,
    pub client_id: Option<[u8; 16]>,
}

pub type PerpOrder = PreparedOrder<PerpAsset>;

impl PerpOrder {
    pub fn prepared_row(&self) -> PreparedRow {
        self.payload(self.asset.0)
    }
}

impl<A> PreparedOrder<A> {
    /// Payload written at result +8. Inactive fields and padding are zeroed.
    pub(crate) fn payload(&self, asset: u64) -> PreparedRow {
        let mut row = [0; 72];
        row[..8].copy_from_slice(&u64::from(self.lots != 0).to_le_bytes());
        row[8..16].copy_from_slice(&self.lots.to_le_bytes());
        match self.order_type {
            PreparedType::Limit(tif) => {
                row[16] = tif;
                row[25] = 2;
            }
            PreparedType::Trigger {
                price,
                market,
                kind,
            } => {
                row[16..24].copy_from_slice(&price.to_le_bytes());
                row[24] = u8::from(market);
                row[25] = kind;
            }
        }
        row[32..40].copy_from_slice(&self.price.to_le_bytes());
        row[40..48].copy_from_slice(&asset.to_le_bytes());
        row[48] = self.side.as_u8();
        row[49] = u8::from(self.reduce_only);
        if let Some(id) = self.client_id {
            row[50] = 1;
            row[51..67].copy_from_slice(&id);
        }
        row
    }
}

fn convert_price(raw: u64, decimals: u8) -> Result<u64, OrderError> {
    let divisor = 10_u64.pow(u32::from(decimals) + 2);
    if raw < divisor || !raw.is_multiple_of(divisor) {
        return Err(OrderError::Status(0x69));
    }
    Ok(raw / divisor)
}

pub(crate) fn valid_tick(price: u64, decimals: u8) -> bool {
    price <= 1_000_000_000_000_000
        && tick_size(price, decimals).is_some_and(|tick| price.is_multiple_of(tick))
}

// 0x2891f0b and 0x5a00f7b increment the quotient even at an exact tick.
// Only bids select the original quotient. See RE-010-node115-exchange-market-trigger.
pub(crate) fn market_bound(price: u64, side: Side, tick_for: impl FnOnce(u64) -> u64) -> u64 {
    let factor = if side == Side::Ask {
        1.0 - 0.1
    } else {
        1.0 + 0.1
    };
    let rounded = ((price as f64 * factor).round() as u64).max(1);
    let tick = tick_for(rounded);
    let steps = rounded / tick + u64::from(side == Side::Ask);
    (steps * tick).max(1)
}

/// The available amount of 0x3d19870 (slot 0x64e4e88): by the first
/// tier's leverage, three times for an exempt user, times `factor`.
pub(crate) fn notional_cap(first_tier_leverage: Option<u8>, exempt: bool, factor: u64) -> u64 {
    let base: u64 = match first_tier_leverage.unwrap_or(0) {
        25.. => 30_000_000_000_000,
        20.. => 5_000_000_000_000,
        10.. => 2_000_000_000_000,
        _ => 500_000_000_000,
    };
    base * if exempt { 3 } else { 1 } * factor
}

impl PerpOrder {
    /// 0x276d0f0 and 0x3d19870 test two distinct products. Only the
    /// second uses the adjusted market trigger or the per-user cap.
    fn check_notional(
        &self,
        oracle: u64,
        decimals: u8,
        risk: OrderRisk,
        exempt: bool,
    ) -> Result<(), OrderError> {
        if self.lots == 0 {
            return Ok(());
        }
        let (reference, limit_price, factor) = match self.order_type {
            PreparedType::Limit(tif) => (
                oracle,
                self.price,
                if matches!(tif, 1 | 3) { 1 } else { 10 },
            ),
            PreparedType::Trigger { price, market, .. } => {
                let bound = if market {
                    self.price.max(market_bound(price, self.side, |rounded| {
                        tick_size(rounded, decimals).expect("validated decimals")
                    }))
                } else {
                    self.price
                };
                (price, bound, 10)
            }
        };
        let worst = self.price.max(oracle).max(reference);
        if u128::from(worst) * u128::from(self.lots) > u128::from(u64::MAX / 10) {
            return Err(OrderError::Status(0x6d));
        }
        let cap = notional_cap(risk.first_tier_leverage, exempt, factor);
        if u128::from(limit_price) * u128::from(self.lots) > u128::from(cap) {
            return Err(OrderError::Notional {
                limit_bits: (cap as f64 / 1e6).to_bits(),
            });
        }
        Ok(())
    }
}

impl Exchange {
    pub(crate) fn resolve_perp_asset_id(
        &self,
        external: u32,
    ) -> Result<(PerpAsset, &crate::orchestrator::PerpDexClearinghouse), OrderError> {
        let asset = PerpAsset(u64::from(match external {
            0..10_000 => external,
            110_000..100_000_000 => external - 100_000,
            _ => return Err(OrderError::Status(0x67)),
        }));
        let dex = self
            .dex_registry
            .get(Pdi(asset.pdi().0 as usize))
            .map_err(|_| OrderError::AssetOutOfRange(asset))?;
        let state = &dex.clearinghouse;
        let index = asset.local_index() as usize;
        if index >= state.perp_meta.universe.len() {
            return Err(OrderError::AssetOutOfRange(asset));
        }
        Ok((asset, state))
    }

    /// 0x28946b0, 0x517a670 and 0x517b760 on selected order rows.
    /// A mixed batch may reach the perpetual path with a resolved spot row.
    pub fn prepare_perp_order(
        &self,
        row: &[u8; 56],
        context: &OrderContext,
    ) -> Result<PerpOrder, OrderError> {
        let external = u32::from_le_bytes(row[32..36].try_into().unwrap());
        let (asset, state) = self.resolve_perp_asset_id(external)?;
        let index = asset.local_index() as usize;
        if row[53] > 1
            || row[54] > 1
            || row[36] > 1
            || row[9] > 2
            || (row[9] == 2 && row[0] > 4)
            || (row[9] != 2 && row[8] > 1)
        {
            return Err(OrderError::InvalidLayout);
        }
        let reduce_only = row[54] != 0;
        if !reduce_only && PROTECTED_VAULT_SET_A.contains(&context.user) {
            return Err(OrderError::Status(0x19c));
        }
        let decimals = state
            .perp_meta
            .sz_decimals(asset)
            .map_err(OrderError::Metadata)?;
        let word = |offset| u64::from_le_bytes(row[offset..offset + 8].try_into().unwrap());
        let price = convert_price(word(16), decimals)?;
        let size = word(24);
        let divisor = 10_u64.pow(8 - u32::from(decimals));
        if !size.is_multiple_of(divisor) {
            return Err(OrderError::Status(0x6a));
        }
        let lots = size / divisor;
        let order_type = if row[9] == 2 {
            PreparedType::Limit(row[0])
        } else {
            PreparedType::Trigger {
                price: convert_price(word(0), decimals)?,
                market: row[8] != 0,
                kind: row[9],
            }
        };
        if lots == 0 && !reduce_only {
            return Err(OrderError::Status(0x62));
        }
        if state.halted_perps.contains(&asset) {
            return Err(OrderError::Status(0x75));
        }
        let risk = *context
            .markets
            .get(&asset)
            .ok_or(OrderError::MissingRisk(asset))?;
        let rejection = |code: u64| OrderError::Market {
            external,
            reason: (1 << 63) | code,
        };
        if let Some(gate) = risk.account_gate {
            if !gate.enabled {
                match context.account_mode {
                    0 => return Err(rejection(22)),
                    1 if !reduce_only => return Err(rejection(21)),
                    _ => {}
                }
            }
            if gate.count >= gate.limit && !gate.present {
                return Err(OrderError::Status(0x177));
            }
        }
        let client_id = (row[36] != 0).then(|| row[37..53].try_into().unwrap());
        if client_id == Some([0; 16]) {
            return Err(OrderError::Status(0x84));
        }
        let oracle = *state
            .oracle_prices
            .get(index)
            .ok_or(OrderError::MissingOracle(asset))? as u64;
        let reference = match order_type {
            PreparedType::Limit(4) => return Err(OrderError::Status(0x85)),
            PreparedType::Limit(_) => oracle,
            PreparedType::Trigger { price, .. } => {
                if !valid_tick(price, decimals) {
                    return Err(rejection(9));
                }
                price
            }
        };
        let order = PerpOrder {
            lots,
            order_type,
            price,
            asset,
            side: Side::from_raw_byte(row[53] ^ 1),
            reduce_only,
            client_id,
        };
        let exempt = PROTECTED_VAULT_SET_B.contains(&context.user);
        order.check_notional(oracle, decimals, risk, exempt)?;
        if !valid_tick(price, decimals) {
            return Err(rejection(0));
        }
        let mode = context.trading_mode();
        if mode != 2 && order_type != PreparedType::Limit(0) {
            return Err(OrderError::TradingMode(mode));
        }
        if let GateOutcome::BandRefused { payload_bits } =
            perp_outcome(u64::from(exempt), price, reference, context.band)
        {
            return Err(OrderError::Band {
                percent_bits: payload_bits,
            });
        }
        Ok(order)
    }

    /// Continue an already admitted arm-14 batch. The caller handles the
    /// optional builder and positive priority authorizations before grouping.
    pub fn prepare_perp_batch(
        &self,
        batch: &Batch,
        context: &OrderContext,
        authorize: impl FnOnce(&[PerpOrder], Option<&Builder>, u32) -> Result<(), OrderError>,
    ) -> Result<Vec<PerpOrder>, OrderError> {
        if !matches!(batch.first_market, Market::Perp(_)) {
            return Err(OrderError::SpotBatch);
        }
        let mut orders = Vec::new();
        for row in &batch.rows {
            if row[54] == 2 {
                break;
            }
            orders.push(self.prepare_perp_order(row, context)?);
        }
        let (mode, priority) = match batch.grouping {
            Grouping::Na => (0, 0),
            Grouping::NormalTpsl => (1, 0),
            Grouping::PositionTpsl => (2, 0),
            Grouping::P(bid) if bid > 100_000_000 => return Err(OrderError::Status(0xb6)),
            Grouping::P(bid) => (3, bid),
        };
        if orders.is_empty() {
            return Err(OrderError::Status(0x6e));
        }
        if batch.builder.is_some() || priority != 0 {
            authorize(&orders, batch.builder.as_ref(), priority)?;
        }
        let rows: Vec<_> = orders.iter().map(PerpOrder::prepared_row).collect();
        match admit(mode, &rows).map_err(|_| OrderError::InvalidLayout)? {
            0x1a2 => Ok(orders),
            word => Err(OrderError::Status(word)),
        }
    }
}
