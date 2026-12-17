//! Node #115 type-three spot events at 0x23d1e84 and 0x23f3e2b.
//! RE-010-node115-exchange-spot-description.
use crate::{
    clock::ExchangeTime, orchestrator::Exchange, placement::SIZE_DIVISORS,
    spot_removal::SpotRemoval, trading::OrderError, Address,
};
use action_dispatch::accounts::AccountState;
use node115_assets::{Side, SpotAsset};
use node115_orderbook::{tif_name_codec::Tif, Book, OrderRecord};
use std::collections::BTreeSet;

/// Slot +0x68 selects a name independently of time in force at +0x10d.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SpotOrderKind {
    Limit,
    Market,
    TakeProfitMarket,
    TakeProfitLimit,
    StopMarket,
    StopLimit,
    VaultClose,
    SpotDustConversion,
    BorrowLiquidation,
    TwapSlice,
    TrailingStopMarket,
}

impl SpotOrderKind {
    /// Dispatch table at 0x7cf5b0.
    pub fn name(self) -> &'static str {
        match self {
            Self::Limit => "Limit",
            Self::Market => "Market",
            Self::TakeProfitMarket => "Take Profit Market",
            Self::TakeProfitLimit => "Take Profit Limit",
            Self::StopMarket => "Stop Market",
            Self::StopLimit => "Stop Limit",
            Self::VaultClose => "Vault Close",
            Self::SpotDustConversion => "Spot Dust Conversion",
            Self::BorrowLiquidation => "Borrow Liquidation",
            Self::TwapSlice => "Twap Slice",
            Self::TrailingStopMarket => "Trailing Stop Market",
        }
    }

    pub fn trigger_label(self) -> &'static str {
        match self {
            Self::Limit | Self::Market => "N/A",
            _ => "Triggered",
        }
    }
}

#[derive(Clone, Copy)]
pub struct SpotOrderView<'a> {
    pub asset: SpotAsset,
    pub order: &'a OrderRecord,
    pub tif: Tif,
    pub unspecified: bool,
    pub kind: SpotOrderKind,
}

#[derive(Clone, Debug, PartialEq)]
pub struct SpotDescription {
    pub symbol: String,
    pub kind: SpotOrderKind,
    pub children: Vec<SpotDescription>,
    pub price: f64,
    pub remaining: f64,
    pub oid: u64,
    pub timestamp: u64,
    pub original: f64,
    pub side: Side,
    pub unspecified: bool,
    pub reduce_only: bool,
    pub client_id: Option<[u8; 16]>,
    pub tif: Tif,
}

#[derive(Clone, Debug, PartialEq)]
pub struct SpotStatus {
    pub order: SpotDescription,
    pub user: Address,
    pub time: ExchangeTime,
    pub code: u8,
}

struct Formatter<'a> {
    book: Option<&'a Book>,
    symbol: String,
    price_divisor: f64,
    size_divisor: f64,
}

impl Formatter<'_> {
    // 0x2427470 first checks secondary storage. On an ordinary book it
    // follows the ID without a further owner comparison. Keep repeats.
    fn describe(
        &self,
        row: SpotOrderView<'_>,
        path: &mut BTreeSet<u64>,
    ) -> Result<SpotDescription, OrderError> {
        let order = row.order;
        if !path.insert(order.oid) {
            return Err(OrderError::InvalidLayout);
        }
        let mut children = Vec::new();
        if let Some(book) = self.book {
            for &oid in &order.child_oids {
                let Some(child) = book.get_order(oid) else {
                    continue;
                };
                let (tif, unspecified) = book.order_terms(oid).ok_or(OrderError::InvalidLayout)?;
                // Ordinary resting children have limit descriptions.
                children.push(self.describe(
                    SpotOrderView {
                        asset: row.asset,
                        order: child,
                        kind: SpotOrderKind::Limit,
                        tif,
                        unspecified,
                    },
                    path,
                )?);
            }
        }
        path.remove(&order.oid);
        Ok(SpotDescription {
            symbol: self.symbol.clone(),
            kind: row.kind,
            children,
            price: order.limit_px.0 as f64 / self.price_divisor,
            remaining: order.sz.0 as f64 / self.size_divisor,
            oid: order.oid,
            timestamp: order.timestamp,
            original: order.orig_sz.0 as f64 / self.size_divisor,
            side: order.side,
            unspecified: row.unspecified,
            reduce_only: order.reduce_only,
            client_id: order.cloid,
            tif: row.tif,
        })
    }
}

impl Exchange {
    pub fn describe_spot_order(
        &self,
        accounts: &AccountState,
        row: SpotOrderView<'_>,
    ) -> Result<SpotDescription, OrderError> {
        let number = self.spot_number(row.asset, accounts)?;
        let symbol = match number {
            0 => "PURR/USDC".to_owned(),
            1..100_000_000 => format!("@{number}"),
            _ => format!("#{}", number - 100_000_000),
        };
        let price = self
            .spot_meta
            .pair_price_decimals(row.asset)
            .map_err(OrderError::Metadata)?;
        let size = self
            .spot_meta
            .pair_base_sz_decimals(row.asset)
            .map_err(OrderError::Metadata)?;
        Formatter {
            book: self.spot_orders.books.get(&row.asset),
            symbol,
            price_divisor: SIZE_DIVISORS[price as usize],
            size_divisor: SIZE_DIVISORS[size as usize],
        }
        .describe(row, &mut BTreeSet::new())
    }

    pub fn spot_removal_status(
        &self,
        accounts: &AccountState,
        removed: &SpotRemoval,
        kind: SpotOrderKind,
    ) -> Result<SpotStatus, OrderError> {
        let row = SpotOrderView {
            asset: removed.asset,
            order: &removed.order,
            tif: removed.tif,
            unspecified: removed.unspecified,
            kind,
        };
        Ok(SpotStatus {
            order: self.describe_spot_order(accounts, row)?,
            user: removed.order.user,
            time: removed.time,
            code: removed.code,
        })
    }

    /// 0x23f3de5 bypasses the event only for closing TWAP slices.
    pub fn spot_closure_status(
        &self,
        accounts: &AccountState,
        row: SpotOrderView<'_>,
        time: ExchangeTime,
    ) -> Result<Option<SpotStatus>, OrderError> {
        if row.kind == SpotOrderKind::TwapSlice {
            return Ok(None);
        }
        Ok(Some(SpotStatus {
            order: self.describe_spot_order(accounts, row)?,
            user: row.order.user,
            time,
            code: 1,
        }))
    }
}
