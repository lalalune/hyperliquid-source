//! Type-3 ordinary order descriptions shared by removal and closure.
//! RE-010-node115-exchange-perp-description, node #115 at 0x23db9b0.
use crate::{clock::ExchangeTime, perp_links::PerpChildStatus, perp_removal::PerpRemoval, trading::OrderError, Address};
use node115_assets::{PerpAsset, PerpMeta, Side, Sz};
use node115_orderbook::{tif_name_codec::Tif, InsertOrderRequest, OrderDescription};

/// A resting or incoming order. The original order time
/// belongs to the description, while the event time belongs to the record.
#[derive(Debug, Clone, PartialEq)]
pub struct PerpOrderStatus {
    pub user: Address,
    pub asset: PerpAsset,
    pub symbol: String,
    pub oid: u64,
    pub timestamp: u64,
    pub time: ExchangeTime,
    pub description: OrderDescription,
    pub tif: Tif,
    pub side: Side,
    pub price: f64,
    pub size: f64,
    pub original_size: f64,
    pub unspecified: bool,
    pub reduce_only: bool,
    pub client_id: Option<[u8; 16]>,
    pub status: u8,
    /// Orders its child list still names (RE-006-i3915-linked-orders).
    pub children: Vec<PerpChildStatus>,
}

impl PerpOrderStatus {
    /// The request supplied here contains the original size at slot +0xe8.
    /// The caller adds the children, if any.
    pub fn describe(
        meta: &PerpMeta,
        asset: PerpAsset,
        request: &InsertOrderRequest,
        remaining: Sz,
        unspecified: bool,
        time: ExchangeTime,
        status: u8,
    ) -> Result<Self, OrderError> {
        let price = meta
            .px_to_f64(asset, request.limit_px)
            .map_err(OrderError::Metadata)?;
        let size = meta
            .sz_to_f64_zero_fast(asset, remaining.0)
            .map_err(OrderError::Metadata)?;
        let original_size = meta
            .sz_to_f64_zero_fast(asset, request.sz.0)
            .map_err(OrderError::Metadata)?;
        let symbol = meta
            .universe
            .get(asset.local_index() as usize)
            .ok_or(OrderError::InvalidLayout)?
            .name
            .clone();
        // Admitted liquidation orders have a market description. The
        // earlier rejection path constructs its own description tag.
        let description = match request.tif {
            Tif::FrontendMarket | Tif::LiquidationMarket => OrderDescription::Market,
            _ => OrderDescription::Limit,
        };
        Ok(Self {
            user: request.user,
            asset,
            symbol,
            oid: request.oid,
            timestamp: request.timestamp,
            time,
            description,
            tif: request.tif,
            side: request.side,
            price,
            size,
            original_size,
            unspecified,
            reduce_only: request.reduce_only,
            client_id: request.cloid,
            status,
            children: vec![],
        })
    }

    pub(crate) fn removed(
        meta: &PerpMeta,
        removal: &PerpRemoval,
        tif: Tif,
        unspecified: bool,
        time: ExchangeTime,
    ) -> Result<Self, OrderError> {
        let row = &removal.order;
        let request = InsertOrderRequest {
            user: row.user,
            oid: row.oid,
            side: row.side,
            limit_px: row.limit_px,
            sz: row.orig_sz,
            tif,
            reduce_only: row.reduce_only,
            timestamp: row.timestamp,
            cloid: row.cloid,
            builder: row.builder.clone(),
        };
        Self::describe(
            meta,
            removal.asset,
            &request,
            row.sz,
            unspecified,
            time,
            removal.code,
        )
    }
}
