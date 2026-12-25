//! ID allocation at the two exits from ordinary limit admission on node #115.
//! See RE-010-node115-exchange-perp-order-ids.
use crate::{
    clock::ExchangeTime,
    orchestrator::Exchange,
    perp_pretrade::{limit_tif, PerpPretrade, PerpRiskOrder},
    placement::PlacementRequest,
    trading::OrderError,
    Address,
};
use action_wire::user::orders::Builder;
use dex_registry::registry::Pdi;
use node115_assets::{PerpAsset, Px, Side, Sz};
use node115_orderbook::{
    slab::OrderBuilder, tif_name_codec::Tif, InsertOrderRequest, OrderDescription,
};

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PerpBookOrder {
    pub oid: u64,
    pub order: PerpRiskOrder,
    pub builder: Option<OrderBuilder>,
}

impl PerpBookOrder {
    pub fn as_book_request(&self) -> InsertOrderRequest {
        let order = self.order;
        InsertOrderRequest {
            user: order.user,
            oid: self.oid,
            side: order.side,
            limit_px: Px(order.price),
            sz: Sz(order.lots),
            timestamp: order.timestamp,
            tif: order.tif,
            reduce_only: order.reduce_only,
            cloid: order.client_id,
            builder: self.builder.clone(),
        }
    }
}

/// Live order fields in the first of the two type-3 records appended at
/// 0x23eae9a. The second carries the absent-order marker.
#[derive(Clone, Debug, PartialEq)]
pub struct PerpRejection {
    pub oid: u64,
    pub user: Address,
    pub asset: PerpAsset,
    pub symbol: String,
    pub time: ExchangeTime,
    pub price: f64,
    pub size: f64,
    pub unspecified: bool,
    pub side: Side,
    pub reduce_only: bool,
    pub client_id: Option<[u8; 16]>,
    pub tif: Tif,
    pub description: OrderDescription,
    pub status: u8,
}

#[derive(Clone, Debug, PartialEq)]
pub enum PerpInsertion<T = PerpBookOrder> {
    Ready(T),
    Rejected {
        error: OrderError,
        event: PerpRejection,
        /// Makers that a crossing order unlinked before its rejection, with
        /// their statuses. 0x58fc770 emits these records before the
        /// rejection (RE-006-node115-whole-match-call).
        removals: Vec<crate::perp_removal::PerpRemoval>,
        statuses: Vec<crate::perp_status::PerpOrderStatus>,
        /// Linked stored orders that went with those makers.
        stored: Vec<crate::perp_links::PerpStoredClosing>,
    },
}

// Only the entries reached by ordinary limit admission at 0x5ee480.
pub(crate) fn rejection_status(error: OrderError) -> Result<u8, OrderError> {
    let code = match error {
        OrderError::Market { reason, .. } => reason ^ (1 << 63),
        OrderError::PerpMinimum { .. } | OrderError::MinimumNotional { .. } => 1,
        OrderError::PostOnlyCross { .. } => 6,
        _ => return Err(error),
    };
    Ok(match code {
        0 => 17,
        1 => 18,
        3..=6 => code as u8 + 16,
        8 => 23,
        11..=13 => code as u8 + 15,
        14..=17 => 29,
        18..=26 => code as u8 + 12,
        _ => return Err(error),
    })
}

/// The builder an order keeps (Core +0x58), copied from its request.
pub(crate) fn order_builder(b: &Builder) -> OrderBuilder {
    OrderBuilder {
        recipient: b.builder,
        fee: b.fee,
        shares: b.shares.iter().map(|s| (s.builder, s.share)).collect(),
    }
}

impl Exchange {
    /// Both accepted orders and exchange rejections consume the previous ID.
    /// A missing input or unsupported layout leaves the counter untouched.
    pub fn allocate_perp_limit(
        &mut self,
        request: &PlacementRequest<'_, PerpAsset>,
        inputs: PerpPretrade<'_>,
    ) -> Result<PerpInsertion, OrderError> {
        self.admit_perp_limit(request, inputs, |_, order| Ok(order))
    }

    pub(crate) fn admit_perp_limit<T>(
        &mut self,
        request: &PlacementRequest<'_, PerpAsset>,
        inputs: PerpPretrade<'_>,
        proceed: impl FnOnce(&mut Self, PerpBookOrder) -> Result<T, OrderError>,
    ) -> Result<PerpInsertion<T>, OrderError> {
        let mut oid = self.next_order_id;
        let checked = self.check_perp_limit(request, inputs).and_then(|order| {
            self.check_perp_caps(&order, inputs.context, |_| {})?;
            // 0x23ea7b6 owns the placement shares independently of the batch.
            let builder = request.builder.map(order_builder);
            let result = proceed(
                self,
                PerpBookOrder {
                    oid,
                    order,
                    builder,
                },
            );
            // 0x23ecaf0 already consumed the pending order's ID when
            // the outer rejection handler reads the counter at 0x23eaa98.
            if result.is_err() {
                oid = oid.saturating_add(1);
            }
            result
        });
        let result = match checked {
            Ok(ready) => PerpInsertion::Ready(ready),
            Err(error) => {
                let status = rejection_status(error)?;
                // 0x23eace8 uses the original row even after a reduce-only clamp.
                let row = request.order;
                let asset = row.asset;
                let tif = limit_tif(row.order_type)?;
                let meta = &self
                    .dex_registry
                    .get(Pdi(asset.pdi().0 as usize))
                    .map_err(|_| OrderError::InvalidLayout)?
                    .clearinghouse
                    .perp_meta;
                let price = meta
                    .px_to_f64(asset, Px(row.price))
                    .map_err(OrderError::Metadata)?;
                let size = meta
                    .sz_to_f64(asset, row.lots)
                    .map_err(OrderError::Metadata)?;
                let event = PerpRejection {
                    oid,
                    user: request.user,
                    asset,
                    symbol: meta.universe[asset.local_index() as usize].name.clone(),
                    time: inputs.context.now,
                    price,
                    size,
                    unspecified: row.lots == 0,
                    side: row.side,
                    reduce_only: row.reduce_only,
                    client_id: row.client_id,
                    tif,
                    description: if tif == Tif::FrontendMarket {
                        OrderDescription::Market
                    } else {
                        OrderDescription::Limit
                    },
                    status,
                };
                PerpInsertion::Rejected {
                    error,
                    event,
                    removals: vec![],
                    statuses: vec![],
                    stored: vec![],
                }
            }
        };
        self.next_order_id = oid.saturating_add(1);
        Ok(result)
    }
}
