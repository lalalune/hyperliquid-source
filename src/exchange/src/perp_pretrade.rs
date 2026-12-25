//! Prepared limit orders through the risk call at 0x23ecabc.
//! See RE-010-node115-exchange-perp-pretrade on node #115.
use crate::{
    orchestrator::Exchange,
    perp_match_entry::PerpMatchEntry,
    perp_order_ids::PerpInsertion,
    perp_trade_limits::TradeRequest,
    placement::{Placement, PlacementRequest},
    placement_accounts::{external_perp, AccountMarket},
    trading::{valid_tick, OrderContext, OrderError, PreparedType},
    Address,
};
use action_dispatch::{
    account_preparation::Book,
    selection::{Admission, HandlerContext},
};
use dex_registry::registry::Pdi;
use node115_assets::{PerpAsset, Px, Side};
use node115_orderbook::{
    tif_name_codec::Tif, would_cross, MAX_SIGNED_NOTIONAL_PRODUCT, MIN_ORDER_NOTIONAL_THRESHOLD,
    SYSTEM_USER_EE, SYSTEM_USER_FF,
};

/// Configuration at insertion time. The account mode lives at +0xb99.
#[derive(Clone, Copy, Debug)]
pub struct PerpPretrade<'a> {
    pub context: &'a OrderContext,
    /// +0xa70 permits non-reduce-only priority ALO.
    pub priority_alo: bool,
    /// +0xb98 forwarded as byte 47 to 0x44868f0.
    pub risk_flag: bool,
}

/// Live fields passed to the clearinghouse, with the time and identifiers
/// retained by the book. The order ID has yet to be allocated.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct PerpRiskOrder {
    pub asset: PerpAsset,
    pub user: Address,
    pub lots: u64,
    pub price: u64,
    pub side: Side,
    pub immediate: bool,
    pub crosses: bool,
    pub risk_flag: bool,
    pub reduce_only: bool,
    pub tif: Tif,
    pub timestamp: u64,
    pub client_id: Option<[u8; 16]>,
    pub bid: u32,
}

pub(crate) fn limit_tif(kind: PreparedType) -> Result<Tif, OrderError> {
    Ok(match kind {
        PreparedType::Limit(0) => Tif::Alo,
        PreparedType::Limit(1) => Tif::Ioc,
        PreparedType::Limit(2) => Tif::Gtc,
        PreparedType::Limit(3) => Tif::FrontendMarket,
        PreparedType::Limit(4) => Tif::LiquidationMarket,
        _ => return Err(OrderError::InvalidLayout),
    })
}

/// The engine's order value tests (0x59028c9..0x59029e9): the product at the
/// order's own price must fit, and the one at the price it would match at must
/// reach $10, except for two system users. `matched` is the best opposite
/// price of a crossing order.
pub(crate) fn check_minimum(
    asset: PerpAsset,
    user: &Address,
    lots: u64,
    price: Px,
    matched: Option<Px>,
) -> Result<(), OrderError> {
    let minimum = OrderError::PerpMinimum {
        external: external_perp(asset),
        limit_bits: 10.0_f64.to_bits(),
    };
    let checked = |price: Px| {
        price
            .0
            .checked_mul(lots)
            .filter(|&v| v <= MAX_SIGNED_NOTIONAL_PRODUCT)
            .ok_or(minimum)
    };
    checked(price)?;
    if checked(matched.unwrap_or(price))? <= MIN_ORDER_NOTIONAL_THRESHOLD
        && *user != SYSTEM_USER_FF
        && *user != SYSTEM_USER_EE
    {
        return Err(minimum);
    }
    Ok(())
}

impl Exchange {
    /// 0x23ea310 -> 0x23ebea0. The first account check and halt lookup
    /// repeat after batch validation, before reading the opposing price.
    pub fn check_perp_limit(
        &self,
        request: &PlacementRequest<'_, PerpAsset>,
        inputs: PerpPretrade<'_>,
    ) -> Result<PerpRiskOrder, OrderError> {
        let context = inputs.context;
        let row = request.order;
        let asset = row.asset;
        let user = request.user;
        if user != context.user || row.price == 0 || (!row.reduce_only && row.lots == 0) {
            return Err(OrderError::InvalidLayout);
        }
        let tif = limit_tif(row.order_type)?;
        let house = &self
            .dex_registry
            .get(Pdi(asset.pdi().0 as usize))
            .map_err(|_| OrderError::InvalidLayout)?
            .clearinghouse;
        let rejection = |code| asset.rejection((1u64 << 63) | code);
        if house.halted_perps.contains(&asset) {
            return Err(rejection(23));
        }
        let risk = context
            .markets
            .get(&asset)
            .ok_or(OrderError::MissingRisk(asset))?;
        if risk.account_gate.is_some_and(|gate| !gate.enabled) {
            match context.account_mode {
                0 => return Err(rejection(22)),
                1 if !row.reduce_only => return Err(rejection(21)),
                _ => {}
            }
        }

        let (bid, ask) = self.perp_books.bbo(&asset);
        let opposite = match row.side {
            Side::Bid => ask,
            Side::Ask => bid,
        };
        let crosses = would_cross(row.side, Px(row.price), opposite);
        let immediate = matches!(tif, Tif::Ioc | Tif::FrontendMarket | Tif::LiquidationMarket);
        let meta = &house.perp_meta;
        if tif == Tif::Alo && crosses {
            let bits = |px: Option<Px>| {
                meta.px_to_f64(asset, px.unwrap_or(Px(0)))
                    .map(f64::to_bits)
                    .map_err(OrderError::Metadata)
            };
            return Err(OrderError::PostOnlyCross {
                external: external_perp(asset),
                bid_bits: bits(bid)?,
                ask_bits: bits(ask)?,
            });
        }
        if immediate && !crosses {
            return Err(rejection(8));
        }
        if request.bid != 0 {
            match tif {
                Tif::Ioc => {}
                Tif::Alo if inputs.priority_alo => {
                    if row.reduce_only {
                        return Err(rejection(26));
                    }
                }
                _ => return Err(rejection(25)),
            }
        }

        let position = house
            .funding
            .accounts
            .get(&user)
            .and_then(|account| account.positions.get(&asset.0))
            .map_or(0, |pos| pos.size);
        let closing = match row.side {
            Side::Bid => position < 0,
            Side::Ask => position > 0,
        };
        let size = position.unsigned_abs();
        let lots = if row.reduce_only {
            if !closing {
                return Err(rejection(5));
            }
            if row.lots == 0 {
                size
            } else {
                row.lots.min(size)
            }
        } else {
            row.lots
        };
        let decimals = meta.sz_decimals(asset).map_err(OrderError::Metadata)?;
        if !valid_tick(row.price, decimals) {
            return Err(rejection(0));
        }
        // 0x44881b0 tests the signed position against the entire effective
        // size. A partial close still passes through both product checks.
        let exact_close = (immediate || row.reduce_only) && closing && lots == size;
        if !exact_close {
            let matched = opposite.filter(|_| crosses);
            check_minimum(asset, &user, lots, Px(row.price), matched)?;
        }
        Ok(PerpRiskOrder {
            asset,
            user,
            lots,
            price: row.price,
            side: row.side,
            immediate,
            crosses,
            risk_flag: inputs.risk_flag,
            reduce_only: row.reduce_only,
            tif,
            timestamp: context.now.unix_millis(),
            client_id: row.client_id,
            bid: request.bid,
        })
    }

    /// Carry market errors and their payloads through account restoration.
    /// The continuation starts at the first match or after a successful
    /// resting margin reservation. It must not reserve that margin again.
    pub fn place_perp_limit<B: Book>(
        &mut self,
        request: &PlacementRequest<'_, PerpAsset>,
        admission: &mut Admission<'_>,
        handler: &HandlerContext,
        book: &mut B,
        inputs: PerpPretrade<'_>,
        execute: impl FnOnce(
            &mut Self,
            &mut Admission<'_>,
            &mut B,
            PerpMatchEntry,
        ) -> Result<Placement<PerpAsset>, OrderError>,
    ) -> Result<Placement<PerpAsset>, OrderError> {
        self.with_placement_account(request, admission, handler, book, |ex, gate, book| match ex
            .stage_perp_limit(
                request,
                inputs,
                |exchange, entry| exchange.perp_trade_limits(TradeRequest::resting(entry)),
                |_| {},
            )? {
            PerpInsertion::Ready(entry) => {
                let oid = entry.pending.oid;
                let mut placement = execute(ex, gate, book, entry)?;
                placement.oid = oid;
                Ok(placement)
            }
            PerpInsertion::Rejected { error, .. } => Err(error),
        })
    }
}
