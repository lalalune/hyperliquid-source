//! What node #115 does to the orders and the positions of a perpetual market
//! that it halts, at `0x2bee760` after the insertion into the halted set:
//! every order leaves the books, and every position trades with the market
//! itself at the mark price. See RE-010-node115-halt-market-positions.
use crate::{
    clock::ExchangeTime,
    orchestrator::Exchange,
    perp_fill_margin::{FillParticipant, PerpFill},
    perp_fill_positions::AppliedPerpFill,
    perp_links::PerpClosings,
    perp_rest_risk::RestOverflow,
    trading::OrderError,
    Address,
};
use dex_registry::registry::Pdi;
use node115_assets::{OverflowSink, PerpAsset, Side};
use std::collections::BTreeSet;
use OrderError::InvalidLayout;

/// Status of an order that a halt closes (`R9D` of `0x58f49a0`).
pub const HALTED: u8 = 12;

/// The other side of the trades that close the positions.
pub const MARKET: Address = [0; 20];

/// The records of one halt, in the order in which #115 publishes them.
#[derive(Debug, Default, PartialEq)]
pub struct HaltedMarket {
    pub orders: PerpClosings,
    /// [`Exchange::credit_perp_fill`] takes each of them next.
    pub fills: Vec<(PerpFill, AppliedPerpFill)>,
}

impl Exchange {
    /// The `collect` step of [`Exchange::halt_market`]. An error leaves the
    /// state incomplete.
    pub fn close_halted_market(
        &mut self,
        asset: PerpAsset,
        time: ExchangeTime,
        sink: &mut impl OverflowSink,
        report: impl FnMut(RestOverflow),
    ) -> Result<HaltedMarket, OrderError> {
        let orders = self.close_market_orders(asset, time, sink, report)?;
        Ok(HaltedMarket { orders, fills: self.settle_market_positions(asset, time)? })
    }

    /// `0x58fa8c0`: owner by owner in the order of their addresses, and the
    /// orders of each by number, resting or not. Children do not go first.
    fn close_market_orders(
        &mut self,
        asset: PerpAsset,
        time: ExchangeTime,
        sink: &mut impl OverflowSink,
        mut report: impl FnMut(RestOverflow),
    ) -> Result<PerpClosings, OrderError> {
        let mut out = PerpClosings::default();
        let resting = self.perp_books.get(&asset).map_or(vec![], |book| book.open_orders());
        let mut orders: BTreeSet<_> = resting.iter().map(|order| (order.user, order.oid)).collect();
        for ((market, user), stored) in &self.open_orders.perp_stored {
            if *market == asset {
                orders.extend(stored.keys().map(|&oid| (*user, oid)));
            }
        }
        for (user, oid) in orders {
            let now_ms = self.block_time_ms;
            let rows = self.unlink_perp_orders(asset, now_ms, sink, |pass| pass.close(&user, oid, HALTED))?;
            self.close_perp_orders(asset, rows, time, &mut out, |_, _| Ok(()), &mut report)?;
        }
        if let Some(book) = self.perp_books.get_mut(&asset) {
            book.forget_owners();
        }
        Ok(out)
    }

    /// `0x4473440`: each open position trades with [`MARKET`], in the order of
    /// the addresses. Each trade takes an order number and costs no fee.
    fn settle_market_positions(
        &mut self,
        asset: PerpAsset,
        time: ExchangeTime,
    ) -> Result<Vec<(PerpFill, AppliedPerpFill)>, OrderError> {
        let pdi = Pdi(asset.pdi().0 as usize);
        let house = &self.dex_registry.get(pdi).map_err(|_| InvalidLayout)?.clearinghouse;
        let price = house.oracle_prices.get(asset.local_index() as usize);
        let price = price.and_then(|&price| u64::try_from(price).ok()).ok_or(OrderError::MissingOracle(asset))?;
        let open: Vec<(Address, i64)> = house
            .funding
            .accounts
            .iter()
            .filter_map(|(user, account)| Some((*user, account.positions.get(&asset.0)?.size)))
            .filter(|(_, size)| *size != 0)
            .collect();
        let mut fills = Vec::with_capacity(open.len());
        for (user, size) in open {
            let lots = size.unsigned_abs();
            // 0x44738c2 panics where the value has no room in the record.
            let notional = lots.checked_mul(price).filter(|&n| n < i64::MAX as u64).ok_or(InvalidLayout)?;
            let oid = self.next_order_id;
            self.next_order_id = oid.saturating_add(1);
            let side = |user, before| FillParticipant { user, before, oid, client_id: None, builder: None };
            let (owner, market) = (side(user, size), side(MARKET, -size));
            let (sides, taker_side) = if size < 0 {
                ([owner, market], Side::Bid)
            } else {
                ([market, owner], Side::Ask)
            };
            let fill = PerpFill { sides, asset, price, lots, notional, time, taker_side };
            let applied = self.settle_perp_position(&fill, usize::from(size > 0))?;
            fills.push((fill, applied));
        }
        if !fills.is_empty() {
            // 0x44896f0 makes this account when the first fill is published.
            let slot = self.dex_registry.get_mut(pdi).map_err(|_| InvalidLayout)?;
            slot.clearinghouse.make_position(MARKET, asset)?;
        }
        Ok(fills)
    }
}
