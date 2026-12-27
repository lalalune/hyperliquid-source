//! `modify` and `batchModify`: replace a resting perpetual order.
//!
//! #115 removes the old order first and then places the new one, which gets an
//! ID of its own. If the placement fails, the old order stays removed.

use std::collections::BTreeMap;

use action_wire::Address;
use action_wire::user::orders::{Modification, OrderId};
use exchange::action_dispatch::accounts::AccountState;
use exchange::action_dispatch::selection::{ActionView, DispatchError, SelectorState};
use exchange::perp_modify::{ModifyLinks, ModifyOld, ModifyRemoved, ModifyTarget, PerpModifyError};
use exchange::perp_pretrade::PerpPretrade;
use exchange::placement::PlacementRequest;
use exchange::trading::OrderError;
use node115_assets::qtys::NoopOverflowSink;

use crate::perp_ledger::{self, PerpLedger};
use crate::trades::Venue;
use crate::usd;

/// The tag words of router arms 2 and 12.
const BATCH_MODIFY: u64 = 0x86 + 2;
const MODIFY: u64 = 0x86 + 12;

/// Takes the place of `TAG_MARKET` if the new order is not placed.
const TAG_NOT_PLACED: u16 = 0x3d;
const TAG_NO_MARKET: u16 = 0x64;
const TAG_MARKET: u16 = 0xc8;

#[derive(Debug)]
pub(crate) struct Request {
    rows: Vec<(OrderId, [u8; 56])>,
    /// Place the new order also if there is no old one, and without the limits
    /// on its time in force. The `a` of the action.
    always: bool,
    pub is_batch: bool,
}

impl Request {
    pub fn new(rows: &[Modification], always: bool, is_batch: bool) -> Result<Self, &'static str> {
        if rows.iter().any(|row| (10_000..110_000).contains(&row.order.asset)) {
            return Err("spot orders are not implemented");
        }
        let rows = rows.iter().map(|row| Some((row.oid, perp_ledger::row(&row.order)?)));
        let rows = rows.collect::<Option<_>>().ok_or("trigger orders are not implemented")?;
        Ok(Self { rows, always, is_batch })
    }

    pub fn ids(&self) -> impl Iterator<Item = &OrderId> {
        self.rows.iter().map(|(id, _)| id)
    }

    pub fn len(&self) -> usize {
        self.rows.len()
    }

    /// 0x2c0a101 reads the replacement's flag. At 0x2c12161 the batch
    /// length error precedes the restriction check, even for a mixed batch.
    pub fn bypasses_restriction(&self) -> bool {
        (self.is_batch && self.rows.len() > 10_000) || self.rows.iter().all(|(_, order)| order[0x36] != 0)
    }

    /// `0x36c5680`: arm 12, and for arm 2 the list `0x41d5d10`.
    pub fn is_post_only(&self) -> bool {
        (1..=10_000).contains(&self.rows.len()) && self.rows.iter().all(|(_, order)| order[0] == 0 && order[9] == 2)
    }

    /// The asset of each new order.
    pub fn assets(&self) -> impl Iterator<Item = u32> + '_ {
        self.rows.iter().map(|(_, order)| u32::from_le_bytes(order[32..36].try_into().expect("four bytes")))
    }

    /// The checks of the dispatcher, on all rows before the first one runs.
    fn admit(&self, user: Address, markets: usize) -> Result<Result<(), u16>, String> {
        let mut rows = Vec::with_capacity(self.rows.len() * 80);
        for (id, order) in &self.rows {
            let mut key = [0; 24];
            match id {
                OrderId::Numeric(oid) => key[8..16].copy_from_slice(&oid.to_le_bytes()),
                OrderId::Client(cloid) => {
                    key[0] = 1;
                    key[1..17].copy_from_slice(cloid);
                }
            }
            rows.extend(key);
            rows.extend(order);
        }
        let mut bytes = [0; 0x60];
        let action = if self.is_batch {
            bytes[..8].copy_from_slice(&BATCH_MODIFY.to_le_bytes());
            bytes[0x18..0x20].copy_from_slice(&(self.rows.len() as u64).to_le_bytes());
            bytes[0x20] = self.always.into();
            ActionView { rows: &rows, ..ActionView::inline(&bytes) }
        } else {
            bytes[..8].copy_from_slice(&MODIFY.to_le_bytes());
            bytes[8..0x58].copy_from_slice(&rows);
            bytes[0x58] = self.always.into();
            ActionView::inline(&bytes)
        };
        let (accounts, selector) = (&mut AccountState::default(), SelectorState::default());
        let decimals = BTreeMap::new();
        match usd::admitted(accounts, action, user, &selector, markets, decimals, |_, _, _| Ok(())) {
            Err(DispatchError::AssetOutOfRange(_)) => Ok(Err(TAG_NO_MARKET)),
            other => usd::tagged(other),
        }
    }
}

/// One new order ID or rejection for each row. A failed row does not stop the
/// others. The outer error refuses the block, and the inner one is the tag of
/// an action that runs no row.
pub(crate) fn run(
    venue: &mut Venue,
    ledger: &PerpLedger,
    user: Address,
    time_ms: u64,
    request: &Request,
) -> Result<Result<Vec<Result<u64, OrderError>>, u16>, String> {
    if let Err(tag) = request.admit(user, ledger.markets.len())? {
        return Ok(Err(tag));
    }
    let mut results = Vec::with_capacity(request.rows.len());
    for (id, order) in &request.rows {
        let result = replace(venue, ledger, user, time_ms, *id, order, request.always)?;
        // An error without a tag means missing state, not a decision of #115.
        if let Err(error) = result
            && error.status().is_none()
        {
            return Err(format!("{error:?}"));
        }
        results.push(result);
    }
    Ok(Ok(results))
}

/// `0x555f0d0`
fn replace(
    venue: &mut Venue,
    ledger: &PerpLedger,
    user: Address,
    time_ms: u64,
    id: OrderId,
    row: &[u8; 56],
    always: bool,
) -> Result<Result<u64, OrderError>, String> {
    let context = venue.opening.apply(ledger.order_context(user, time_ms)?);
    let mut order = match venue.prepare_perp_order(row, &context) {
        Ok(order) => order,
        Err(error) => return Ok(Err(error)),
    };

    // `0x58f9900` looks in the book of the new order only. The rules are those
    // of `Exchange::perp_modify_target`, compared with whole calls of
    // `0x555d440` in RE-006-i3915-modify-whole-call.
    let target = match id {
        OrderId::Numeric(oid) => ModifyTarget::Oid(oid),
        OrderId::Client(cloid) => ModifyTarget::Client(cloid),
    };
    let mut links = ModifyLinks::default();
    match venue.perp_modify_target(&user, target, &mut order, always) {
        Ok(None) => {}
        // The venue keeps no stored trigger orders.
        Ok(Some(ModifyOld::Stored(_))) => return Err("stored trigger orders are not kept here".into()),
        Ok(Some(ModifyOld::Resting(oid))) => {
            let book = venue.perp_books.get(&order.asset).ok_or("no book of an order")?;
            if book.get_order(oid).is_some_and(|old| perp_ledger::links_leave_the_book(book, old)) {
                return Err("modifying an order with these links is not implemented".into());
            }
            // Only this order goes. Its links pass to the new one.
            let old = venue
                .cancel_perp_rest(order.asset, &user, oid, &mut NoopOverflowSink, |_| {})
                .map_err(|error| format!("order not removed: {error:?}"))?;
            links = venue.detach_modified_perp(order.asset, &user, &ModifyRemoved::Resting(old));
        }
        Err(PerpModifyError::Unsupported(what)) => return Err(what.into()),
        Err(error) => return Ok(Err(OrderError::Status(error.status().expect("a tag")))),
    }

    // Straight to `0x5591630`: unlike an `order`, this is not counted and does
    // not update the margin table of the account.
    let inputs = PerpPretrade { context: &context, priority_alo: false, risk_flag: false };
    let request = PlacementRequest { index: 0, user, order: &order, builder: None, bid: 0 };
    Ok(match perp_ledger::execute(&mut venue.ex, &mut venue.live, &request, inputs)? {
        Ok(placed) => {
            // An order that traded in full takes over no links.
            if venue.perp_books.get(&order.asset).is_some_and(|book| book.get_order(placed.oid).is_some()) {
                venue.relink_modified_perp(order.asset, user, &links, placed.oid);
            }
            Ok(placed.oid)
        }
        Err(error) => {
            // `0x555e1f0`
            for child in links.children.into_iter().filter(|_| error.status().is_some()) {
                venue
                    .cancel_perp_order(order.asset, &user, child, &mut NoopOverflowSink, |_| {})
                    .map_err(|error| format!("order not removed: {error:?}"))?;
            }
            Err(if error.status() == Some(TAG_MARKET) { OrderError::Status(TAG_NOT_PLACED) } else { error })
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::perp_ledger::PerpMarket;
    use action_wire::user::orders::{Grouping, Order, OrderType, Quantity, TimeInForce};
    use clearinghouse::margin_user_state::MarginTier;
    use exchange::perp_trade_limits::TradeTier;
    use node115_assets::Side;
    use node115_assets::qtys::{Px, Sz};
    use node115_orderbook::Books;
    use node115_orderbook::matching::{InsertOrderRequest, UnboundedRiskOracle};
    use node115_orderbook::relations::link_peers;
    use node115_orderbook::slab::OrderBuilder;
    use node115_orderbook::tif_name_codec::Tif;

    const NOW: u64 = 1_735_689_600_000;
    const USER: Address = [1; 20];
    const OTHER: Address = [2; 20];
    const CLOID: [u8; 16] = [7; 16];

    type Rows = Result<Result<Vec<Result<u64, OrderError>>, u16>, String>;

    struct State {
        perps: PerpLedger,
        books: Books<u32>,
    }

    impl State {
        /// Two markets at 1 USD with 10x leverage. `USER` has 1.5 USD, and a bid
        /// for 10 USD with the ID 95 that holds 1 USD.
        fn new() -> Self {
            let mut perps = PerpLedger::default();
            let market = |name: &str| PerpMarket {
                name: name.into(),
                sz_decimals: 2,
                margin_table: 50,
                oracle_px: 10_000,
                mark_px: 10_000,
            };
            perps.markets = vec![market("ABC"), market("DEF")];
            let margin = MarginTier { lower_bound: 0, max_leverage: 10, maintenance_deduction: 0 };
            perps.margin_tables = [(50, vec![TradeTier { margin, cap: None }])].into();
            perps.price_band = 0.5;
            perps.balances = [(USER, 1_500_000), (OTHER, 5_000_000)].into();
            perps.next_order_id = 95;
            let mut state = Self { perps, books: Books::new() };
            state.place(USER, Order { cloid: Some(CLOID), ..order(true, 10_000, 1_000) });
            state
        }

        fn place(&mut self, user: Address, order: Order) {
            let batch = perp_ledger::batch(&[order], Grouping::Na, false).unwrap();
            let placed = self.perps.with_exchange(&mut self.books, |ex, perps, _| {
                perp_ledger::place(ex, perps, user, NOW, &batch)
            });
            placed.unwrap().unwrap()[0].unwrap();
        }

        fn modify(&mut self, user: Address, rows: &[(u64, Order)], always: bool) -> Rows {
            let rows: Vec<_> = rows
                .iter()
                .map(|&(oid, order)| Modification { oid: OrderId::Numeric(oid), order })
                .collect();
            self.run(user, &Request::new(&rows, always, true).unwrap())
        }

        fn run(&mut self, user: Address, request: &Request) -> Rows {
            self.perps.with_exchange(&mut self.books, |ex, perps, _| run(ex, perps, user, NOW, request))
        }

        /// ID, price, size and time in force of each order in the first market.
        fn orders(&self) -> Vec<(u64, u64, u64, Option<Tif>)> {
            let book = self.books.get(&0);
            let orders = book.map_or(Vec::new(), |book| book.open_orders());
            orders.iter().map(|o| (o.oid, o.limit_px.0, o.sz.0, o.tif)).collect()
        }
    }

    /// A price in units of 10^-4 USD and a size in lots of 0.01.
    fn order(is_buy: bool, price: u64, lots: u64) -> Order {
        Order {
            asset: 0,
            is_buy,
            price: Quantity::from_atoms(price * 10_000).unwrap(),
            size: Quantity::from_atoms(lots * 1_000_000).unwrap(),
            reduce_only: false,
            order_type: OrderType::Limit(TimeInForce::Gtc),
            cloid: None,
        }
    }

    fn tif(tif: TimeInForce, order: Order) -> Order {
        Order { order_type: OrderType::Limit(tif), ..order }
    }

    fn one(tag: u16) -> Rows {
        Ok(Ok(vec![Err(OrderError::Status(tag))]))
    }

    const FIRST: (u64, u64, u64, Option<Tif>) = (95, 10_000, 1_000, Some(Tif::Gtc));

    #[test]
    fn the_old_order_returns_its_margin_before_the_new_one_takes_any() {
        let mut state = State::new();
        let counters = state.perps.counters;
        // 1.4 USD of margin. Both orders together need 2.4, and there is 1.5.
        assert_eq!(state.modify(USER, &[(95, order(true, 10_000, 1_400))], false), Ok(Ok(vec![Ok(96)])));
        // `Gtc` becomes `Alo`.
        assert_eq!(state.orders(), [(96, 10_000, 1_400, Some(Tif::Alo))]);
        assert_eq!(state.perps.reserved_margin(&USER), 1_400_000);
        assert_eq!(state.perps.counters, counters);
        // The client ID did not move to the new order.
        let id = OrderId::Client(CLOID);
        let row = Modification { oid: id, order: order(true, 10_000, 1_000) };
        assert_eq!(state.run(USER, &Request::new(&[row], false, false).unwrap()), one(0x3b));
    }

    #[test]
    fn a_client_id_names_the_old_order_and_can_be_used_again() {
        let mut state = State::new();
        let new = Order { cloid: Some(CLOID), ..order(true, 9_900, 1_100) };
        let row = Modification { oid: OrderId::Client(CLOID), order: new };
        let request = Request::new(&[row], false, false).unwrap();
        assert_eq!(state.run(OTHER, &request), one(0x3b));
        assert_eq!(state.run(USER, &request), Ok(Ok(vec![Ok(96)])));
        assert_eq!(state.run(USER, &request), Ok(Ok(vec![Ok(97)])));
        assert_eq!(state.orders(), [(97, 9_900, 1_100, Some(Tif::Alo))]);
    }

    #[test]
    fn a_new_order_that_fails_still_costs_the_old_one() {
        // Too much margin.
        let mut state = State::new();
        assert_eq!(state.modify(USER, &[(95, order(true, 10_000, 2_000))], false), one(0x3d));
        assert_eq!((state.orders(), state.perps.reserved_margin(&USER)), (vec![], 0));

        // It would trade, which `Alo` forbids.
        let mut state = State::new();
        state.place(OTHER, order(false, 10_100, 1_000));
        let cross = [(95, order(true, 10_100, 1_000))];
        assert_eq!(state.modify(USER, &cross, false), one(0x3d));
        assert_eq!(state.orders(), [(96, 10_100, 1_000, Some(Tif::Gtc))]);

        // With `a` it stays `Gtc`, and trades are not implemented.
        let mut state = State::new();
        state.place(OTHER, order(false, 10_100, 1_000));
        let refused = state.modify(USER, &cross, true).unwrap_err();
        assert_eq!(refused, "an order that trades is not implemented");
    }

    #[test]
    fn an_order_that_cannot_be_replaced_stays() {
        let mut state = State::new();
        let same = order(true, 10_000, 1_000);
        for (user, oid, new, tag) in [
            (USER, 94, same, 0x3b),
            (OTHER, 95, same, 0x3b),
            // The book of the other market does not have it.
            (USER, 95, Order { asset: 1, ..same }, 0x3b),
            (USER, 95, order(false, 10_000, 1_000), 0x3c),
            (USER, 95, Order { reduce_only: true, ..same }, 0x3c),
            (USER, 95, tif(TimeInForce::Ioc, same), 0x3c),
            (USER, 95, tif(TimeInForce::FrontendMarket, same), 0x3c),
            // The new order is checked before the old one is looked up.
            (USER, 94, Order { price: Quantity::from_atoms(1).unwrap(), ..same }, 0x69),
            (USER, 95, order(true, 4_000, 3_000), 0x63),
        ] {
            let result = state.modify(user, &[(oid, new)], false).unwrap().unwrap();
            assert_eq!(result[0].map_err(OrderError::status), Err(Some(tag)), "{new:?}");
        }
        // Not `0x3d`: this is not the placement.
        let reason = OrderError::Market { external: 0, reason: 1 << 63 };
        assert_eq!(state.modify(USER, &[(95, order(true, 100_001, 1_000))], false), Ok(Ok(vec![Err(reason)])));
        assert_eq!((state.orders(), state.perps.next_order_id), (vec![FIRST], 96));
        assert_eq!(state.perps.reserved_margin(&USER), 1_000_000);
    }

    #[test]
    fn with_a_the_new_order_needs_no_old_one() {
        let mut state = State::new();
        let new = order(true, 9_900, 1_100);
        assert_eq!(state.modify(OTHER, &[(95, new)], true), Ok(Ok(vec![Ok(96)])));
        assert_eq!(state.orders(), [FIRST, (96, 9_900, 1_100, Some(Tif::Gtc))]);
        // Side and reduce-only count all the same, the time in force does not.
        assert_eq!(state.modify(USER, &[(95, order(false, 10_000, 1_000))], true), one(0x3c));
        assert_eq!(state.modify(USER, &[(95, tif(TimeInForce::Ioc, new))], true), one(0x3d));
        assert_eq!(state.orders().len(), 1);
    }

    #[test]
    fn links_and_builder_fees_refuse_the_block() {
        let fee = OrderBuilder { recipient: OTHER, fee: 1, shares: vec![] };
        for (builder, linked, reason) in [
            (Some(fee), false, "builder fees on orders are not implemented"),
            (None, true, "modifying an order with these links is not implemented"),
        ] {
            let mut state = State::new();
            let request = InsertOrderRequest {
                oid: 50,
                user: USER,
                side: Side::Bid,
                limit_px: Px(9_000),
                sz: Sz(2_000),
                tif: Tif::Gtc,
                reduce_only: false,
                timestamp: NOW,
                cloid: None,
                builder,
            };
            let (risk, sink) = (&mut UnboundedRiskOracle::default(), &mut NoopOverflowSink);
            state.books.insert_order(0, request, risk, sink).unwrap();
            if linked {
                // The peer is not in the book.
                link_peers(state.books.get_mut(&0).unwrap(), &USER, 50, 96);
            }
            let refused = state.modify(USER, &[(50, order(true, 9_000, 2_000))], false);
            assert_eq!(refused.unwrap_err(), reason);
        }
    }

    #[test]
    fn rows_run_in_order_after_a_check_of_all() {
        let mut state = State::new();
        let new = |price| order(true, price, 1_100);
        let far = Order { asset: 2, ..new(9_900) };
        assert_eq!(state.modify(USER, &[(95, new(9_900)), (95, far)], false), Ok(Err(0x64)));
        assert_eq!(state.modify(USER, &vec![(95, new(9_900)); 10_001], false), Ok(Err(0x158)));
        assert_eq!(state.orders(), [FIRST]);
        assert_eq!(state.modify(USER, &[], false), Ok(Ok(vec![])));

        let rows = [(95, new(9_900)), (95, new(9_800)), (96, new(9_700))];
        let missing = Err(OrderError::Status(0x3b));
        assert_eq!(state.modify(USER, &rows, false), Ok(Ok(vec![Ok(96), missing, Ok(97)])));
        assert_eq!(state.orders(), [(97, 9_700, 1_100, Some(Tif::Alo))]);
    }
}
