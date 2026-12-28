//! Perpetual markets of the main DEX and the open-order margin of accounts.
//!
//! Blocks place and cancel resting orders through the reconstructed #115 order
//! path in `exchange`. This module stores what that path reads and writes, and
//! converts it to and from [`Exchange`]. Trades also need the state in
//! [`crate::trades`]. Without it, an order that would trade stops the block.

use std::collections::{BTreeMap, BTreeSet};

use action_wire::Address;
use action_wire::user::orders::{Builder, Grouping, Order, OrderId, OrderType, TimeInForce};
use chrono::{DateTime, Datelike, Timelike};
use clearinghouse::leverage_aggregate::{Row, User, Users};
use clearinghouse::margin_user_state::MarginTier;
use dex_registry::registry::Pdi;
use dex_registry::schema::DexMetadata;
use exchange::action_dispatch::aliases::{AliasRow, AliasTable};
use exchange::action_dispatch::checks::Market as FirstMarket;
use exchange::action_dispatch::order_batch::Batch;
use exchange::builder_fees::OrderAccounts;
use exchange::clock::ExchangeTime;
use exchange::orchestrator::{Exchange, PerpDexClearinghouse};
use exchange::perp_order_ids::PerpInsertion;
use exchange::perp_pretrade::PerpPretrade;
use exchange::perp_trade_limits::{TradeKind, TradeRequest, TradeTier};
use exchange::placement::{Placement, PlacementRequest};
use exchange::placement_gate::PlacementCounters;
use exchange::trading::{OrderContext, OrderError, OrderRisk};
use node115_assets::qtys::NoopOverflowSink;
use node115_assets::{PerpAsset, PerpAssetMeta, PerpMeta, Px, Side};
use node115_base::bucket_guard::BucketGuard;
use node115_orderbook::{Book, Books, OrderRecord, would_cross};
use node115_orderbook::matching::CancelError;
use vaults::deposit::PROTECTED_VAULT_SET_B;

use crate::spot_trades::{self, SPOT_ASSETS};
use crate::global_prices::{Opening, PriceLedger};
use crate::ledgers::{put, take};
use crate::leverage::Choice;
use crate::trades::{Held, Live, Trading, Venue, main_dex};

mod builder;
pub use builder::builder_from_json_core;

/// One perpetual of the main DEX. Its index in the list is its asset ID.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PerpMarket {
    pub name: String,
    pub sz_decimals: u8,
    pub margin_table: u32,
    /// In price units of 10^(decimals - 6) USD, as in the book. At +0 of the
    /// price row: funding, premiums and the gate of trade prices.
    pub oracle_px: u64,
    /// At +0x20: margins, trade sizes and the band of limit prices.
    pub mark_px: u64,
}

/// The markets that are at their open interest cap. Orders that would open a
/// position there are refused, and at times #115 cancels those far from the
/// price. See `RE-010-i3919-cap-markets-vote`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OiCaps {
    /// `assets_at_oi_cap` of the main DEX, `+0x3d0`. Only a `VoteGlobalAction`
    /// writes it.
    pub markets: BTreeSet<u64>,
    /// `cancel_aggressive_orders_at_open_interest_cap_guard`. #115 reads its
    /// period from the state file. With 0 nothing is cancelled.
    pub cancel_guard: BucketGuard,
}

impl Default for OiCaps {
    fn default() -> Self {
        Self { markets: BTreeSet::new(), cancel_guard: BucketGuard::new(0) }
    }
}

impl OiCaps {
    /// All zero bytes for the default.
    pub(crate) fn encode(&self) -> Vec<u8> {
        let mut out = Vec::new();
        put(&mut out, self.markets.iter().copied().collect::<Vec<_>>());
        put(&mut out, (self.cancel_guard.bucket_millis, self.cancel_guard.last_bucket));
        out
    }

    pub(crate) fn decode(input: &mut &[u8]) -> Result<Self, String> {
        let markets = take::<Vec<u64>>(input)?.into_iter().collect();
        let (bucket_millis, last_bucket) = take(input)?;
        Ok(Self { markets, cancel_guard: BucketGuard { bucket_millis, last_bucket } })
    }
}

/// Cancel the orders far from the oracle price in the markets at their cap
/// (`0x54ab437`). Trigger orders stay.
pub(crate) fn cancel_at_cap(ex: &mut Exchange) -> Result<(), String> {
    let caps = &main_dex(ex)?.order_caps;
    let price = |asset| caps.reference_prices.get(asset).map(|&price| (*asset, price));
    let markets: Option<Vec<_>> = caps.at_cap.iter().map(price).collect();
    for (asset, price) in markets.ok_or("no price for a market at its cap")? {
        ex.cancel_aggressive_perp_orders(asset, price, &mut NoopOverflowSink, |_| {})
            .map_err(|error| format!("order not removed: {error:?}"))?;
    }
    Ok(())
}

/// State of the perpetual order path. The default has no market.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct PerpLedger {
    pub markets: Vec<PerpMarket>,
    /// Tiers of each margin table, in ascending order of their lower bound.
    pub margin_tables: BTreeMap<u32, Vec<TradeTier>>,
    /// Largest distance of an order price from the oracle, as a fraction.
    pub price_band: f64,
    /// Cross balances in units of 10^-6 USD.
    pub balances: BTreeMap<Address, i64>,
    /// ID of the next order. A rejected order can use one too.
    pub next_order_id: u64,
    pub(crate) counters: PlacementCounters,
    open_orders: BTreeMap<Address, u64>,
    margin: Users,
    /// By account and market. Stored in a section of its own.
    pub(crate) leverages: BTreeMap<(Address, u64), Choice>,
    /// Stored in a section of its own.
    pub trading: Option<Trading>,
    /// Stored in a section of its own.
    pub oi_caps: OiCaps,
    /// Stored in a section of its own.
    pub prices: PriceLedger,
    /// Halted markets, `+0x4c8` of the main DEX. Stored in a section of its own.
    pub halted: BTreeSet<u64>,
}

type MarketRow = ((String, u8), (u32, (u64, u64)));
type TierRow = ((u64, u8), (u64, Option<u64>));
type LeverageRow = ((Address, u64), (bool, (u32, u32)));
type MarginRow = (u64, ((u64, (u64, u64)), ((u64, u64), (i64, u32))));

impl PerpLedger {
    /// All zero bytes for the default.
    pub(crate) fn encode(&self) -> Vec<u8> {
        let mut out = Vec::new();
        let markets = self.markets.iter().map(|m| {
            ((m.name.clone(), m.sz_decimals), (m.margin_table, (m.oracle_px, m.mark_px)))
        });
        put(&mut out, markets.collect::<Vec<MarketRow>>());
        let tables = self.margin_tables.iter().map(|(id, tiers)| {
            let tier = |t: &TradeTier| {
                let m = t.margin;
                ((m.lower_bound, m.max_leverage), (m.maintenance_deduction, t.cap))
            };
            (*id, tiers.iter().map(tier).collect())
        });
        put(&mut out, tables.collect::<Vec<(u32, Vec<TierRow>)>>());
        put(&mut out, self.price_band.to_bits());
        put(&mut out, self.balances.iter().map(|(u, n)| (*u, *n)).collect::<Vec<_>>());
        put(&mut out, (self.next_order_id, (self.counters.attempts, self.counters.successes)));
        put(&mut out, self.open_orders.iter().map(|(u, n)| (*u, *n)).collect::<Vec<_>>());
        let margin = self.margin.iter().map(|(user, state)| {
            let row = |(asset, r): (&u64, &Row)| {
                let ([bid, ask], [bid_lots, ask_lots]) = (r.side_values, r.side_quantities);
                (*asset, ((r.price, (bid, ask)), ((bid_lots, ask_lots), (r.size, r.leverage))))
            };
            (*user, (state.aggregate, state.assets.iter().map(row).collect()))
        });
        put(&mut out, margin.collect::<Vec<(Address, (u64, Vec<MarginRow>))>>());
        out
    }

    pub(crate) fn decode(input: &mut &[u8]) -> Result<Self, String> {
        let mut out = Self::default();
        for ((name, sz_decimals), (margin_table, (oracle_px, mark_px))) in
            take::<Vec<MarketRow>>(input)?
        {
            out.markets.push(PerpMarket { name, sz_decimals, margin_table, oracle_px, mark_px });
        }
        for (id, tiers) in take::<Vec<(u32, Vec<TierRow>)>>(input)? {
            let tier = |((lower_bound, max_leverage), (maintenance_deduction, cap))| TradeTier {
                margin: MarginTier { lower_bound, max_leverage, maintenance_deduction },
                cap,
            };
            out.margin_tables.insert(id, tiers.into_iter().map(tier).collect());
        }
        out.price_band = f64::from_bits(take(input)?);
        out.balances = take::<Vec<(Address, i64)>>(input)?.into_iter().collect();
        let (next_order_id, (attempts, successes)) = take(input)?;
        out.next_order_id = next_order_id;
        out.counters = PlacementCounters { attempts, successes };
        out.open_orders = take::<Vec<(Address, u64)>>(input)?.into_iter().collect();
        for (user, (aggregate, rows)) in take::<Vec<(Address, (u64, Vec<MarginRow>))>>(input)? {
            let row = |(asset, ((price, (bid, ask)), ((bid_lots, ask_lots), (size, leverage))))| {
                let (side_values, side_quantities) = ([bid, ask], [bid_lots, ask_lots]);
                (asset, Row { price, side_values, side_quantities, size, leverage })
            };
            let assets = rows.into_iter().map(row).collect();
            out.margin.insert(user, User { assets, aggregate });
        }
        Ok(out)
    }

    pub(crate) fn encode_halted(&self) -> Vec<u8> {
        let mut out = Vec::new();
        put(&mut out, self.halted.iter().copied().collect::<Vec<_>>());
        out
    }

    pub(crate) fn decode_halted(&mut self, input: &mut &[u8]) -> Result<(), String> {
        self.halted = take::<Vec<u64>>(input)?.into_iter().collect();
        if self.halted.last().is_some_and(|&asset| asset >= self.markets.len() as u64) {
            return Err("a halt of an unknown market".into());
        }
        Ok(())
    }

    pub(crate) fn encode_leverages(&self) -> Vec<u8> {
        let mut out = Vec::new();
        let row = |(key, c): (&_, &Choice)| (*key, (c.is_cross, (c.leverage, c.margin_table)));
        put(&mut out, self.leverages.iter().map(row).collect::<Vec<LeverageRow>>());
        out
    }

    pub(crate) fn decode_leverages(&mut self, input: &mut &[u8]) -> Result<(), String> {
        for (key, (is_cross, (leverage, margin_table))) in take::<Vec<LeverageRow>>(input)? {
            if leverage == 0 {
                return Err("a leverage of zero".into());
            }
            self.leverages.insert(key, Choice { is_cross, leverage, margin_table });
        }
        Ok(())
    }

    /// What `user` chose with `updateLeverage` for this market.
    pub fn leverage(&self, user: &Address, asset: u32) -> Option<Choice> {
        self.leverages.get(&(*user, asset.into())).copied()
    }

    /// The part of the position of `user` that is not in its leverage, also if the size is 0.
    pub(crate) fn held(&self, user: &Address, asset: u64) -> Option<Held> {
        let mut held = self.trading.as_ref()?.positions_of(user);
        held.find_map(|(market, held)| (market == asset).then_some(held))
    }

    /// Is `asset` a market of this ledger?
    pub(crate) fn lists(&self, asset: u32) -> bool {
        (asset as usize) < self.markets.len()
    }

    /// Run `operation` on an exchange with this state and the books of its
    /// markets, then store what the order path can change. `operation` finds
    /// only the books of other markets in `books`. An error leaves the state
    /// incomplete.
    pub(crate) fn with_exchange<R>(
        &mut self,
        books: &mut Books<u32>,
        operation: impl FnOnce(&mut Venue, &Self, &mut Books<u32>) -> Result<R, String>,
    ) -> Result<R, String> {
        let mut ex = Exchange::new();
        let mut house = PerpDexClearinghouse::default();
        let meta = |m: &PerpMarket| PerpAssetMeta {
            name: m.name.clone(),
            sz_decimals: m.sz_decimals,
            max_leverage: self.first_leverage(m).unwrap_or(0).into(),
        };
        house.perp_meta = PerpMeta::new(node115_assets::Pdi(0), self.markets.iter().map(meta).collect());
        for (index, market) in (0..).zip(&self.markets) {
            // `exchange` calls the word at +0x20 of a price row of #115 the
            // oracle price, but that is the mark price (`0x38e79bf`). The
            // oracle price is at +0 (`0x38e910f`). The order path refuses a
            // market without a positive mark price.
            house.oracle_prices.push(market.mark_px.try_into().unwrap_or(0));
            house.order_caps.reference_prices.insert(PerpAsset(index), market.oracle_px);
            house.margin.table_ids.push(market.margin_table);
            if let Some(book) = books.get_mut(&(index as u32)) {
                *ex.perp_books.entry_or_default(PerpAsset(index)) = std::mem::take(book);
            }
        }
        house.margin.trade_tiers = self.margin_tables.clone();
        house.order_caps.at_cap = self.oi_caps.markets.iter().copied().map(PerpAsset).collect();
        house.halted_perps = self.halted.iter().copied().map(PerpAsset).collect();
        house.margin.leverage_index = std::mem::take(&mut self.margin);
        for (user, balance) in &self.balances {
            house.funding.accounts.entry(*user).or_default().cross_balance = *balance;
        }
        for (&(user, asset), choice) in &self.leverages {
            let (position, terms) = choice.position();
            house.funding.accounts.entry(user).or_default().positions.insert(asset, position);
            house.margin.terms.insert((user, PerpAsset(asset)), terms);
        }
        // #115 divides by it also for a position of size 0, whose result it
        // does not change. `load` sets the one for other positions.
        house.margin.max_cross_leverage = u8::MAX;
        let prices = self.prices.load(&mut house);
        let live = match &self.trading {
            Some(trading) => trading.load(&mut ex, &mut house)?,
            None => Live::default(),
        };
        let main = DexMetadata::Main {
            asset_to_recent_oi: Vec::new(),
            override_max_oi_per_second: Vec::new(),
            reset_recent_oi_bucket_guard: Default::default(),
            assets_at_open_interest_cap: Default::default(),
        };
        ex.dex_registry.register_main(main, house).map_err(|e| format!("{e:?}"))?;
        ex.next_order_id = self.next_order_id;
        ex.placement_counters = self.counters;
        ex.open_orders.counts = std::mem::take(&mut self.open_orders);

        let mut venue = Venue { ex, live, prices, opening: Opening::default(), hlp_cancel: None };
        let result = operation(&mut venue, self, books);
        let store_result = if result.is_ok() {
            self.trading.as_mut().map_or(Ok(()), |trading| trading.store(&mut venue))
        } else {
            Ok(())
        };
        let Venue { mut ex, prices, hlp_cancel, .. } = venue;

        for index in 0..self.markets.len() as u64 {
            if let Some(book) = ex.perp_books.get_mut(&PerpAsset(index)) {
                *books.entry_or_default(index as u32) = std::mem::take(book);
            }
        }
        self.open_orders = ex.open_orders.counts;
        if let Ok(dex) = ex.dex_registry.get_mut(Pdi(0)) {
            self.margin = std::mem::take(&mut dex.clearinghouse.margin.leverage_index);
        }
        let result = result?;
        store_result?;
        self.prices.last_hlp_cancel = hlp_cancel.or(self.prices.last_hlp_cancel);
        self.next_order_id = ex.next_order_id;
        self.counters = ex.placement_counters;
        let house = &mut ex.dex_registry.get_mut(Pdi(0)).map_err(|e| format!("{e:?}"))?.clearinghouse;
        for (index, market) in (0..).zip(&mut self.markets).filter(|_| !prices.history.is_empty()) {
            market.oracle_px = house.order_caps.reference_prices[&PerpAsset(index)];
            market.mark_px = house.oracle_prices[index as usize] as u64;
        }
        self.prices.store(house, prices);
        self.oi_caps.markets = house.order_caps.at_cap.iter().map(|asset| asset.0).collect();
        self.halted = house.halted_perps.iter().map(|asset| asset.0).collect();
        self.balances =
            house.funding.accounts.iter().map(|(user, a)| (*user, a.cross_balance)).collect();
        for (user, account) in &house.funding.accounts {
            for (&asset, position) in &account.positions {
                if position.size != 0 && self.trading.is_none() {
                    return Err("a position without the state of trades".into());
                }
                let terms = house.margin.terms.get(&(*user, PerpAsset(asset)));
                let terms = terms.ok_or("a position without a leverage")?;
                let choice = Choice {
                    is_cross: position.margin_mode == 0,
                    leverage: terms.leverage,
                    margin_table: terms.table_id,
                };
                self.leverages.insert((*user, asset), choice);
            }
        }
        Ok(result)
    }

    /// Margin held by the resting orders of `user`, in units of 10^-6 USD.
    pub fn reserved_margin(&self, user: &Address) -> u64 {
        self.margin.get(user).map_or(0, |state| state.aggregate)
    }

    #[cfg(test)]
    pub(crate) fn order_margin(&mut self) -> &mut Users {
        &mut self.margin
    }

    #[cfg(test)]
    pub(crate) fn reserve(&mut self, user: Address, aggregate: u64) {
        self.margin.insert(user, User { assets: Default::default(), aggregate });
    }

    fn first_leverage(&self, market: &PerpMarket) -> Option<u8> {
        Some(self.margin_tables.get(&market.margin_table)?.first()?.margin.max_leverage)
    }

    /// The context of an order of `user`. An error refuses the block.
    pub(crate) fn order_context(&self, user: Address, time_ms: u64) -> Result<OrderContext, String> {
        if PROTECTED_VAULT_SET_B.contains(&user) {
            return Err("orders of a protected vault are not implemented".into());
        }
        self.context(user, time_ms).ok_or_else(|| "block time out of range".into())
    }

    /// What the order checks read for `user`. No market here has an account
    /// gate. [`Opening::apply`] adds the end of a post-only period.
    fn context(&self, user: Address, time_ms: u64) -> Option<OrderContext> {
        let risk = |market| OrderRisk {
            first_tier_leverage: self.first_leverage(market),
            account_gate: None,
        };
        let now = exchange_time(time_ms)?;
        Some(OrderContext {
            user,
            markets: (0..).map(PerpAsset).zip(self.markets.iter().map(risk)).collect(),
            band: self.price_band,
            account_mode: 0,
            now,
            activation_time: now,
            activation_counter: 0,
            counter: 0,
            base_counter: 0,
        })
    }
}

pub(crate) fn exchange_time(time_ms: u64) -> Option<ExchangeTime> {
    let at = DateTime::from_timestamp_millis(time_ms.try_into().ok()?)?;
    let date = l1_shared::daycount_date::node115_date_from_ce_days(at.num_days_from_ce());
    ExchangeTime::from_words([date, at.num_seconds_from_midnight(), at.nanosecond()])
}

/// The 56-byte row of arm 14 (`RE-010-node115-order-batch-handler`).
pub(crate) fn row(order: &Order) -> Option<[u8; 56]> {
    let OrderType::Limit(tif) = order.order_type else {
        return None;
    };
    let mut row = [0; 56];
    row[0] = match tif {
        TimeInForce::Alo => 0,
        TimeInForce::Ioc => 1,
        TimeInForce::Gtc => 2,
        TimeInForce::FrontendMarket => 3,
        TimeInForce::LiquidationMarket => 4,
    };
    row[9] = 2;
    row[16..24].copy_from_slice(&order.price.atoms().to_le_bytes());
    row[24..32].copy_from_slice(&order.size.atoms().to_le_bytes());
    row[32..36].copy_from_slice(&order.asset.to_le_bytes());
    if let Some(cloid) = order.cloid {
        row[36] = 1;
        row[37..53].copy_from_slice(&cloid);
    }
    row[53] = order.is_buy.into();
    row[54] = order.reduce_only.into();
    Some(row)
}

/// Read an order action that this engine can run.
pub(crate) fn batch(orders: &[Order], grouping: Grouping, builder: Option<Builder>) -> Result<Batch, &'static str> {
    // The first row selects the path. A later spot row is an error on this one.
    let first = orders.first().map_or(0, |order| order.asset);
    if SPOT_ASSETS.contains(&first) {
        return spot_trades::batch(orders, grouping, builder);
    }
    if grouping != Grouping::Na {
        return Err("order grouping is not implemented");
    }
    let rows = orders.iter().map(row).collect::<Option<_>>().ok_or("trigger orders are not implemented")?;
    Ok(Batch { first_market: FirstMarket::Perp(first as usize), rows, grouping, builder })
}

/// What the check of a builder fee (`0x59308b0`) reads besides the approvals.
#[derive(Debug)]
pub(crate) struct BuilderTerms {
    /// Whose approval counts: the owner of a sub-account (`+0x3ca0`), or else the user.
    pub owner: Address,
    /// The users that can get a share without an account of the main DEX. Only read for a
    /// builder with shares.
    pub spot_users: BTreeSet<Address>,
}

impl BuilderTerms {
    #[cfg(test)]
    pub fn of(owner: Address) -> Self {
        Self { owner, spot_users: BTreeSet::new() }
    }
}

/// Place a batch. `venue` has the approvals of builder fees.
/// The outer error refuses the block, and the inner one rejects
/// the whole action with its #115 tag. A placed order gives its ID.
pub(crate) fn place(
    venue: &mut Venue,
    ledger: &PerpLedger,
    user: Address,
    time_ms: u64,
    batch: &Batch,
    builders: &BuilderTerms,
) -> Result<Result<Vec<Result<u64, OrderError>>, u16>, String> {
    let context = venue.opening.apply(ledger.order_context(user, time_ms)?);
    let alias = [AliasRow { hash: 0, key: user, target: builders.owner }];
    let aliases = AliasTable { rows: &alias, controls: &[], buckets: &[], seeds: [0; 2] };
    let perp_users = match &batch.builder {
        Some(builder) if !builder.shares.is_empty() => {
            vec![main_dex(&mut venue.ex)?.funding.accounts.keys().copied().collect()]
        }
        _ => Vec::new(),
    };
    let accounts =
        OrderAccounts { aliases: &aliases, perp_users: &perp_users, spot_users: &builders.spot_users };
    let inputs = PerpPretrade { context: &context, priority_alo: false, risk_flag: false };
    let mut stop = None;
    let placed = venue.ex.submit_ordinary_perp_orders(
        batch,
        &context,
        &accounts,
        &mut venue.live,
        None,
        |ex, live, request| {
            execute(ex, live, request, inputs).unwrap_or_else(|reason| {
                stop.get_or_insert(reason);
                Err(OrderError::InvalidLayout)
            })
        },
    );
    if let Some(reason) = stop {
        return Err(reason);
    }
    let replies = match placed {
        Ok(batch) => batch.replies,
        Err(error) => return error.status().map(Err).ok_or_else(|| format!("{error:?}")),
    };
    // An error without a tag means missing state, not a decision of #115.
    if let Some(Err(error)) = replies.iter().find(|r| r.is_err_and(|e| e.status().is_none())) {
        return Err(format!("{error:?}"));
    }
    Ok(Ok(replies.into_iter().map(|reply| reply.map(|placed| placed.oid)).collect()))
}

/// Check one order, match it, hold the margin of the rest and put that in the
/// book. The outer error refuses the block.
pub(crate) fn execute(
    ex: &mut Exchange,
    live: &mut Live,
    request: &PlacementRequest<'_, PerpAsset>,
    inputs: PerpPretrade<'_>,
) -> Result<Result<Placement<PerpAsset>, OrderError>, String> {
    if live.trades() {
        return live.execute(ex, request, inputs);
    }
    let (bid, ask) = ex.perp_books.bbo(&request.order.asset);
    let opposite = if request.order.side == Side::Bid { ask } else { bid };
    let crosses = would_cross(request.order.side, Px(request.order.price), opposite);
    let staged = ex.stage_perp_limit(
        request,
        inputs,
        |ex, entry| {
            let order = entry.pending.order;
            let (lots, reduce_only) = (order.lots, order.reduce_only);
            ex.perp_trade_limits(TradeRequest {
                user: order.user,
                asset: order.asset,
                side: order.side,
                price: entry.price.0,
                kind: TradeKind::Resting { lots, reduce_only },
                fee_rate: 0.0,
                extra_balance: None,
            })
        },
        |_| {},
    );
    let entry = match staged {
        Ok(PerpInsertion::Rejected { error, .. }) => return Ok(Err(error)),
        // The open interest checks of a trade also need a window that is not
        // stored here, so the result can be an error already.
        _ if crosses => return Err("an order that trades is not implemented".into()),
        Ok(PerpInsertion::Ready(entry)) => entry,
        Err(error) => return Ok(Err(error)),
    };
    ex.insert_reserved_perp_rest(&entry, &mut NoopOverflowSink)
        .map_err(|error| format!("order not inserted: {error:?}"))?;
    Ok(Ok(Placement {
        oid: entry.pending.oid,
        client_id: entry.pending.order.client_id,
        fills: Vec::new(),
        check_resting_priority: false,
    }))
}

/// Does the order name a parent, peer or child that its book does not have for
/// this account? Trigger orders are kept elsewhere, without their links.
pub(crate) fn links_leave_the_book(book: &Book, order: &OrderRecord) -> bool {
    let mut links = order.parent_oid.iter().chain(&order.peer_oid).chain(&order.child_oids);
    links.any(|&oid| book.get_order(oid).is_none_or(|other| other.user != order.user))
}

/// Cancel one order and release its margin. The outer error refuses the block.
pub(crate) fn cancel(
    ex: &mut Exchange,
    user: &Address,
    asset: u32,
    id: OrderId,
) -> Result<Result<u64, CancelError>, String> {
    let asset = PerpAsset(asset.into());
    let order = ex.perp_books.get(&asset).and_then(|book| match id {
        OrderId::Numeric(oid) => book.get_order(oid),
        OrderId::Client(cloid) => book.get_order_by_cloid(user, cloid),
    });
    let oid = match order {
        Some(order) if &order.user == user => order.oid,
        Some(_) => return Ok(Err(CancelError::WrongOwner)),
        None => return Ok(Err(CancelError::NotFound)),
    };
    // `0x23cdb30` takes the children of the order too and clears the links to it.
    match ex.cancel_perp_order(asset, user, oid, &mut NoopOverflowSink, |_| {}) {
        Ok(Some(_)) => Ok(Ok(oid)),
        Ok(None) => Err("an order in the book was not removed".into()),
        Err(error) => Err(format!("order not removed: {error:?}")),
    }
}

#[cfg(test)]
impl PerpLedger {
    pub(crate) fn open_orders(&self) -> &BTreeMap<Address, u64> {
        &self.open_orders
    }

    pub(crate) fn open_orders_mut(&mut self) -> &mut BTreeMap<Address, u64> {
        &mut self.open_orders
    }

    pub(crate) fn sample() -> Self {
        let tier = |lower_bound, cap| TradeTier {
            margin: MarginTier { lower_bound, max_leverage: 80, maintenance_deduction: 81 },
            cap,
        };
        let row = Row {
            price: 82,
            side_values: [83, 84],
            side_quantities: [85, 86],
            size: -87,
            leverage: 88,
        };
        Self {
            markets: vec![PerpMarket {
                name: "BTC".into(),
                sz_decimals: 5,
                margin_table: 89,
                oracle_px: 90,
                mark_px: 91,
            }],
            margin_tables: [(89, vec![tier(0, None), tier(1, Some(92))])].into(),
            price_band: 0.5,
            balances: [([93; 20], -94)].into(),
            next_order_id: 95,
            counters: PlacementCounters { attempts: 96, successes: 97 },
            open_orders: [([98; 20], 99)].into(),
            margin: [([93; 20], User { assets: [(0, row)].into(), aggregate: 100 })].into(),
            leverages: [
                (([93; 20], 0), Choice { is_cross: false, leverage: 101, margin_table: 89 }),
                (([94; 20], 0), Choice { is_cross: true, leverage: 102, margin_table: 103 }),
            ]
            .into(),
            trading: Some(Trading::sample()),
            halted: [0].into(),
            oi_caps: OiCaps {
                markets: [0].into(),
                cancel_guard: BucketGuard { bucket_millis: 104, last_bucket: 105 },
            },
            prices: PriceLedger::sample(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sub_accounts::SubAccounts;
    use crate::usd;
    use action_wire::user::orders::Quantity;
    use clearinghouse::spot_clearinghouse::SpotClearinghouse;

    const NOW: u64 = 1_735_689_600_000;
    const USER: Address = [1; 20];

    fn order(is_buy: bool, price: u64, cloid: Option<[u8; 16]>) -> Order {
        Order {
            asset: 0,
            is_buy,
            price: Quantity::from_atoms(price * 10_000).unwrap(),
            size: Quantity::from_atoms(1_000_000_000).unwrap(),
            reduce_only: false,
            order_type: OrderType::Limit(TimeInForce::Gtc),
            cloid,
        }
    }

    /// One market at 1 USD with 10x leverage, and 1.5 USD for `USER`.
    fn ledger() -> PerpLedger {
        let mut perps = PerpLedger::sample();
        perps.markets[0] = PerpMarket {
            name: "ABC".into(),
            sz_decimals: 2,
            margin_table: 50,
            oracle_px: 10_000,
            mark_px: 10_000,
        };
        let margin = MarginTier { lower_bound: 0, max_leverage: 10, maintenance_deduction: 0 };
        perps.margin_tables = [(50, vec![TradeTier { margin, cap: None }])].into();
        perps.balances = [(USER, 1_500_000)].into();
        (perps.open_orders, perps.margin, perps.leverages) = Default::default();
        perps.halted.clear();
        perps.trading = None;
        perps
    }

    #[test]
    fn cancelled_orders_return_their_margin() {
        let (mut perps, mut books) = (ledger(), Books::new());
        let mut run = |perps: &mut PerpLedger, orders: &[Order]| {
            let batch = batch(orders, Grouping::Na, None).unwrap();
            perps.with_exchange(&mut books, |ex, perps, _| place(ex, perps, USER, NOW, &batch, &BuilderTerms::of(USER)))
        };
        // Each order is 10 USD and holds 1 USD. The second has no margin left.
        let reason = OrderError::Market { external: 0, reason: 1 << 63 | 3 };
        let bid = order(true, 10_000, Some([7; 16]));
        assert_eq!(run(&mut perps, &[bid, order(true, 10_000, None)]), Ok(Ok(vec![Ok(95), Err(reason)])));
        assert_eq!(perps.reserved_margin(&USER), 1_000_000);
        assert_eq!(perps.open_orders, [(USER, 1)].into());

        let mut undo = |perps: &mut PerpLedger, user: Address, id| {
            perps.with_exchange(&mut books, |ex, _, _| cancel(ex, &user, 0, id))
        };
        assert_eq!(undo(&mut perps, [2; 20], OrderId::Numeric(95)), Ok(Err(CancelError::WrongOwner)));
        assert_eq!(undo(&mut perps, [2; 20], OrderId::Client([7; 16])), Ok(Err(CancelError::NotFound)));
        assert_eq!(perps.reserved_margin(&USER), 1_000_000);
        assert_eq!(undo(&mut perps, USER, OrderId::Client([7; 16])), Ok(Ok(95)));
        assert_eq!(undo(&mut perps, USER, OrderId::Numeric(95)), Ok(Err(CancelError::NotFound)));
        assert_eq!((perps.reserved_margin(&USER), perps.open_orders[&USER]), (0, 0));

        let mut run = |perps: &mut PerpLedger, orders: &[Order]| {
            let batch = batch(orders, Grouping::Na, None).unwrap();
            perps.with_exchange(&mut books, |ex, perps, _| place(ex, perps, USER, NOW, &batch, &BuilderTerms::of(USER)))
        };
        assert_eq!(run(&mut perps, &[order(true, 10_000, None)]), Ok(Ok(vec![Ok(98)])));
    }

    #[test]
    fn the_margin_of_resting_orders_cannot_leave() {
        let (mut perps, mut books) = (ledger(), Books::new());
        let mut spot = SpotClearinghouse::default();
        let batch = batch(&[order(true, 10_000, None)], Grouping::Na, None).unwrap();
        perps.with_exchange(&mut books, |ex, perps, _| place(ex, perps, USER, NOW, &batch, &BuilderTerms::of(USER))).unwrap().unwrap();
        // 1.5 USD, of which the order holds 1.
        let mut withdraw = |perps: &mut PerpLedger, amount| {
            perps.with_exchange(&mut books, |ex, _, _| {
                let house = &mut ex.dex_registry.get_mut(Pdi(0)).unwrap().clearinghouse;
                usd::class_transfer(house, &mut spot, &SubAccounts::default(), USER, amount, false)
            })
        };
        assert_eq!(withdraw(&mut perps, "0.500001"), Ok(Err(0x34)));
        assert_eq!(perps.balances[&USER], 1_500_000);
        assert_eq!(withdraw(&mut perps, "0.5"), Ok(Ok(())));
        assert_eq!(withdraw(&mut perps, "0.000001"), Ok(Err(0x34)));
        assert_eq!((perps.balances[&USER], perps.reserved_margin(&USER)), (1_000_000, 1_000_000));
        assert_eq!(spot.user_balance(&USER, 0).total, 50_000_000);
    }
}
