//! Limit orders on spot pairs, and what their fills count.
//!
//! The order path of `exchange` has the checks of `0x2d40ae0`, the gate of
//! `0x2c6b3b0`, the matching of `0x23f0a80` and the settlement of `0x3c0c8b0`.
//! This module gives it the pairs, balances and books of the ledgers, stores
//! what it changes, and refuses what was not compared with #115.
//! Evidence: `RE-010-i3919-spot-orders-in-blocks`.

use std::collections::{BTreeMap, BTreeSet};

use action_wire::Address;
use action_wire::user::orders::{Builder, Grouping, Order};
use clearinghouse::spot_clearinghouse::SpotClearinghouse;
use chrono::{Datelike, NaiveDate};
use exchange::action_dispatch::aliases::AliasTable;
use exchange::action_dispatch::checks::Market;
use exchange::action_dispatch::order_batch::Batch;
use exchange::action_dispatch::schedule_cancel::Volume;
use exchange::assets::{SpotAsset, SpotMeta, SpotPairMeta, SpotTokenMeta, Token};
use exchange::builder_fees::OrderAccounts;
use exchange::spot_fill_events::SpotPlacement;
use exchange::spot_orders::SpotOrderState;
use exchange::trading::{OrderContext, OrderError};
use node115_assets::Px;
use node115_assets::qtys::NoopOverflowSink;
use node115_daycount_date::node115_date_from_ce_days;
use node115_fees::selection::WINDOW_DAYS;
use node115_orderbook::{Book, BookKind, Books};

use crate::ledgers::{put, take};
use crate::perp_ledger::row;
use crate::quote_tokens::QuoteTokenState;
use crate::spot_deployment::SpotMarketInputs;
use crate::spot_orders::FIRST_SPOT_ASSET;
use crate::trades::Venue;

/// The external IDs of spot pairs. Outcomes start at 100,000,000.
pub(crate) const SPOT_ASSETS: std::ops::Range<u32> = FIRST_SPOT_ASSET..110_000;
/// `0x46aa570`: a pair that does not exist.
const TAG_NO_PAIR: u16 = 0x195;
/// `0x46aa570`: a perpetual market that does not exist.
const TAG_NO_MARKET: u16 = 0x64;
/// `0x2c28f60`: the spot market is off.
const TAG_SPOT_OFF: u16 = 0x108;

/// Two volumes in units of 0.01 USD: with and without the factor of the quote token.
type Sums = (u64, u64);
/// 1970-01-01 in days of the common era.
const UNIX_DAY: i32 = 719_163;

fn native_date(date: NaiveDate) -> u32 {
    node115_date_from_ce_days(date.num_days_from_ce()) as u32
}

/// Stored in a section of its own.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SpotTrades {
    /// The pairs with a row at `+0x3fc8`. #115 refuses the orders of other pairs
    /// that trade against token 0 (`0x2c6b51c`). In blocks only a new outcome adds one.
    pub open_pairs: BTreeSet<u64>,
    /// Spot user `+0x40` and `+0x48`.
    pub volumes: BTreeMap<Address, Sums>,
    /// Spot user `+0x20`: as a maker and as a taker, by native date.
    pub days: BTreeMap<(Address, u32), (u64, u64)>,
    /// `+0x550`, by native date.
    pub totals: BTreeMap<u32, Sums>,
}

impl SpotTrades {
    /// All zero bytes for the default.
    pub(crate) fn encode(&self) -> Vec<u8> {
        let mut out = Vec::new();
        put(&mut out, self.open_pairs.iter().copied().collect::<Vec<_>>());
        put(&mut out, self.volumes.iter().map(|(k, v)| (*k, *v)).collect::<Vec<_>>());
        put(&mut out, self.days.iter().map(|(k, v)| (*k, *v)).collect::<Vec<_>>());
        put(&mut out, self.totals.iter().map(|(k, v)| (*k, *v)).collect::<Vec<_>>());
        out
    }

    pub(crate) fn decode(input: &mut &[u8]) -> Result<Self, String> {
        Ok(Self {
            open_pairs: take::<Vec<u64>>(input)?.into_iter().collect(),
            volumes: take::<Vec<(Address, Sums)>>(input)?.into_iter().collect(),
            days: take::<Vec<((Address, u32), Sums)>>(input)?.into_iter().collect(),
            totals: take::<Vec<(u32, Sums)>>(input)?.into_iter().collect(),
        })
    }

    /// Whether there are trades in the days that the fees of `today` or the reply `userFees` count.
    pub(crate) fn count_for_fees(&self, today: i32) -> bool {
        let first = NaiveDate::from_num_days_from_ce_opt(today.saturating_sub(WINDOW_DAYS as i32) + UNIX_DAY);
        self.totals.keys().any(|&date| first.is_none_or(|first| date >= native_date(first)))
    }

    /// Put the volumes where the actions of a block read them.
    pub(crate) fn lend(&mut self, venue: &mut Venue) {
        let volume = |(user, (scaled, raw))| (user, Volume { scaled, raw });
        venue.ex.open_orders.volumes.spot = std::mem::take(&mut self.volumes).into_iter().map(volume).collect();
    }

    /// The reverse of `lend`.
    pub(crate) fn take_back(&mut self, venue: &mut Venue) {
        let volumes = std::mem::take(&mut venue.ex.open_orders.volumes.spot);
        self.volumes = volumes.into_iter().map(|(user, v)| (user, (v.scaled, v.raw))).collect();
    }
}

/// Read an order action whose first row is a spot order.
pub(crate) fn batch(orders: &[Order], grouping: Grouping, builder: Option<Builder>) -> Result<Batch, &'static str> {
    if grouping != Grouping::Na {
        return Err("order grouping on spot pairs is not implemented");
    }
    if builder.is_some() {
        return Err("a builder fee on a spot order is not implemented");
    }
    let rows = orders.iter().map(row).collect::<Option<_>>().ok_or("trigger orders are not implemented")?;
    let first = orders.first().map_or(0, |order| order.asset - FIRST_SPOT_ASSET);
    Ok(Batch { first_market: Market::Spot(first as usize), rows, grouping, builder })
}

/// The assets of the rows, in their order.
pub(crate) fn assets(batch: &Batch) -> impl Iterator<Item = u32> + '_ {
    batch.rows.iter().map(|row| u32::from_le_bytes(row[32..36].try_into().expect("four bytes")))
}

/// What `0x27848b0` says of the markets of the rows. The outer error refuses the block.
pub(crate) fn select(batch: &Batch, pairs: usize, perps: usize) -> Result<Result<(), u16>, String> {
    for asset in assets(batch) {
        if SPOT_ASSETS.contains(&asset) {
            if (asset - FIRST_SPOT_ASSET) as usize >= pairs {
                return Ok(Err(TAG_NO_PAIR));
            }
        } else if asset >= 100_000_000 {
            return Err("an order of an outcome is not implemented".into());
        } else if asset as usize >= perps {
            return Ok(Err(TAG_NO_MARKET));
        }
    }
    Ok(Ok(()))
}

/// What a batch reads and changes.
pub(crate) struct Spot<'a> {
    pub trades: &'a mut SpotTrades,
    pub market: &'a SpotMarketInputs,
    pub quotes: &'a QuoteTokenState,
    pub balances: &'a mut SpotClearinghouse,
    pub books: &'a mut Books<u32>,
    /// The prices at `+0x318`.
    pub prices: &'a BTreeMap<usize, u64>,
}

impl Spot<'_> {
    /// The pairs of a batch. An error names what was not compared with #115.
    fn pairs(&self, batch: &Batch, has_class: impl Fn(&Address) -> bool) -> Result<BTreeSet<usize>, String> {
        let pairs: BTreeSet<_> = assets(batch)
            .filter(|asset| SPOT_ASSETS.contains(asset))
            .map(|asset| (asset - FIRST_SPOT_ASSET) as usize)
            .collect();
        self.market.check_rows(self.balances)?;
        for &index in &pairs {
            let pair = self.market.pairs.pairs[index];
            if pair.quote != 0 {
                return Err("an order of a spot pair without USDC is not implemented".into());
            }
            if self.quotes.status.contains_key(&pair.base) {
                return Err("an order of a spot pair of two quote tokens is not implemented".into());
            }
            if self.market.outcome_fixed.contains(&pair.base) || self.market.outcome_links.contains_key(&pair.base) {
                return Err("an order of the token of an outcome is not implemented".into());
            }
            let orders = self.books.get(&(FIRST_SPOT_ASSET + index as u32)).map_or_else(Vec::new, Book::open_orders);
            for order in &orders {
                if order.builder.is_some() {
                    return Err("a builder fee on a spot order is not implemented".into());
                }
                if order.parent_oid.is_some() || order.peer_oid.is_some() || !order.child_oids.is_empty() {
                    return Err("spot orders with links are not implemented".into());
                }
                if has_class(&order.user) {
                    return Err("a spot order of an account with a class is not implemented".into());
                }
            }
        }
        Ok(pairs)
    }

    fn meta(&self) -> SpotMeta {
        let pair = |p: &crate::spot_pairs::SpotPair| SpotPairMeta { base: Token(p.base as u64), quote: Token(p.quote as u64) };
        let token = |t: &clearinghouse::spot_clearinghouse::SpotTokenSpec| SpotTokenMeta {
            sz_decimals: t.sz_decimals,
            wei_decimals: t.wei_decimals,
        };
        SpotMeta::new(
            self.market.pairs.pairs.iter().map(pair).collect(),
            self.balances.tokens.iter().map(token).collect(),
        )
    }

    /// Place a batch whose markets are known. The outer error refuses the block, and the
    /// inner one rejects the whole action with its #115 tag. A placed order gives its ID.
    pub(crate) fn place(
        &mut self,
        venue: &mut Venue,
        context: &OrderContext,
        batch: &Batch,
        has_class: impl Fn(&Address) -> bool,
    ) -> Result<Result<Vec<Result<u64, OrderError>>, u16>, String> {
        if self.market.switched_off {
            return Ok(Err(TAG_SPOT_OFF));
        }
        if !venue.live.trades() {
            return Err("spot orders need the state of trades".into());
        }
        if has_class(&context.user) {
            return Err("a spot order of an account with a class is not implemented".into());
        }
        let pairs = self.pairs(batch, has_class)?;
        let mut state = SpotOrderState {
            placement_pairs: self.trades.open_pairs.iter().copied().map(SpotAsset).collect(),
            quote_halted: self.quotes.status.iter().map(|(&token, &status)| (Token(token as u64), status != 0)).collect(),
            ..SpotOrderState::default()
        };
        for (token, row) in self.market.pairs.tokens.iter().enumerate() {
            if let Some(user) = row.deployer {
                state.deployer_shares.insert(Token(token as u64), (user, row.deployer_trading_fee_share));
            }
        }
        for &index in &pairs {
            let live = self.books.get_mut(&(FIRST_SPOT_ASSET + index as u32)).map(std::mem::take);
            let book = live.unwrap_or_else(|| {
                let mut book = Book::new_with_kind(BookKind::Spot);
                book.set_last_trade_px(Px(self.market.pairs.books[index].px));
                book
            });
            state.books.insert(SpotAsset(index as u64), book);
        }
        state.volumes.daily = std::mem::take(&mut self.trades.days).into_iter().map(|(key, (a, b))| (key, [a, b])).collect();
        state.volumes.totals = std::mem::take(&mut self.trades.totals)
            .into_iter()
            .map(|(day, (scaled, raw))| (day, Volume { scaled, raw }))
            .collect();
        let meta = std::mem::replace(&mut venue.ex.spot_meta, self.meta());
        let state = std::mem::replace(&mut venue.ex.spot_orders, state);
        let prices = self.prices.iter().map(|(&token, &price)| (Token(token as u64), price)).collect();
        let prices = std::mem::replace(&mut venue.ex.token_prices, prices);
        std::mem::swap(venue.live.spot(), self.balances);

        let result = run(venue, context, batch);

        std::mem::swap(venue.live.spot(), self.balances);
        venue.ex.token_prices = prices;
        venue.ex.spot_meta = meta;
        let state = std::mem::replace(&mut venue.ex.spot_orders, state);
        for (pair, book) in state.books {
            let asset = FIRST_SPOT_ASSET + pair.0 as u32;
            let untouched = book.open_orders().is_empty() && book.last_trade_px() == Some(Px(self.market.pairs.books[pair.0 as usize].px));
            // The pair itself tells the price of a book that nothing was put in.
            if self.books.get(&asset).is_some() || !untouched {
                *self.books.entry_or_default(asset) = book;
            }
        }
        self.trades.days = state.volumes.daily.into_iter().map(|(key, [a, b])| (key, (a, b))).collect();
        self.trades.totals = state.volumes.totals.into_iter().map(|(day, v)| (day, (v.scaled, v.raw))).collect();
        result
    }
}

fn run(venue: &mut Venue, context: &OrderContext, batch: &Batch) -> Result<Result<Vec<Result<u64, OrderError>>, u16>, String> {
    // Only a builder fee and a priority need the owner of the account.
    let aliases = AliasTable { rows: &[], controls: &[], buckets: &[], seeds: [0; 2] };
    let accounts = OrderAccounts { aliases: &aliases, perp_users: &[], spot_users: &BTreeSet::new() };
    let mode = venue.live.mode();
    let mut stop = None;
    let placed = venue.ex.submit_spot_orders(batch, context, &accounts, &mut venue.live, None, |ex, live, request| {
        let sink = &mut NoopOverflowSink;
        let accounts = live.account_state();
        let done = ex
            .place_spot_order(request, context, accounts, &mut BTreeMap::new(), mode, false, sink)
            .and_then(|mut placement: SpotPlacement| {
                ex.settle_spot_events(accounts, &mut placement, mode, sink)?;
                Ok(placement.reply)
            });
        done.unwrap_or_else(|error| {
            stop.get_or_insert(error);
            Err(error)
        })
    });
    if let Some(error) = stop {
        return Err(format!("spot order: {error:?}"));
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
