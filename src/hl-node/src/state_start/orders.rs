//! The open orders of a #115 state file, and their cancels.
//!
//! The orders stay in the form of the file: slab slots with links, levels, index
//! maps and their order. So a file written after a cancel has the bytes that #115
//! writes. This covers the books of the first perpetual DEX and the spot books.
//!
//! What a cancel changes, besides the order, its level and the indexes of its book:
//!
//! - children go first, then the order leaves its parent and its peer;
//! - `ust.no`, the count of open orders of the account;
//! - for a resting perpetual order, the row of the open order tracker. It gives
//!   back the *original* size and takes the present mark price, position and
//!   leverage;
//! - for a resting spot order, the hold of its *remaining* size, and `scl.pmr`;
//! - `uaR`, which gets the asset;
//! - `ctr.tc` for each row of a request and `ctr.sc` for each that was found.
//!
//! Index maps lose an entry by `swap_remove`. A freed slot is the next one to use.
//!
//! Evidence: `research/work-items/RE-012-i11358-state-file-cancels`.

use std::collections::{BTreeMap, BTreeSet};
use std::num::NonZeroI64;

use action_wire::Address;
use action_wire::user::orders::OrderId;
use clearinghouse::oracle_close::{OpenOrderAssetRow, open_order_row_margin};
use node115_abci::state::named_checkpoint_typed::clearing::{
    AssetOrders, Clearinghouse, Leverage, OpenOrderTracker,
};
use node115_abci::state::named_checkpoint_typed::exchange::{SeqMap, Side};
use node115_abci::state::named_checkpoint_typed::open_orders::OpenOrders;
use node115_abci::state::named_checkpoint_typed::spot::{
    Book, BookOrder, Books, Entry, LevelKey, PriorityKey, Relationships, Untriggered,
};
use node115_abci::state::named_checkpoint_typed::{NamedCheckpoint, Restriction};
use node115_abci::state::state_records::User;
use node115_abci::state::state_trackers::Px;
use node115_orderbook::matching::CancelError;

use crate::ledgers::{put, take};
use crate::spot_orders::FIRST_SPOT_ASSET;

/// Spot assets are from 10,000. From here on are those of other DEXes and outcomes.
const FIRST_OTHER_ASSET: u32 = 100_000;
/// The first asset above the main DEX, and one that no DEX has.
const TAG_NO_PERP: u16 = 0x64;
pub(crate) const TAG_NO_SPOT: u16 = 0x195;
const MAX_DEFAULT_LEVERAGE: u32 = 20;

/// A book of this state.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Place {
    Perp(usize),
    Spot(usize),
}

/// What the cancel of a perpetual order reads.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Market {
    mark: u64,
    /// Of an account without a position.
    leverage: u32,
}

/// What the cancel of a spot order reads.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Pair {
    base: u64,
    quote: u64,
    /// Wei of the base token in one lot.
    lot: u64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Orders {
    open: OpenOrders,
    /// Rounded Locus msc.apw for levels with priority state. Older local ledgers
    /// do not carry the window and cannot resume an active priority queue.
    pub(crate) priority_ms: Option<u64>,
    markets: Vec<Market>,
    pairs: Vec<Pair>,
    /// Size and leverage, for the accounts with orders.
    positions: BTreeMap<(Address, u64), (i64, u32)>,
    /// The holds of spot balances, for the accounts with orders.
    holds: BTreeMap<(Address, u64), u64>,
    /// `ust.no`, without the zeros.
    counts: BTreeMap<Address, u64>,
    /// Token and account of `frozen_users`.
    frozen: BTreeSet<(u64, Address)>,
    /// Accounts with orders on another DEX.
    elsewhere: BTreeSet<Address>,
    /// Account and token of each balance that got a hold back.
    released: BTreeSet<(Address, u64)>,
    /// Account and book of each order that went.
    touched: BTreeSet<(Address, (bool, u64))>,
    /// Rows of cancel requests, and those of them that found an order.
    requested: u64,
    cancelled: u64,
}

fn swap_remove<T, K: PartialEq>(map: &mut SeqMap<T, K>, key: &K) -> Option<T> {
    let at = map.0.iter().position(|(k, _)| k == key)?;
    Some(map.0.swap_remove(at).1)
}

fn get<'a, T, K: PartialEq>(map: &'a SeqMap<T, K>, key: &K) -> Option<&'a T> {
    map.0.iter().find(|(k, _)| k == key).map(|(_, value)| value)
}

fn get_mut<'a, T, K: PartialEq>(map: &'a mut SeqMap<T, K>, key: &K) -> Option<&'a mut T> {
    map.0.iter_mut().find(|(k, _)| k == key).map(|(_, value)| value)
}

fn slot(book: &mut Book, key: Option<u64>) -> Result<&mut Entry, String> {
    let key = key.and_then(|key| usize::try_from(key).ok());
    key.and_then(|key| book.bod.entries.get_mut(key)).ok_or_else(|| "a slot of a book is missing".into())
}

fn resting(book: &mut Book, key: Option<u64>) -> Result<&mut BookOrder, String> {
    match slot(book, key)? {
        Entry::Occupied(order) => Ok(order),
        Entry::Vacant(_) => Err("a link of a book leads to a free slot".into()),
    }
}

/// The links of an order of `user`, resting or stored.
fn links<'a>(book: &'a mut Book, user: &User, oid: u64) -> Result<Option<&'a mut Relationships>, String> {
    if let Some(&key) = get(&book.oid_to_key, &oid) {
        let order = resting(book, Some(key))?;
        return Ok((order.user == *user).then_some(&mut order.core.relationships));
    }
    let stored = book.user_states.get_mut(user).and_then(|state| state.untriggered.get_mut(&oid));
    Ok(stored.map(|order| match order {
        Untriggered::Trigger(order) => &mut order.core.relationships,
        Untriggered::Trailing(order) => &mut order.core.relationships,
    }))
}

/// Take a resting order out of its level, the slab and the indexes.
fn unlink(
    book: &mut Book,
    order: &BookOrder,
    key: u64,
    now_ms: u64,
    priority_ms: Option<u64>,
) -> Result<(), String> {
    const BROKEN: &str = "a level of a book does not fit its orders";
    let price = i64::try_from(order.core.limit_px.0.get()).map_err(|_| BROKEN)?;
    let (half, price) = if order.core.side == Side::B { (0, -price) } else { (1, price) };
    let price = LevelKey(NonZeroI64::new(price).ok_or(BROKEN)?);
    // The expiry pass precedes unlinking, so it must see the original links.
    // See PriorityLevelQueue::expire_priority and RE-012-i11358-state-priority-cancel.
    let level = book.halfs[half].levels.get_mut(&price).ok_or(BROKEN)?;
    if let Some(delay) = priority_ms {
        let due = |time: u64| time.saturating_add(delay) <= now_ms;
        let mut crossed = 0;
        while let Some(slot) = level.z {
            let index = usize::try_from(slot).map_err(|_| BROKEN)?;
            let Some(Entry::Occupied(row)) = book.bod.entries.get(index) else {
                return Err(BROKEN.into());
            };
            if !due(row.core.timestamp) {
                break;
            }
            crossed += 1;
            if crossed > level.summary.count || crossed > book.bod.entries.len() as u64 {
                return Err(BROKEN.into());
            }
            level.z = row.next_key;
        }
        if crossed != 0 {
            level.priorities.clear();
            level.queue.clear();
        } else {
            // Expired entries can refer to already cancelled orders. Only a
            // live entry takes the better-ranked prefix out of the index.
            let mut expired = 0;
            for entry in &level.queue {
                let t = &entry.time;
                if !due(super::millis((t.date.packed, t.seconds_of_day, t.nanoseconds))?) {
                    break;
                }
                expired += 1;
                if level.priorities.remove(&entry.key).is_some() {
                    while level.priorities.first_key_value().is_some_and(|(k, _)| k < &entry.key) {
                        level.priorities.pop_first();
                    }
                }
            }
            level.queue.drain(..expired);
        }
        // The time queue keeps the removed order until expiry. The sorted
        // index loses only the exact (rate, oid) pair, which may be gone.
        if let Some(rate) = order.priority_rate {
            level.priorities.remove(&PriorityKey { rate, oid: order.oid });
        }
        if level.z == Some(key) {
            level.z = order.next_key;
        }
    } else {
        if order.priority_rate.is_some() || !level.priorities.is_empty() || !level.queue.is_empty() {
            return Err("missing priority window for a state-file cancel".into());
        }
        level.z = None;
    }
    if let Some(before) = order.prev_key {
        resting(book, Some(before))?.next_key = order.next_key;
    }
    if let Some(after) = order.next_key {
        resting(book, Some(after))?.prev_key = order.prev_key;
    }
    let levels = &mut book.halfs[half].levels;
    let level = levels.get_mut(&price).ok_or(BROKEN)?;
    if order.prev_key.is_none() {
        level.first = order.next_key;
    }
    if order.next_key.is_none() {
        level.last = order.prev_key;
    }
    let size = order.resting_sz.0;
    level.summary.size.0 = level.summary.size.0.checked_sub(size).ok_or(BROKEN)?;
    level.summary.count = level.summary.count.checked_sub(1).ok_or(BROKEN)?;
    if level.summary.count == 0 {
        levels.remove(&price);
    }
    book.total_sz.0 = book.total_sz.0.checked_sub(size).ok_or(BROKEN)?;
    book.bod.len = book.bod.len.checked_sub(1).ok_or(BROKEN)?;
    *slot(book, Some(key))? = Entry::Vacant(std::mem::replace(&mut book.bod.next, key));
    swap_remove(&mut book.oid_to_key, &order.oid);
    // `r`, the reduce-only orders, keeps the ones that are gone.
    book.user_states.get_mut(&order.user).ok_or(BROKEN)?.book_order_keys.remove(&key);
    Ok(())
}

impl Orders {
    pub(crate) fn from_state(state: &NamedCheckpoint) -> Self {
        let locus = &state.locus;
        let mut dexs = state.perp_dexs.0.iter();
        let perp = dexs.next().map_or(Books(Vec::new()), |dex| dex.books.clone());
        let elsewhere = dexs.flat_map(|dex| &dex.books.0).flat_map(|book| book.user_states.keys()).map(|u| u.0);
        let spot = state.spot_books.clone();
        let ms = (f64::from_bits(locus.msc.apw.0) * 1000.0).round();
        let delay = if ms.is_finite() { ms as u64 } else { 0 };
        let timed = perp.0.iter().chain(&spot.0).any(|book| {
            book.halfs.iter().flat_map(|half| half.levels.values()).any(|level| {
                !level.queue.is_empty() || !level.priorities.is_empty() || (delay != 0 && level.z.is_some())
            }) || book.bod.entries.iter().any(|r| matches!(r, Entry::Occupied(o) if o.priority_rate.is_some()))
        });
        let mut out = Self {
            priority_ms: timed.then_some(delay),
            elsewhere: elsewhere.collect(),
            open: OpenOrders { perp, spot, tracker: OpenOrderTracker { user_to_data: SeqMap(Vec::new()) } },
            markets: Vec::new(),
            pairs: Vec::new(),
            positions: BTreeMap::new(),
            holds: BTreeMap::new(),
            counts: locus.ust.rows.iter().filter(|(_, row)| row.no != 0).map(|(user, row)| (user.0, row.no)).collect(),
            frozen: BTreeSet::new(),
            released: BTreeSet::new(),
            touched: BTreeSet::new(),
            requested: 0,
            cancelled: 0,
        };
        if let Some(house) = locus.cls.0.first() {
            out.read_house(house);
        }
        let meta = &locus.scl.meta;
        for info in &meta.spot_infos {
            let (base, quote) = info.tokens;
            let spec = usize::try_from(base).ok().and_then(|base| meta.token_infos.get(base)).map(|token| &token.spec);
            let lot = spec
                .and_then(|spec| spec.wei_decimals.0.checked_sub(spec.sz_decimals.0))
                .and_then(|digits| 10u64.checked_pow(digits.into()));
            // A lot of 0 marks a pair whose orders cannot be read.
            out.pairs.push(Pair { base, quote, lot: lot.unwrap_or(0) });
        }
        for (token, info) in (0..).zip(&meta.token_infos) {
            out.frozen.extend(info.frozen_users.iter().flatten().map(|user| (token, user.0)));
        }
        let owners: BTreeSet<_> = out.open.spot.0.iter().flat_map(|book| book.user_states.keys()).collect();
        for (user, row) in locus.scl.user_states.0.iter().filter(|(user, _)| owners.contains(user)) {
            out.holds.extend(row.balances.iter().map(|(token, balance)| ((user.0, *token), balance.hold.0)));
        }
        out
    }

    fn read_house(&mut self, house: &Clearinghouse) {
        self.open.tracker = house.user_states.open_order_tracker.clone();
        for (asset, meta) in house.meta.universe.iter().enumerate() {
            let table = meta.margin_table_id;
            let first = match house.meta.margin_tables.get(&table) {
                Some(table) => table.tiers.0.first().map_or(0, |tier| tier.max_leverage.0.get().into()),
                // Below 50, the number of a table is its leverage.
                None => table.0.get(),
            };
            // The second of the three prices is the mark price. A market without one is refused
            // when an order goes.
            let mark = house.oracle.prices.get(asset).map_or(0, |prices| prices[1].px.0.get());
            self.markets.push(Market { mark, leverage: first.min(MAX_DEFAULT_LEVERAGE) });
        }
        let owners: BTreeSet<_> = self.open.perp.0.iter().flat_map(|book| book.user_states.keys()).collect();
        for (user, row) in house.user_states.user_to_state.0.iter().filter(|(user, _)| owners.contains(user)) {
            for (asset, position) in &row.positions.positions {
                let leverage = match &position.leverage {
                    Leverage::Cross(leverage) => leverage,
                    Leverage::Isolated(isolated) => &isolated.leverage,
                };
                self.positions.insert((user.0, *asset), (position.size.0, leverage.0.get()));
            }
        }
    }

    /// Put the orders and all that their cancels changed into the state they came from.
    pub(crate) fn update(&self, state: &mut NamedCheckpoint) -> Result<(), String> {
        if let Some(dex) = state.perp_dexs.0.first_mut() {
            dex.books = self.open.perp.clone();
        }
        state.spot_books = self.open.spot.clone();
        let locus = &mut state.locus;
        if let Some(house) = locus.cls.0.first_mut() {
            house.user_states.open_order_tracker = self.open.tracker.clone();
        }
        for (user, row) in &mut locus.scl.user_states.0 {
            for (token, balance) in &mut row.balances {
                if let Some(hold) = self.holds.get(&(user.0, *token)) {
                    balance.hold.0 = *hold;
                }
            }
        }
        for (user, token) in &self.released {
            locus.scl.pmr.entry(User(*user)).or_default().insert(*token);
        }
        for (user, row) in &mut locus.ust.rows {
            row.no = self.counts.get(&user.0).copied().unwrap_or(0);
        }
        for (user, (spot, index)) in &self.touched {
            let asset = if *spot { Restriction::Spot(*index) } else { Restriction::Perp(*index) };
            locus.ua_r.entry(User(*user)).or_default().insert(asset);
        }
        locus.ctr.tc = locus.ctr.tc.saturating_add(self.requested);
        locus.ctr.sc = locus.ctr.sc.saturating_add(self.cancelled);
        Ok(())
    }

    /// The book of an asset, or the tag of #115 for one that does not exist.
    /// This is checked for all rows of a request before the first cancel.
    pub(crate) fn place(&self, asset: u32) -> Result<Result<Place, u16>, String> {
        if let Some(index) = asset.checked_sub(FIRST_SPOT_ASSET).map(|index| index as usize) {
            if asset >= FIRST_OTHER_ASSET {
                return Err("cancelling an order of another DEX or of an outcome is not implemented".into());
            }
            return Ok(if index < self.open.spot.0.len() { Ok(Place::Spot(index)) } else { Err(TAG_NO_SPOT) });
        }
        let index = asset as usize;
        Ok(if index < self.open.perp.0.len() { Ok(Place::Perp(index)) } else { Err(TAG_NO_PERP) })
    }

    /// Whether a token of the pair is frozen for `user`.
    pub(crate) fn is_frozen(&self, user: &Address, place: Place) -> bool {
        let pair = match place {
            Place::Spot(index) => self.pairs.get(index),
            Place::Perp(_) => None,
        };
        pair.is_some_and(|pair| [pair.base, pair.quote].iter().any(|token| self.frozen.contains(&(*token, *user))))
    }

    /// One row of a request.
    pub(crate) fn cancel(&mut self, user: &Address, place: Place, id: OrderId, now_ms: u64) -> Result<Result<u64, CancelError>, String> {
        self.requested = self.requested.saturating_add(1);
        let user = User(*user);
        let oid = match id {
            OrderId::Numeric(oid) => Some(oid),
            OrderId::Client(id) => {
                let orders = get(&self.book(place)?.cloid_tracker.user_trackers, &user);
                orders.and_then(|orders| orders.cloid_to_oid.0.iter().find(|(cloid, _)| cloid.0 == id)).map(|(_, oid)| *oid)
            }
        };
        let Some(oid) = oid else { return Ok(Err(CancelError::NotFound)) };
        if !self.remove(place, &user, oid, now_ms, &mut BTreeSet::new())? {
            return Ok(Err(CancelError::NotFound));
        }
        self.cancelled = self.cancelled.saturating_add(1);
        Ok(Ok(oid))
    }

    /// All orders of an account, as a scheduled cancel takes them (`0x2bf9910`): the books in
    /// their order, and in each the orders in that of their IDs. The counters stay.
    pub(crate) fn cancel_all(&mut self, user: &Address, now_ms: u64) -> Result<(), String> {
        if self.elsewhere.contains(user) {
            return Err("a scheduled cancel of orders of another DEX is not implemented".into());
        }
        let user = User(*user);
        let places = (0..self.open.perp.0.len()).map(Place::Perp).chain((0..self.open.spot.0.len()).map(Place::Spot));
        for place in places.collect::<Vec<_>>() {
            let book = self.book(place)?;
            let Some(state) = book.user_states.get(&user) else { continue };
            let keys: Vec<_> = state.book_order_keys.iter().copied().collect();
            let mut ids: Vec<_> = state.untriggered.keys().copied().collect();
            for key in keys {
                ids.push(resting(book, Some(key))?.oid);
            }
            ids.sort_unstable();
            for oid in ids {
                self.remove(place, &user, oid, now_ms, &mut BTreeSet::new())?;
            }
            self.book(place)?.user_states.remove(&user);
        }
        Ok(())
    }

    fn book(&mut self, place: Place) -> Result<&mut Book, String> {
        let book = match place {
            Place::Perp(index) => self.open.perp.0.get_mut(index),
            Place::Spot(index) => self.open.spot.0.get_mut(index),
        };
        book.ok_or_else(|| "a book is missing".into())
    }

    /// Remove an order of `user` after its children. `false` if there is none.
    fn remove(&mut self, place: Place, user: &User, oid: u64, now_ms: u64, path: &mut BTreeSet<u64>) -> Result<bool, String> {
        let Some(children) = links(self.book(place)?, user, oid)?.map(|links| links.children.clone()) else {
            return Ok(false);
        };
        if !path.insert(oid) {
            return Err("the orders of a book are children of each other".into());
        }
        for child in children {
            self.remove(place, user, child, now_ms, path)?;
        }
        path.remove(&oid);

        let priority_ms = self.priority_ms;
        let book = self.book(place)?;
        let own = links(book, user, oid)?.ok_or("an order went with its child")?;
        let (peer, parent) = (own.sibling.take(), own.parent.take());
        if let Some(peer) = peer.map(|peer| links(book, user, peer)).transpose()?.flatten() {
            peer.sibling = None;
        }
        if let Some(parent) = parent.map(|parent| links(book, user, parent)).transpose()?.flatten() {
            parent.children.retain(|&child| child != oid);
        }
        let cloid = if let Some(&key) = get(&book.oid_to_key, &oid) {
            let order = resting(book, Some(key))?.clone();
            unlink(book, &order, key, now_ms, priority_ms)?;
            match place {
                Place::Perp(index) => self.release_margin(user, index, &order)?,
                Place::Spot(index) => self.release_hold(user, index, &order)?,
            }
            order.core.cloid
        } else {
            let state = book.user_states.get_mut(user).ok_or("a stored order without its account")?;
            match state.untriggered.remove(&oid) {
                Some(Untriggered::Trigger(order)) => order.core.cloid,
                _ => return Err("cancelling a trailing stop is not implemented".into()),
            }
        };
        if cloid.is_some() {
            let trackers = &mut self.book(place)?.cloid_tracker.user_trackers;
            let ids = get_mut(trackers, user).ok_or("a client order ID without its account")?;
            if let Some(cloid) = swap_remove(&mut ids.oid_to_cloid, &oid) {
                swap_remove(&mut ids.cloid_to_oid, &cloid);
            }
        }
        if let Some(count) = self.counts.get_mut(&user.0) {
            *count -= 1;
            if *count == 0 {
                self.counts.remove(&user.0);
            }
        }
        self.touched.insert((user.0, match place {
            Place::Perp(index) => (false, index as u64),
            Place::Spot(index) => (true, index as u64),
        }));
        Ok(true)
    }

    /// `0x23d029c`: the row takes the original size back, whatever was filled.
    fn release_margin(&mut self, user: &User, index: usize, order: &BookOrder) -> Result<(), String> {
        const MISSING: &str = "the open order tracker does not have an order of its book";
        let asset = index as u64;
        let market = self.markets.get(index).ok_or("a book without a market")?;
        let (size, leverage) = self.positions.get(&(user.0, asset)).copied().unwrap_or((0, market.leverage));
        let data = &mut self.open.tracker.user_to_data;
        let orders = get_mut(data, user).ok_or(MISSING)?;
        let row = get_mut(&mut orders.assets, &asset).ok_or(MISSING)?;
        let margin = |row: &AssetOrders| {
            let row = OpenOrderAssetRow {
                mark_px: row.price.0.get(),
                side_values: [row.notionals.0, row.notionals.1],
                side_quantities: [row.sizes.0, row.sizes.1],
                size: row.position.0,
                leverage: row.leverage.0.get(),
            };
            open_order_row_margin(&row).map_err(|e| format!("{e:?}"))
        };
        let before = margin(row)?;
        let lots = order.orig_sz.0;
        let value = order.core.limit_px.0.get().checked_mul(lots).ok_or(MISSING)?;
        let (notional, held) = match order.core.side {
            Side::B => (&mut row.notionals.0, &mut row.sizes.0),
            Side::A => (&mut row.notionals.1, &mut row.sizes.1),
        };
        *notional = notional.checked_sub(value).ok_or(MISSING)?;
        *held = held.checked_sub(lots).ok_or(MISSING)?;
        row.price = Px(market.mark.try_into().map_err(|_| "a mark price of 0")?);
        row.position.0 = size;
        row.leverage.0 = leverage.try_into().map_err(|_| "a leverage of 0")?;
        orders.e = orders.e.saturating_add(margin(row)?).saturating_sub(before);
        if (row.notionals, row.sizes) == ((0, 0), (0, 0)) {
            swap_remove(&mut orders.assets, &asset);
            if orders.assets.0.is_empty() && orders.e == 0 {
                swap_remove(data, user);
            }
        }
        Ok(())
    }

    /// `0x3c0daf0`: a bid holds the quote token and an ask the base token, for what is left.
    fn release_hold(&mut self, user: &User, index: usize, order: &BookOrder) -> Result<(), String> {
        let pair = self.pairs.get(index).filter(|pair| pair.lot != 0).ok_or("a spot book without its pair")?;
        let (token, wei) = match order.core.side {
            Side::B => (pair.quote, order.core.limit_px.0.get()),
            Side::A => (pair.base, pair.lot),
        };
        let amount = wei.checked_mul(order.resting_sz.0).ok_or("the hold of an order is out of range")?;
        let hold = self.holds.get_mut(&(user.0, token)).ok_or("an order without its balance")?;
        *hold = hold.saturating_sub(amount);
        self.released.insert((user.0, token));
        Ok(())
    }

    pub(crate) fn encode(&self, out: &mut Vec<u8>) {
        // The old local format starts with a nonempty encoded OpenOrders.
        // A zero length tags the timed form, leaving the enclosing clock
        // header and the named checkpoint representation unchanged.
        if let Some(delay) = self.priority_ms {
            put(out, Vec::<u8>::new());
            put(out, delay);
        }
        put(out, self.open.to_bytes().expect("the maps of the books have no key twice"));
        put(out, self.markets.iter().map(|m| (m.mark, m.leverage)).collect::<Vec<_>>());
        put(out, self.pairs.iter().map(|p| (p.base, p.quote, p.lot)).collect::<Vec<_>>());
        put(out, self.positions.iter().map(|(k, v)| (*k, *v)).collect::<Vec<_>>());
        put(out, self.holds.iter().map(|(k, v)| (*k, *v)).collect::<Vec<_>>());
        put(out, self.counts.iter().map(|(k, v)| (*k, *v)).collect::<Vec<_>>());
        put(out, self.frozen.iter().copied().collect::<Vec<_>>());
        put(out, self.elsewhere.iter().copied().collect::<Vec<_>>());
        put(out, self.released.iter().copied().collect::<Vec<_>>());
        put(out, self.touched.iter().copied().collect::<Vec<_>>());
        put(out, (self.requested, self.cancelled));
    }

    pub(crate) fn decode(input: &mut &[u8]) -> Result<Self, String> {
        let mut bytes = take::<Vec<u8>>(input)?;
        let priority_ms = if bytes.is_empty() {
            let delay = take::<u64>(input)?;
            bytes = take(input)?;
            Some(delay)
        } else {
            None
        };
        let open = OpenOrders::from_bytes(&bytes).ok_or("the open orders cannot be read")?;
        let markets = take::<Vec<(u64, u32)>>(input)?;
        let pairs = take::<Vec<(u64, u64, u64)>>(input)?;
        let mut out = Self {
            priority_ms,
            open,
            markets: markets.into_iter().map(|(mark, leverage)| Market { mark, leverage }).collect(),
            pairs: pairs.into_iter().map(|(base, quote, lot)| Pair { base, quote, lot }).collect(),
            positions: take::<Vec<_>>(input)?.into_iter().collect(),
            holds: take::<Vec<_>>(input)?.into_iter().collect(),
            counts: take::<Vec<_>>(input)?.into_iter().collect(),
            frozen: take::<Vec<_>>(input)?.into_iter().collect(),
            elsewhere: take::<Vec<_>>(input)?.into_iter().collect(),
            released: take::<Vec<_>>(input)?.into_iter().collect(),
            touched: take::<Vec<_>>(input)?.into_iter().collect(),
            requested: 0,
            cancelled: 0,
        };
        (out.requested, out.cancelled) = take(input)?;
        Ok(out)
    }
}
