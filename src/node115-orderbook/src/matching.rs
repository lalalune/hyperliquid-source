//! Order book matching engine, TIF dispatch, self-trade prevention, resting reduce-only
//! checks, and OID cancel/modify grounded in node #115 (`RE-006-node115-match-tif-cancel`).
//!
//! Binary anchors:
//! - Crossing predicate: `0x5902560..0x5902581` (`would_cross`).
//! - TIF jump table `.rodata` `0x936ecc`:
//!   `Alo` (0 -> `0x59025c6`, rejects crossing with `0x8000_0000_0000_0006` + BBO),
//!   `Ioc`/`FrontendMarket`/`LiquidationMarket` (1/3/4 -> `0x59025b0`, rejects non-crossing with `0x8000_0000_0000_0008`),
//!   `Gtc` (2 -> `0x590261a`).
//! - Upper cap constant: `0x590264b` (`0x38d7ea4c68000` = `10^15`).
//! - Match step (`0x5911dd0`): 20-byte SIMD self-trade guard + 8-address HLP vault mutual
//!   self-trade guard (`0x421a520`), resting `reduce_only` (`+0xc0`) polarity & size clamp,
//!   maker then taker `max_trade_sz` margin checks.
//! - Cancel order lookup (`0x23ce3e0`): OID hash `oid.wrapping_mul(0xf1357aea2e62a9c5).rotate_left(20)`,
//!   slab bounds & vacant check, 20-byte SIMD owner check.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet, VecDeque};

use node115_assets::pdi::Side;
use node115_assets::qtys::{OverflowSink, Px, Sz, Szi};
use node115_fees::UserAddress;
use node115_fees::vlm::{
    OpenOrderDecision, OpenOrderDescriptor, UserVolumeTotals, check_open_order_cap,
    is_privileged_open_order_address,
};
use node115_tif_name_codec::Tif;

use crate::relations::OrderRelations;
use crate::priority_level::{PriorityKey, PriorityLevelQueue};
use crate::slab::{OrderBuilder, OrderRecord, OrderSlab, SlabError, SlabIndex};

/// `#115` raw result head for post-only (`Alo`) crossing rejection (`0x5902611`).
pub const BAD_ALO_HEAD: u64 = 0x8000_0000_0000_0006;

/// `#115` raw result head for non-crossing `Ioc`/`FrontendMarket`/`LiquidationMarket` (`0x59025bd`).
pub const IOC_CANCEL_HEAD: u64 = 0x8000_0000_0000_0008;

/// `#115` upper cap constant observed at `0x590264b` (`0x38d7ea4c68000` = `10^15`).
pub const MAX_ORDER_CAP: u64 = 1_000_000_000_000_000;

/// Exact `#115` OID hash observed in cancel lookup `0x23ce47a` (`imul 0xf1357aea2e62a9c5; rol 20`).
#[inline]
pub const fn cancel_oid_hash(oid: u64) -> u64 {
    oid.wrapping_mul(0xf135_7aea_2e62_a9c5).rotate_left(20)
}

/// Exact `#115` crossing predicate observed at `0x5902560..0x5902581`:
/// - `Bid` (0): crosses when `best_opposite_px <= limit_px`
/// - `Ask` (1): crosses when `best_opposite_px >= limit_px`
#[inline]
pub const fn would_cross(side: Side, limit_px: Px, best_opposite_px: Option<Px>) -> bool {
    let Some(best) = best_opposite_px else {
        return false;
    };
    match side {
        Side::Bid => best.raw() <= limit_px.raw(),
        Side::Ask => best.raw() >= limit_px.raw(),
    }
}

/// Risk / position oracle queried by the `#115` match step (`0x5911dd0`).
pub trait BookRiskOracle {
    /// Returns the user's current signed position (`*0x64e4e80` in `0x5911f6e`).
    fn signed_position(&self, user: &UserAddress) -> Szi;

    /// The perp price check at #115 0x4488e00. Called once per crossing
    /// level, then again at the original limit if a remainder can rest.
    /// Oracles without a configured market band remain permissive.
    fn perp_price_allowed(&self, _side: Side, _px: Px) -> bool {
        true
    }

    /// #115 0x23f56e0 and 0x23f57c5 quote the maker and taker with
    /// their own optional builders before each margin limit.
    fn max_trade_sz(
        &self,
        user: &UserAddress,
        side: Side,
        px: Px,
        requested: Sz,
        builder: Option<&OrderBuilder>,
    ) -> Sz;

    /// #115 0x5903d7b asks whether a perpetual remainder may rest after
    /// the maker unlinks. Already-reserved callers need no further check.
    fn reserve_resting(&mut self, _req: &InsertOrderRequest, _remaining: Sz) -> bool {
        true
    }

    /// Optional hook to update position after a trade executes.
    fn on_fill(&mut self, _taker: &UserAddress, _maker: &UserAddress, _taker_side: Side, _px: Px, _sz: Sz) {}
}

/// Default permissive risk oracle for standalone book tests (infinite margin, zero initial position).
#[derive(Clone, Debug, Default)]
pub struct UnboundedRiskOracle {
    pub positions: HashMap<UserAddress, Szi>,
}

impl BookRiskOracle for UnboundedRiskOracle {
    fn signed_position(&self, user: &UserAddress) -> Szi {
        self.positions.get(user).copied().unwrap_or(Szi::ZERO)
    }

    fn max_trade_sz(
        &self,
        _user: &UserAddress,
        _side: Side,
        _px: Px,
        requested: Sz,
        _builder: Option<&OrderBuilder>,
    ) -> Sz {
        requested
    }

    fn on_fill(&mut self, taker: &UserAddress, maker: &UserAddress, taker_side: Side, _px: Px, sz: Sz) {
        let magnitude = i128::from(sz.raw());
        let taker_delta = match taker_side {
            Side::Bid => magnitude,
            Side::Ask => -magnitude,
        };
        let t = self.positions.entry(*taker).or_insert(Szi::ZERO);
        t.0 = (i128::from(t.0) + taker_delta).clamp(i128::from(i64::MIN), i128::from(i64::MAX)) as i64;
        let m = self.positions.entry(*maker).or_insert(Szi::ZERO);
        m.0 = (i128::from(m.0) - taker_delta).clamp(i128::from(i64::MIN), i128::from(i64::MAX)) as i64;
    }
}

/// Reason a resting order was cancelled during matching (status tags `0`, `1`, `2` in `0x5911dd0`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RestingCancelReason {
    /// Tag `0`: maker `max_trade_sz` clamped the fill (`0x59120d8`).
    InsufficientMargin,
    /// Tag `1`: resting `reduce_only` order had no matching position or exceeded `abs(szi)` (`0x5911f93` / `0x5911fe2`).
    ReduceOnly,
    /// Tag `2`: self-trade (`taker == maker` or both in 8-address HLP vault set `0x421a520`, `0x5911eda`).
    SelfTrade,
}

/// One executed trade fill produced by `Book::insert_order`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FillEvent {
    pub taker: UserAddress,
    pub maker: UserAddress,
    pub taker_oid: u64,
    pub maker_oid: u64,
    pub taker_side: Side,
    pub px: Px,
    pub sz: Sz,
}

/// Aggregated L2 price level snapshot.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct L2Level {
    pub px: Px,
    pub sz: Sz,
    pub n_orders: u64,
}

/// Order placement request.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct InsertOrderRequest {
    pub oid: u64,
    pub user: UserAddress,
    pub side: Side,
    pub limit_px: Px,
    pub sz: Sz,
    pub tif: Tif,
    pub reduce_only: bool,
    pub timestamp: u64,
    pub cloid: Option<[u8; 16]>,
    pub builder: Option<OrderBuilder>,
}

/// Market kind distinguishing Perpetual vs Spot books (`Book::kind`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub enum BookKind {
    #[default]
    Perp,
    Spot,
}

/// Rejection reasons returned by `Book::insert_order`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum InsertError {
    ZeroSize,
    ZeroPrice,
    ExceedsMaxCap,
    DuplicateOid(u64),
    DuplicateCloid([u8; 16]),
    BadAloPx { bbo: (Option<Px>, Option<Px>) },
    IocCancel,
    /// No fill before a strict taker bound. The oracle exposes only the
    /// first limit, so the two raw rejection reasons cannot be distinguished.
    TakerLimit,
    /// Resting reservation failed without any prior fill.
    RestingLimit,
    /// No fill before the perp price check failed (raw reason 19).
    PriceBand,
    TooManyOpenOrders,
    OpenInterestCapExceeded,
    Slab(SlabError),
}

/// Final resting/fill status of an accepted order.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OrderStatus {
    Filled,
    Resting { oid: u64, remaining: Sz },
    IocRemainderCancelled { filled: Sz, cancelled: Sz },
    /// A strict taker bound closed the order after at least one fill.
    TakerLimit { filled: Sz, cancelled: Sz },
    /// Resting reservation failed after at least one fill (0x59042f6).
    RestingLimit { filled: Sz, cancelled: Sz },
    /// A later level or the resting limit failed the perp price check.
    PriceBand { filled: Sz, cancelled: Sz },
}

/// Full outcome of `Book::insert_order`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct InsertOutcome {
    pub status: OrderStatus,
    pub fills: Vec<FillEvent>,
    pub cancelled_resting: Vec<(u64, RestingCancelReason)>,
}

/// Errors returned by `Book::cancel_order`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CancelError {
    NotFound,
    WrongOwner,
    Slab(SlabError),
}

/// Request to modify an existing resting order (cancel + re-insert preserving user & new params).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ModifyOrderRequest {
    pub old_oid: u64,
    pub new_oid: u64,
    pub user: UserAddress,
    pub new_side: Side,
    pub new_limit_px: Px,
    pub new_sz: Sz,
    pub new_tif: Tif,
    pub new_reduce_only: bool,
    pub timestamp: u64,
    pub new_cloid: Option<[u8; 16]>,
}

/// Errors returned by `Book::modify_order`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ModifyError {
    /// Side or reduce-only flag disagrees with the owned order (#115 0x58f9f0e).
    NotAllowed,
    Cancel(CancelError),
    Insert(InsertError),
}

#[derive(Clone, Copy, Debug)]
struct RestingSlot {
    index: SlabIndex,
    priority: Option<u32>,
    unspecified: bool,
}

/// Single-asset central limit order book (`l1/src/book/book/mod.rs`).
///
/// Mirrors `#115`'s 8-field `struct Book` (`0x44bae3` / `0x5c9bf8`: `halfs`, `oid_to_key`,
/// `cloid_tracker`, `book_orders`, `asset`, `user_states`, `last_trade_px`, `total_sz`),
/// using `#115`'s signed price key convention (`Side::signed_price_key`):
/// - `bids` keyed by `-(px as i64)` so `BTreeMap` ascending iteration yields highest bid first!
/// - `asks` keyed by `+(px as i64)` so `BTreeMap` ascending iteration yields lowest ask first!
#[derive(Clone, Debug, Default)]
pub struct Book {
    kind: BookKind,
    slab: OrderSlab,
    bids: BTreeMap<i64, PriorityLevelQueue>,
    asks: BTreeMap<i64, PriorityLevelQueue>,
    oid_to_slot: HashMap<u64, RestingSlot>,
    cloid_tracker: HashMap<(UserAddress, [u8; 16]), u64>,
    user_slots: HashMap<UserAddress, BTreeSet<SlabIndex>>,
    // Per-owner FIFO, independent of price and priority. The optional
    // quantity comes from the resting slot at +0x20/+0x28.
    reduce_only_orders: HashMap<UserAddress, VecDeque<(u64, Option<Sz>)>>,
    last_trade_px: Option<Px>,
    total_book_sz: Sz,
    /// Optional open-interest cap (`Perp` books; enforced via `open_interest_cap` guard).
    max_open_interest: Option<Sz>,
    current_open_interest: Sz,
    /// Owners with an entry in the user states at book `+0xe8`. An entry
    /// is made when an order of the owner rests or is stored, and outlives
    /// its orders: the activation `0x58f1c20` answers `2^63+2` only for
    /// owners never seen and `2^63+3` after their last order went
    /// (RE-006-i3915-trigger-activation).
    owners: HashSet<UserAddress>,
}

impl Book {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn new_with_kind(kind: BookKind) -> Self {
        Self {
            kind,
            ..Self::default()
        }
    }

    #[inline]
    pub const fn kind(&self) -> BookKind {
        self.kind
    }

    #[inline]
    pub const fn last_trade_px(&self) -> Option<Px> {
        self.last_trade_px
    }

    #[inline]
    pub fn set_open_interest_cap(&mut self, cap: Option<Sz>, current_oi: Sz) {
        self.max_open_interest = cap;
        self.current_open_interest = current_oi;
    }

    #[inline]
    pub const fn open_interest(&self) -> Sz {
        self.current_open_interest
    }

    #[inline]
    pub const fn open_interest_cap(&self) -> Option<Sz> {
        self.max_open_interest
    }

    /// Rebuild a book from its settings and the rows of `open_orders`, which are
    /// in queue order. Nothing is matched: these orders already rest. Slab slots
    /// may be numbered differently, which no operation on the book reports.
    pub fn from_open_orders(
        kind: BookKind,
        last_trade_px: Option<Px>,
        orders: impl IntoIterator<Item = OrderRecord>,
        sink: &mut impl OverflowSink,
    ) -> Result<Self, InsertError> {
        let mut book = Self { last_trade_px, ..Self::new_with_kind(kind) };
        for order in orders {
            if order.sz.is_zero() {
                return Err(InsertError::ZeroSize);
            }
            if order.limit_px.raw() == 0 {
                return Err(InsertError::ZeroPrice);
            }
            if order.limit_px.raw() > MAX_ORDER_CAP || order.sz.raw() > MAX_ORDER_CAP {
                return Err(InsertError::ExceedsMaxCap);
            }
            if book.oid_to_slot.contains_key(&order.oid) {
                return Err(InsertError::DuplicateOid(order.oid));
            }
            // #115 keeps orders that repeat an owner's client ID; the later
            // row takes the tracker entry. `set_cloid_entry` restores others.
            book.rest(order, sink).map_err(InsertError::Slab)?;
        }
        Ok(book)
    }

    /// Append `record` to the queue of its price level and index it.
    fn rest(&mut self, record: OrderRecord, sink: &mut impl OverflowSink) -> Result<(), SlabError> {
        let (oid, user, cloid) = (record.oid, record.user, record.cloid);
        let key = record.side.signed_price_key(record.limit_px.raw());
        let half = match record.side {
            Side::Bid => &mut self.bids,
            Side::Ask => &mut self.asks,
        };
        let queue = half.entry(key).or_default();
        let (timestamp, reduce_only) = (record.timestamp, record.reduce_only);
        let (index, _) = queue.link_resting(
            &mut self.slab, record, None, timestamp, &mut self.total_book_sz, sink,
        )?;
        // The open-order row omits the priority and any reduce-only cap.
        // Keep these unknown when replaying rows in their stored queue order.
        self.oid_to_slot.insert(oid, RestingSlot {
            index, priority: None, unspecified: false,
        });
        if let Some(cloid) = cloid {
            self.cloid_tracker.insert((user, cloid), oid);
        }
        if reduce_only && self.kind == BookKind::Perp {
            self.reduce_only_orders.entry(user).or_default().push_back((oid, None));
        }
        self.user_slots.entry(user).or_default().insert(index);
        self.owners.insert(user);
        Ok(())
    }

    /// Make the user-state entry for a stored order or a fill-affected owner.
    pub fn note_owner(&mut self, user: UserAddress) {
        self.owners.insert(user);
    }

    /// Drop the user states at book `+0xe8`, once no order is left (`0x58f4bf8`).
    /// The queues of reduce-only orders are part of them.
    pub fn forget_owners(&mut self) {
        self.owners.clear();
        self.reduce_only_orders.clear();
    }

    /// Whether `user` has an entry in the user states at book `+0xe8`.
    pub fn has_owner(&self, user: &UserAddress) -> bool {
        self.owners.contains(user)
    }

    #[inline]
    pub fn total_sz(&self) -> Sz {
        self.total_book_sz
    }

    #[inline]
    pub fn open_order_count(&self, user: &UserAddress) -> u64 {
        self.user_slots.get(user).map_or(0, |slots| slots.len() as u64)
    }

    #[inline]
    pub fn total_open_orders(&self) -> usize {
        self.slab.len()
    }

    /// 0x23ecf13 reads the FIFO head from the best opposing level.
    pub fn best_order(&self, side: Side) -> Option<&OrderRecord> {
        let (_, queue) = self.half(side).first_key_value()?;
        self.slab.get(queue.level.head?)
    }

    /// Continue a sweep through still-linked slots, or advance the
    /// price iterator after 0x23ed99f even if more orders share this price.
    pub fn next_resting_order(
        &self,
        previous: &OrderRecord,
        skip_level: bool,
    ) -> Option<&OrderRecord> {
        if !skip_level && let Some(slot) = previous.next {
            return self.slab.get(slot);
        }
        use std::ops::Bound::{Excluded, Unbounded};
        let key = previous.side.signed_price_key(previous.limit_px.raw());
        let (_, queue) = self.half(previous.side).range((Excluded(key), Unbounded)).next()?;
        self.slab.get(queue.level.head?)
    }

    /// The genesis of a token writes the price of its USDC books (0x2c52480), without a trade.
    pub const fn set_last_trade_px(&mut self, px: Px) {
        self.last_trade_px = Some(px);
    }

    /// Apply a settled fill to the identified resting slot. A zero-size
    /// slot stays linked until the caller consumes its removal record.
    pub fn record_resting_fill(
        &mut self,
        oid: u64,
        lots: Sz,
        sink: &mut impl OverflowSink,
    ) -> Option<Sz> {
        let px = self.get_order(oid)?.limit_px;
        let new = self.reduce_resting_size(oid, lots, sink)?;
        self.last_trade_px = Some(px);
        Some(new)
    }

    /// 0x25da3e0 also runs outside of trades during reduce-only reconciliation.
    pub fn reduce_resting_size(
        &mut self,
        oid: u64,
        lots: Sz,
        sink: &mut impl OverflowSink,
    ) -> Option<Sz> {
        let slot = self.oid_to_slot.get(&oid)?.index;
        let order = self.slab.get(slot)?;
        let px = order.limit_px;
        let key = order.side.signed_price_key(px.raw());
        let half = match order.side {
            Side::Bid => &mut self.bids,
            Side::Ask => &mut self.asks,
        };
        let queue = half.get_mut(&key)?;
        self.slab.reduce_order_sz(slot, lots, &mut queue.level, &mut self.total_book_sz, sink)
    }

    /// Detach the old queue while the reconciliation pass updates the slab.
    pub fn take_reduce_only_orders(&mut self, user: &UserAddress) -> VecDeque<(u64, Option<Sz>)> {
        self.reduce_only_orders.remove(user).unwrap_or_default()
    }

    pub fn restore_reduce_only_orders(&mut self, user: UserAddress, orders: VecDeque<(u64, Option<Sz>)>) {
        if orders.is_empty() {
            self.reduce_only_orders.remove(&user);
        } else {
            self.reduce_only_orders.insert(user, orders);
        }
    }

    /// Per-owner FIFO queue of tracked reduce-only order IDs (may include
    /// recently unlinked IDs until the next reconciliation pass).
    pub fn reduce_only_order_ids(&self, user: &UserAddress) -> Vec<u64> {
        self.reduce_only_orders
            .get(user)
            .map(|q| q.iter().map(|&(oid, _)| oid).collect())
            .unwrap_or_default()
    }

    /// Reconcile the resting reduce-only FIFO queue after fills or a new reduce-only rest
    /// (`#115` `0x5904633..0x5905013` + `0x5b7f350` + `0x5192060`).
    fn reconcile_reduce_only_for_user(
        &mut self,
        user: UserAddress,
        signed_position: impl FnOnce() -> Szi,
        cancelled_resting: &mut Vec<(u64, RestingCancelReason)>,
        sink: &mut impl OverflowSink,
    ) -> Result<(), SlabError> {
        let mut queue = self.take_reduce_only_orders(&user);
        if queue.is_empty() {
            return Ok(());
        }
        // Drop stale unlinked IDs before querying `signed_position` (`0x5b7f350` / `0x5904ab0`).
        // Unlinking keeps the ID queued, so a reused OID can name another
        // owner's order (or a non-reduce-only one) by the time this runs:
        // only this user's resting reduce-only orders belong in the pass.
        queue.retain(|&(oid, _)| {
            self.get_order(oid)
                .is_some_and(|order| order.user == user && order.reduce_only)
        });
        // A cancelled order's queued ID also survives its own OID being
        // re-rested, which would count the same order twice below. Keep
        // only the newest entry per OID, with its current cap.
        let mut seen = BTreeSet::new();
        let mut deduped = VecDeque::new();
        while let Some(entry) = queue.pop_back() {
            if seen.insert(entry.0) {
                deduped.push_front(entry);
            }
        }
        queue = deduped;
        if queue.is_empty() {
            return Ok(());
        }

        let pos = signed_position();
        let pos_raw = pos.raw();
        let mut cancel_oids = Vec::new();
        queue.retain(|&(oid, _)| {
            let Some(order) = self.get_order(oid) else {
                return false;
            };
            if pos_raw == 0 || (pos_raw > 0) != (order.side == Side::Ask) {
                cancel_oids.push(oid);
                return false;
            }
            true
        });

        let limit = pos.abs_sz().raw();
        let mut total = Sz(0);
        for &(oid, cap) in &queue {
            let Some(cur_sz) = self.get_order(oid).map(|o| o.sz.raw()) else {
                continue;
            };
            let target = cur_sz.min(limit).min(cap.map_or(limit, |sz| sz.raw()));
            if cur_sz > target {
                self.reduce_resting_size(oid, Sz(cur_sz - target), sink);
            }
            total = total.sat_add(Sz(target), sink);
        }

        while total.raw() > limit {
            let Some(&(oid, _)) = queue.front() else {
                break;
            };
            let excess = total.raw() - limit;
            let Some(cur_sz) = self.get_order(oid).map(|o| o.sz.raw()) else {
                queue.pop_front();
                continue;
            };
            if cur_sz > excess {
                self.reduce_resting_size(oid, Sz(excess), sink);
                break;
            }
            queue.pop_front();
            cancel_oids.push(oid);
            total = Sz(total.raw() - cur_sz);
        }

        self.restore_reduce_only_orders(user, queue);

        for oid in cancel_oids {
            if let Some(slot) = self.oid_to_slot.get(&oid).map(|s| s.index) {
                let resting = self
                    .slab
                    .get(slot)
                    .expect("queued reduce-only order still linked")
                    .clone();
                let key = resting.side.signed_price_key(resting.limit_px.raw());
                self.unlink_resting_slot(resting.side, key, slot, &resting, sink)?;
                cancelled_resting.push((oid, RestingCancelReason::ReduceOnly));
            }
        }
        Ok(())
    }

    /// Resting orders belonging to `user`, sorted deterministically by ascending `oid`.
    pub fn open_orders_for_user(&self, user: &UserAddress) -> Vec<&OrderRecord> {
        let Some(slots) = self.user_slots.get(user) else {
            return Vec::new();
        };
        let mut out: Vec<&OrderRecord> = slots
            .iter()
            .filter_map(|&slot| self.slab.get(slot))
            .collect();
        out.sort_unstable_by_key(|o| o.oid);
        out
    }

    /// All resting orders in deterministic price-time order (bids best-to-worst FIFO,
    /// followed by asks best-to-worst FIFO).
    pub fn open_orders(&self) -> Vec<&OrderRecord> {
        let mut out = Vec::with_capacity(self.slab.len());
        for level in self.bids.values().chain(self.asks.values()) {
            for slot in self.slab.level_slots(&level.level) {
                if let Some(rec) = self.slab.get(slot) {
                    out.push(rec);
                }
            }
        }
        out
    }

    pub fn get_order(&self, oid: u64) -> Option<&OrderRecord> {
        let slot = self.oid_to_slot.get(&oid)?.index;
        self.slab.get(slot)
    }

    /// Every client-ID tracker entry, sorted. An order that repeats an owner's
    /// client ID can rest without an entry (RE-006-node115-whole-match-call).
    pub fn cloid_entries(&self) -> BTreeMap<(UserAddress, [u8; 16]), u64> {
        self.cloid_tracker.iter().map(|(&key, &oid)| (key, oid)).collect()
    }

    /// Point `(user, cloid)` at a resting order of that owner with that client
    /// ID, or remove the entry. Used to restore a stored tracker. Returns
    /// false, changing nothing, if `oid` names no such order.
    pub fn set_cloid_entry(&mut self, user: UserAddress, cloid: [u8; 16], oid: Option<u64>) -> bool {
        let Some(oid) = oid else {
            self.cloid_tracker.remove(&(user, cloid));
            return true;
        };
        let fits = self.get_order(oid).is_some_and(|o| o.user == user && o.cloid == Some(cloid));
        if fits {
            self.cloid_tracker.insert((user, cloid), oid);
        }
        fits
    }

    /// Point `(user, cloid)` at `oid`, which may name an order kept outside
    /// the book. Node #115 has one tracker per book for resting and stored
    /// (trigger) orders, and the newest order with a client ID takes the
    /// entry (RE-006-i3915-trigger-modify).
    pub fn track_cloid(&mut self, user: UserAddress, cloid: [u8; 16], oid: u64) {
        self.cloid_tracker.insert((user, cloid), oid);
    }

    /// Remove `(user, cloid)` if it still names `oid`. Returns whether it did.
    pub fn untrack_cloid(&mut self, user: UserAddress, cloid: [u8; 16], oid: u64) -> bool {
        let named = self.cloid_tracker.get(&(user, cloid)) == Some(&oid);
        if named {
            self.cloid_tracker.remove(&(user, cloid));
        }
        named
    }

    /// The order ID tracked for `(user, cloid)`: a resting or a stored order.
    #[inline]
    pub fn cloid_oid(&self, user: &UserAddress, cloid: [u8; 16]) -> Option<u64> {
        self.cloid_tracker.get(&(*user, cloid)).copied()
    }

    /// Lookup resting order by `(user, cloid)` via `cloid_tracker`.
    #[inline]
    pub fn get_order_by_cloid(&self, user: &UserAddress, cloid: [u8; 16]) -> Option<&OrderRecord> {
        let &oid = self.cloid_tracker.get(&(*user, cloid))?;
        self.get_order(oid)
    }

    #[inline]
    fn half(&self, side: Side) -> &BTreeMap<i64, PriorityLevelQueue> {
        match side {
            Side::Bid => &self.bids,
            Side::Ask => &self.asks,
        }
    }

    #[inline]
    fn half_mut(&mut self, side: Side) -> &mut BTreeMap<i64, PriorityLevelQueue> {
        match side {
            Side::Bid => &mut self.bids,
            Side::Ask => &mut self.asks,
        }
    }

    /// Best price on `side` (`highest bid` or `lowest ask`).
    pub fn best_px(&self, side: Side) -> Option<Px> {
        let (&signed_key, _) = self.half(side).iter().next()?;
        Some(Px(signed_key.unsigned_abs()))
    }

    /// Best bid and best ask (`(best_bid, best_ask)`).
    pub fn bbo(&self) -> (Option<Px>, Option<Px>) {
        (self.best_px(Side::Bid), self.best_px(Side::Ask))
    }

    /// Midpoint price `(best_bid + best_ask) / 2` when both sides are populated.
    pub fn mid_px(&self) -> Option<Px> {
        let (Some(b), Some(a)) = self.bbo() else {
            return None;
        };
        Some(Px(b.raw() / 2 + a.raw() / 2 + ((b.raw() & 1) & (a.raw() & 1))))
    }

    /// Snapshot up to `depth` aggregated L2 levels on `side` in price-priority order.
    pub fn l2_levels(&self, side: Side, depth: usize) -> Vec<L2Level> {
        self.half(side)
            .iter()
            .take(depth)
            .map(|(&key, lvl)| L2Level {
                px: Px(key.unsigned_abs()),
                sz: lvl.level.total_sz,
                n_orders: lvl.level.order_count,
            })
            .collect()
    }

    /// Checks whether `user` passes the `#115` open-order cap (`0x5495210`/`0x5495680`).
    pub fn check_user_open_order_cap(
        &self,
        user: &UserAddress,
        descriptor: OpenOrderDescriptor,
        perp_dex_volumes: &[UserVolumeTotals],
        spot_volume: UserVolumeTotals,
        sink: &mut impl OverflowSink,
    ) -> OpenOrderDecision {
        check_open_order_cap(
            user,
            self.open_order_count(user),
            descriptor,
            perp_dex_volumes,
            spot_volume,
            sink,
        )
    }

    /// Insert an order following the exact `#115` `impl_insert_order.rs` (`0x5901dd0` + `0x5911dd0`)
    /// crossing, TIF, self-trade prevention, resting reduce-only, margin clamping, and FIFO
    /// resting rules.
    pub fn insert_order(
        &mut self,
        req: InsertOrderRequest,
        risk: &mut impl BookRiskOracle,
        sink: &mut impl OverflowSink,
    ) -> Result<InsertOutcome, InsertError> {
        if req.sz.is_zero() {
            return Err(InsertError::ZeroSize);
        }
        if req.limit_px.raw() == 0 {
            return Err(InsertError::ZeroPrice);
        }
        if req.sz.raw() > MAX_ORDER_CAP {
            return Err(InsertError::ExceedsMaxCap);
        }
        // The target orders TIF errors before the price cap. Keep the prior
        // cap result for simultaneous ID or open-interest failures, whose
        // precedence has not been established.
        let over_price_cap = req.limit_px.raw() > MAX_ORDER_CAP;
        let price_cap_or = |reason| {
            if over_price_cap {
                InsertError::ExceedsMaxCap
            } else {
                reason
            }
        };
        if self.oid_to_slot.contains_key(&req.oid) {
            return Err(price_cap_or(InsertError::DuplicateOid(req.oid)));
        }
        // No client-ID test: 0x58fc770 and its callers 0x559c760, 0x5593810
        // and 0x55f7090 never read the tracker, and a repeated ID rests
        // (RE-006-node115-whole-match-call).
        if self.kind == BookKind::Perp
            && !req.reduce_only
            && let Some(oi_cap) = self.max_open_interest
            && self.current_open_interest.raw() >= oi_cap.raw()
        {
            return Err(price_cap_or(InsertError::OpenInterestCapExceeded));
        }

        let opp_side = req.side.opposite();
        let crosses = would_cross(req.side, req.limit_px, self.best_px(opp_side));

        // Exact `.rodata` `0x936ecc` TIF jump table behavior:
        let is_ioc = match req.tif {
            Tif::Alo => {
                if crosses {
                    return Err(InsertError::BadAloPx { bbo: self.bbo() });
                }
                false
            }
            Tif::Ioc | Tif::FrontendMarket | Tif::LiquidationMarket => {
                if !crosses {
                    return Err(InsertError::IocCancel);
                }
                true
            }
            Tif::Gtc => false,
        };

        // #115 returns the TIF errors at 0x59025bd and 0x5902611 before
        // comparing the same limit used for crossing against 10^15 at 0x590265a.
        if over_price_cap {
            return Err(InsertError::ExceedsMaxCap);
        }

        let mut remaining = req.sz;
        let mut fills = Vec::new();
        // #115 follows still-linked makers (0x59035ff). Keep both queues
        // intact until a no-fill taker rejection is ruled out. Status rows
        // are processed at 0x5903a47 before cancellations at 0x5903b50.
        let mut statuses = Vec::new();
        let mut cancellations = Vec::new();
        let mut defer = |oid, reason| match reason {
            None | Some(RestingCancelReason::InsufficientMargin) => statuses.push((oid, reason)),
            Some(_) => cancellations.push((oid, reason)),
        };
        let mut maker = self.best_order(opp_side).cloned();
        let mut taker_limited = false;
        let mut checked_level = None;
        let mut price_limited = false;
        while let Some(resting) = maker {
            let best_px = resting.limit_px;
            if !would_cross(req.side, req.limit_px, Some(best_px)) {
                break;
            }
            // 0x5902edc precedes the level head lookup. With no fills,
            // 0x590387a rejects before consuming any queued removals.
            if self.kind == BookKind::Perp && checked_level != Some(best_px) {
                if !risk.perp_price_allowed(req.side, best_px) {
                    if fills.is_empty() {
                        return Err(InsertError::PriceBand);
                    }
                    price_limited = true;
                    break;
                }
                checked_level = Some(best_px);
            }
            maker = self.next_resting_order(&resting, false).cloned();

            // 1. Self-trade prevention (`0x5911e73` identical user OR `0x5911eb8` mutual HLP vault).
            let self_trade = resting.user == req.user
                || (is_privileged_open_order_address(&req.user)
                    && is_privileged_open_order_address(&resting.user));
            if self_trade {
                defer(resting.oid, Some(RestingCancelReason::SelfTrade));
                continue;
            }

            // 2. Resting `reduce_only` check (`0x5911f30..0x5911ffa`).
            let mut cancel_resting_after: Option<RestingCancelReason> = None;
            let avail_resting = if resting.reduce_only {
                let pos = risk.signed_position(&resting.user);
                // `#115` `0x5911f74..0x5911f83`:
                // `szi == 0 || ((szi <= 0) ^ taker_side_byte)` rejects resting reduce-only order.
                // Verify polarity:
                // - taker Bid (0) hits resting Ask (selling): resting must be LONG (`szi > 0`),
                //   so `szi <= 0` => `(true ^ false) = true` -> cancel!
                // - taker Ask (1) hits resting Bid (buying): resting must be SHORT (`szi < 0`),
                //   so `szi > 0` => `(false ^ true) = true` -> cancel!
                let wrong_polarity = pos.raw() == 0 || ((pos.raw() <= 0) ^ (req.side.as_u8() != 0));
                if wrong_polarity {
                    defer(resting.oid, Some(RestingCancelReason::ReduceOnly));
                    continue;
                }
                let abs_pos = pos.abs_sz();
                let clamped = Sz(resting.sz.raw().min(abs_pos.raw()));
                if clamped < remaining && abs_pos < resting.sz {
                    cancel_resting_after = Some(RestingCancelReason::ReduceOnly);
                }
                clamped
            } else {
                resting.sz
            };

            if avail_resting.is_zero() {
                defer(resting.oid, Some(RestingCancelReason::ReduceOnly));
                continue;
            }

            let mut trade_sz = Sz(avail_resting.raw().min(remaining.raw()));

            // 3. Maker `max_trade_sz` margin clamp (`0x59120c8..0x59120e6`).
            let maker_max = risk.max_trade_sz(
                &resting.user,
                opp_side,
                best_px,
                trade_sz,
                resting.builder.as_ref(),
            );
            if maker_max < trade_sz {
                cancel_resting_after = Some(RestingCancelReason::InsufficientMargin);
                trade_sz = maker_max;
                if trade_sz.is_zero() {
                    defer(resting.oid, Some(RestingCancelReason::InsufficientMargin));
                    continue;
                }
            }

            // 4. Taker `max_trade_sz` margin clamp (`0x59121aa..0x59121f1`).
            let taker_max =
                risk.max_trade_sz(&req.user, req.side, best_px, trade_sz, req.builder.as_ref());
            if taker_max < trade_sz {
                // 0x59121dd replaces the live remainder before 0x590320a
                // subtracts the fill. Never quote or rest the clipped excess.
                taker_limited = true;
                trade_sz = taker_max;
                if trade_sz.is_zero() {
                    if fills.is_empty() {
                        return Err(InsertError::TakerLimit);
                    }
                    // The maker tag is dispatched even on the no-fill arm
                    // at 0x59030eb, before the prior-fill check.
                    if let Some(reason) = cancel_resting_after {
                        defer(resting.oid, Some(reason));
                    }
                    break;
                }
            }

            // Execute fill at resting order's limit price (`best_px`).
            self.record_resting_fill(resting.oid, trade_sz, sink)
                .expect("live maker on the matched level");
            fills.push(FillEvent {
                taker: req.user,
                maker: resting.user,
                taker_oid: req.oid,
                maker_oid: resting.oid,
                taker_side: req.side,
                px: best_px,
                sz: trade_sz,
            });
            risk.on_fill(&req.user, &resting.user, req.side, best_px, trade_sz);
            remaining = Sz(remaining.raw() - trade_sz.raw());

            if trade_sz == resting.sz || cancel_resting_after.is_some() {
                defer(resting.oid, cancel_resting_after);
            }
            if taker_limited || remaining.is_zero() {
                break;
            }
        }

        let mut cancelled_resting = Vec::new();
        for (oid, reason) in statuses.into_iter().chain(cancellations) {
            let slot = self.oid_to_slot[&oid].index;
            let resting = self.slab.get(slot).expect("queued maker still linked").clone();
            let key = opp_side.signed_price_key(resting.limit_px.raw());
            self.unlink_resting_slot(opp_side, key, slot, &resting, sink)
                .map_err(InsertError::Slab)?;
            if let Some(reason) = reason {
                cancelled_resting.push((oid, reason));
            }
        }

        if is_ioc && fills.is_empty() {
            // `#115` `0x590416e..0x590419d`: an IOC/Market order whose sweep
            // unlinked makers without executing any fill rejects as `IocCancel`
            // (reason `0x8000_0000_0000_0008`), keeping those unlinks applied.
            return Err(InsertError::IocCancel);
        }

        // The resting check at 0x5903cfb follows the unlinks, even on
        // a zero-fill rejection. A blocked sweep never retries the limit.
        if self.kind == BookKind::Perp
            && !price_limited
            && !is_ioc
            && !taker_limited
            && !remaining.is_zero()
            && !risk.perp_price_allowed(req.side, req.limit_px)
        {
            if fills.is_empty() {
                return Err(InsertError::PriceBand);
            }
            price_limited = true;
        }

        let mut status = if price_limited {
            OrderStatus::PriceBand {
                filled: Sz(req.sz.raw() - remaining.raw()),
                cancelled: remaining,
            }
        } else if taker_limited {
            OrderStatus::TakerLimit {
                filled: Sz(req.sz.raw() - remaining.raw()),
                cancelled: remaining,
            }
        } else if remaining.is_zero() {
            OrderStatus::Filled
        } else if is_ioc {
            let filled = Sz(req.sz.raw() - remaining.raw());
            OrderStatus::IocRemainderCancelled {
                filled,
                cancelled: remaining,
            }
        } else if self.kind == BookKind::Perp && !risk.reserve_resting(&req, remaining) {
            // 0x5903d91 -> 0x59042f6 retains prior fills and all maker unlinks.
            if fills.is_empty() {
                return Err(InsertError::RestingLimit);
            }
            OrderStatus::RestingLimit {
                filled: Sz(req.sz.raw() - remaining.raw()),
                cancelled: remaining,
            }
        } else {
            self.append_resting(&req, remaining, None, sink)?;
            OrderStatus::Resting {
                oid: req.oid,
                remaining,
            }
        };

        // `#115` `0x5904633..0x5905013`: reconcile every fill-affected user's
        // resting reduce-only FIFO queue in ascending `UserAddress` order.
        if self.kind == BookKind::Perp && !fills.is_empty() {
            let mut affected = BTreeSet::new();
            for fill in &fills {
                affected.insert(fill.taker);
                affected.insert(fill.maker);
            }
            for user in affected {
                // 0x5904899..0x59048a1 also materializes fill-only owners.
                self.note_owner(user);
                self.reconcile_reduce_only_for_user(
                    user,
                    || risk.signed_position(&user),
                    &mut cancelled_resting,
                    sink,
                )
                .map_err(InsertError::Slab)?;
            }
            if let OrderStatus::Resting { oid, ref mut remaining } = status {
                *remaining = self.get_order(oid).map_or(Sz(0), |o| o.sz);
            }
        } else if self.kind == BookKind::Perp
            && req.reduce_only
            && matches!(status, OrderStatus::Resting { .. })
            && self.reduce_only_orders.get(&req.user).is_some_and(|q| q.len() > 1)
        {
            // #115 includes a new reduce-only rest even with zero fills.
            // A lone admitted order already fits. Exchange may also call
            // this layer without positions and run its own pass afterwards.
            let pos = risk.signed_position(&req.user);
            if (pos.raw() > 0) == (req.side == Side::Ask) && req.sz <= pos.abs_sz() {
                self.reconcile_reduce_only_for_user(req.user, || pos, &mut cancelled_resting, sink)
                    .map_err(InsertError::Slab)?;
            }
        }

        Ok(InsertOutcome {
            status,
            fills,
            cancelled_resting,
        })
    }

    /// Already-admitted order from the #115 exchange at 0x23ee035.
    /// The request retains the original size. Only the remainder enters
    /// book and level totals. The level's priority window must be current.
    pub fn append_resting(
        &mut self,
        req: &InsertOrderRequest,
        remaining: Sz,
        priority: Option<u32>,
        sink: &mut impl OverflowSink,
    ) -> Result<Option<u64>, InsertError> {
        let requested = req.sz;
        if remaining.is_zero() {
            return Err(InsertError::ZeroSize);
        }
        if self.oid_to_slot.contains_key(&req.oid) {
            return Err(InsertError::DuplicateOid(req.oid));
        }
        if (req.limit_px.raw() as i64) < 0 {
            return Err(InsertError::Slab(SlabError::NegativePriceKey));
        }
        // A repeated client ID rests: 0x58fc770 keeps both orders and the
        // tracker names the newer one (RE-006-node115-whole-match-call).
        let key = req.side.signed_price_key(req.limit_px.raw());
        let record = OrderRecord {
            oid: req.oid,
            user: req.user,
            side: req.side,
            limit_px: req.limit_px,
            sz: remaining,
            orig_sz: requested,
            reduce_only: req.reduce_only,
            timestamp: req.timestamp,
            tif: Some(req.tif),
            cloid: req.cloid,
            builder: req.builder.clone(),
            prev: None,
            next: None,
            peer_oid: None,
            parent_oid: None,
            child_oids: Vec::new(),
        };
        let half = match req.side {
            Side::Bid => &mut self.bids,
            Side::Ask => &mut self.asks,
        };
        let existed = half.contains_key(&key);
        let (index, before) = {
            let queue = half.entry(key).or_default();
            match queue.link_resting(
                &mut self.slab,
                record,
                priority,
                req.timestamp,
                &mut self.total_book_sz,
                sink,
            ) {
                Ok(linked) => linked,
                Err(err) => {
                    if !existed && queue.level.is_empty() {
                        half.remove(&key);
                    }
                    return Err(InsertError::Slab(err));
                }
            }
        };
        self.oid_to_slot.insert(req.oid, RestingSlot {
            index, priority, unspecified: false,
        });
        if let Some(cloid) = req.cloid {
            self.cloid_tracker.insert((req.user, cloid), req.oid);
        }
        if req.reduce_only && self.kind == BookKind::Perp {
            // 0x23ee035..0x23ee1a8, 0x23eec37. At append the cap is the
            // remainder, even when the original request was larger.
            // A stale queued ID for this OID (kept across its cancel) must
            // not shadow the new rest: replace it so the queue holds the
            // order once, at its new FIFO position with the new cap.
            let queue = self.reduce_only_orders.entry(req.user).or_default();
            queue.retain(|&(queued_oid, _)| queued_oid != req.oid);
            queue.push_back((req.oid, Some(remaining)));
        }
        self.user_slots.entry(req.user).or_default().insert(index);
        self.owners.insert(req.user);
        Ok(before)
    }

    /// Refresh only the price level about to be changed (0x23ee8fd, 0x23cf954).
    pub fn expire_level_priority(&mut self, side: Side, price: Px, now_ms: u64, window_seconds: f64) {
        let half = match side {
            Side::Bid => &mut self.bids,
            Side::Ask => &mut self.asks,
        };
        if let Some(queue) = half.get_mut(&side.signed_price_key(price.raw())) {
            queue.expire_priority(&self.slab, now_ms, window_seconds);
        }
    }

    /// Original bid on the slot. Expiry only changes insertion precedence.
    pub fn order_priority(&self, oid: u64) -> Option<u32> {
        self.oid_to_slot.get(&oid)?.priority
    }

    /// Status fields at resting slot +0x10d and +0x10c on node #115.
    pub fn order_terms(&self, oid: u64) -> Option<(Tif, bool)> {
        let slot = self.oid_to_slot.get(&oid)?;
        Some((self.slab.get(slot.index)?.tif?, slot.unspecified))
    }

    /// Preserve a full-position request after its size has been resolved.
    pub fn mark_size_unspecified(&mut self, oid: u64) -> Option<()> {
        self.oid_to_slot.get_mut(&oid)?.unspecified = true;
        Some(())
    }

    fn unlink_resting_slot(
        &mut self,
        side: Side,
        key: i64,
        slot: SlabIndex,
        resting: &OrderRecord,
        sink: &mut impl OverflowSink,
    ) -> Result<(), SlabError> {
        let mut total = self.total_book_sz;
        let emptied = {
            let half = match side {
                Side::Bid => &mut self.bids,
                Side::Ask => &mut self.asks,
            };
            let mut queue = half.get_mut(&key);
            let level = queue.as_mut().map(|q| &mut q.level);
            let result = self.slab.unlink(slot, level, &mut total, sink)?;
            if let Some(queue) = queue
                && let Some(priority) = self.oid_to_slot.get(&resting.oid).and_then(|s| s.priority)
            {
                queue.priority_orders.remove(&PriorityKey { oid: resting.oid, priority });
            }
            result.is_some_and(|r| r.level_emptied)
        };
        self.total_book_sz = total;
        if emptied {
            self.half_mut(side).remove(&key);
        }
        self.oid_to_slot.remove(&resting.oid);
        // The owner's reduce-only queue keeps the ID. Unlinking leaves it in
        // place on node #115, and the next reconciliation drops missing
        // orders (RE-006-node115-whole-match-call). An order displaced from
        // the tracker by a newer one with the same client ID leaves the
        // newer entry in place.
        if let Some(cloid) = resting.cloid
            && self.cloid_tracker.get(&(resting.user, cloid)) == Some(&resting.oid)
        {
            self.cloid_tracker.remove(&(resting.user, cloid));
        }
        if let Some(slots) = self.user_slots.get_mut(&resting.user) {
            slots.remove(&slot);
            if slots.is_empty() {
                self.user_slots.remove(&resting.user);
            }
        }
        Ok(())
    }

    /// Cancel an order by `(user, oid)` with `#115` `0x23ce3e0` owner check and slab/level unlink.
    pub fn cancel_order(
        &mut self,
        user: &UserAddress,
        oid: u64,
        sink: &mut impl OverflowSink,
    ) -> Result<OrderRecord, CancelError> {
        self.cancel_order_at(user, oid, None, sink)
    }

    /// Refresh a live level at (current milliseconds, window seconds).
    /// None preserves the caller's already-refreshed snapshot.
    pub fn cancel_order_at(
        &mut self,
        user: &UserAddress,
        oid: u64,
        priority_window: Option<(u64, f64)>,
        sink: &mut impl OverflowSink,
    ) -> Result<OrderRecord, CancelError> {
        let slot = self.oid_to_slot.get(&oid).ok_or(CancelError::NotFound)?.index;
        let resting = self.slab.get(slot).ok_or(CancelError::NotFound)?.clone();
        if &resting.user != user {
            return Err(CancelError::WrongOwner);
        }
        // #115 0x23cf954 needs the live key and cursor before 0x23cf9ed.
        if let Some((now_ms, seconds)) = priority_window {
            if (resting.limit_px.raw() as i64) < 0 {
                return Err(CancelError::Slab(SlabError::NegativePriceKey));
            }
            self.expire_level_priority(resting.side, resting.limit_px, now_ms, seconds);
        }
        let key = resting.side.signed_price_key(resting.limit_px.raw());
        self.unlink_resting_slot(resting.side, key, slot, &resting, sink)
            .map_err(CancelError::Slab)?;
        Ok(resting)
    }

    /// Cancel an order by `(user, cloid)` (`struct CancelByCloid`, `#115` `0x5e6493`).
    pub fn cancel_by_cloid(
        &mut self,
        user: &UserAddress,
        cloid: [u8; 16],
        sink: &mut impl OverflowSink,
    ) -> Result<OrderRecord, CancelError> {
        let &oid = self
            .cloid_tracker
            .get(&(*user, cloid))
            .ok_or(CancelError::NotFound)?;
        self.cancel_order(user, oid, sink)
    }

    /// The owner iterator at #115 0x23e0c90 collects the IDs of the
    /// owner's slots, then sorts the IDs before the book is mutated.
    pub fn user_order_ids(&self, user: &UserAddress) -> Vec<u64> {
        let Some(slots) = self.user_slots.get(user) else {
            return Vec::new();
        };
        let mut oids: Vec<u64> = slots
            .iter()
            .filter_map(|&slot| self.slab.get(slot).map(|row| row.oid))
            .collect();
        oids.sort_unstable();
        oids
    }

    /// Cancel all resting orders belonging to `user` in deterministic OID order.
    pub fn cancel_all_for_user(
        &mut self,
        user: &UserAddress,
        sink: &mut impl OverflowSink,
    ) -> Vec<OrderRecord> {
        self.user_order_ids(user).into_iter()
            .filter_map(|oid| self.cancel_order(user, oid, sink).ok())
            .collect()
    }

    /// Replace an owned, compatible order. The caller supplies the resolved
    /// replacement TIF. A subsequent insertion failure keeps the cancellation.
    pub fn modify_order(
        &mut self,
        req: ModifyOrderRequest,
        risk: &mut impl BookRiskOracle,
        sink: &mut impl OverflowSink,
    ) -> Result<(OrderRecord, InsertOutcome), ModifyError> {
        // #115 0x58f9c95 and 0x58f9efb precede cancellation (0x555dce0).
        // Spot admission rejects reduce-only requests before this layer.
        if let Some(old) = self.get_order(req.old_oid)
            && old.user == req.user
            && (old.side != req.new_side || old.reduce_only != req.new_reduce_only)
        {
            return Err(ModifyError::NotAllowed);
        }
        let cancelled = self
            .cancel_order(&req.user, req.old_oid, sink)
            .map_err(ModifyError::Cancel)?;
        let outcome = self
            .insert_order(
                InsertOrderRequest {
                    oid: req.new_oid,
                    user: req.user,
                    side: req.new_side,
                    limit_px: req.new_limit_px,
                    sz: req.new_sz,
                    tif: req.new_tif,
                    reduce_only: req.new_reduce_only,
                    timestamp: req.timestamp,
                    cloid: req.new_cloid,
                    // #115 0x2c27635..0x2c276ec copies the old builder.
                    // The replacement priority is separately zeroed at 0x2c277b1.
                    builder: cancelled.builder.clone(),
                },
                risk,
                sink,
            )
            .map_err(ModifyError::Insert)?;
        Ok((cancelled, outcome))
    }

    /// Compute the volume-weighted impact price on `side` for `target_ntl`, matching node #115
    /// `0x46a6370` (`RE-014-book-impact-walk-115`) by summing resting order sizes per level
    /// through `self.slab` in price-priority order.
    pub fn impact_px(
        &self,
        side: Side,
        target_ntl: node115_assets::qtys::Ntl,
        sink: &mut impl OverflowSink,
    ) -> Option<Px> {
        let levels = self.half(side).iter().map(|(&key, queue)| {
            let sizes = self.slab
                .iter_level_slots(&queue.level)
                .filter_map(|slot| self.slab.get(slot).map(|order| order.sz));
            (Px(key.unsigned_abs()), sizes)
        });
        crate::impact_walk::impact_walk_order_sizes(levels, target_ntl, sink)
    }

    /// Compute `(bid_impact_px, ask_impact_px)` for `target_ntl` matching node #115 `0x44d9060`
    /// (`0x44d91ec` & `0x44d9201` calling `0x46a6370`).
    pub fn impact_pxs(
        &self,
        target_ntl: node115_assets::qtys::Ntl,
        sink: &mut impl OverflowSink,
    ) -> (Option<Px>, Option<Px>) {
        (
            self.impact_px(Side::Bid, target_ntl, sink),
            self.impact_px(Side::Ask, target_ntl, sink),
        )
    }

    /// Produce an L2 snapshot with optional `n_sig_figs` (`2..=5`) and `mantissa` (`2` or `5`)
    /// bucketing (bids rounded down, asks rounded up), capped at `max_levels` per side.
    pub fn l2_snapshot_aggregated(
        &self,
        n_sig_figs: Option<u32>,
        mantissa: Option<u64>,
        max_levels: usize,
    ) -> (Vec<L2Level>, Vec<L2Level>) {
        let raw_bids = self.l2_levels(Side::Bid, usize::MAX);
        let raw_asks = self.l2_levels(Side::Ask, usize::MAX);
        (
            crate::impact_walk::aggregate_l2_levels(
                &raw_bids,
                Side::Bid,
                n_sig_figs,
                mantissa,
                max_levels,
            ),
            crate::impact_walk::aggregate_l2_levels(
                &raw_asks,
                Side::Ask,
                n_sig_figs,
                mantissa,
                max_levels,
            ),
        )
    }

    /// Returns `true` iff the book has both a best bid and a best ask with `best_bid >= best_ask`
    /// (`l1/src/book/book/mod.rs:1153:17` invariant).
    #[must_use]
    pub fn is_crossed(&self) -> bool {
        matches!(self.bbo(), (Some(bid), Some(ask)) if bid.0 >= ask.0)
    }

    /// Asserts the node #115 book-not-crossed invariant (`l1/src/book/book/mod.rs:1153:17`,
    /// `.rodata 0x43f061`: `"book is crossed book=..."`).
    pub fn assert_not_crossed(&self) {
        let bbo = self.bbo();
        assert!(
            !self.is_crossed(),
            "book is crossed bbo={bbo:?}"
        );
    }
}

impl OrderRelations for Book {
    fn find_order_mut(&mut self, user: &UserAddress, oid: u64) -> Option<&mut OrderRecord> {
        let slot = self.oid_to_slot.get(&oid)?.index;
        crate::relations::find_owned_slot_mut(&mut self.slab, slot, user)
    }
}

#[cfg(test)]
mod unbounded_risk_oracle_tests {
    use super::*;

    #[test]
    fn unbounded_risk_oracle_on_fill_handles_large_sz_without_panic_or_sign_inversion() {
        let taker: UserAddress = [0x11; 20];
        let maker: UserAddress = [0x22; 20];

        // Ask fill of 2^63 used to cast to i64::MIN and panic on `-delta`.
        let mut oracle = UnboundedRiskOracle::default();
        oracle.on_fill(&taker, &maker, Side::Ask, Px(100), Sz(1u64 << 63));
        assert_eq!(oracle.signed_position(&taker), Szi(i64::MIN));
        assert_eq!(oracle.signed_position(&maker), Szi(i64::MAX));

        // Bid fill of u64::MAX used to cast to -1i64 and invert both signs.
        let mut oracle = UnboundedRiskOracle::default();
        oracle.on_fill(&taker, &maker, Side::Bid, Px(100), Sz(u64::MAX));
        assert_eq!(oracle.signed_position(&taker), Szi(i64::MAX));
        assert_eq!(oracle.signed_position(&maker), Szi(i64::MIN));

        // Offsetting fill across i64::MAX stays exact in i128 before clamping.
        let mut oracle = UnboundedRiskOracle::default();
        oracle.positions.insert(taker, Szi(i64::MAX));
        oracle.positions.insert(maker, Szi(i64::MIN));
        oracle.on_fill(&taker, &maker, Side::Ask, Px(100), Sz(1u64 << 63));
        assert_eq!(oracle.signed_position(&taker), Szi(-1));
        assert_eq!(oracle.signed_position(&maker), Szi(0));
    }
}
