//! TWAP execution engine joining `node115-twap-advance`, `node115-twap-quantity`,
//! `node115-twap-limit-price`, and `Book::insert_order` grounded in node #115
//! (`struct TwapState` `0x458360`, `struct TwapHeapKey` `0x5c9d18`).

#[path = "twap_spot_quantity.rs"]
pub mod spot_quantity;

use std::collections::BTreeMap;
use std::num::NonZeroU64;

use node115_assets::pdi::Side;
use node115_assets::qtys::{OverflowSink, Px, Sz};
use node115_fees::UserAddress;
use node115_tif_name_codec::Tif;
use node115_twap_advance as twap_adv;
use node115_twap_limit_price::{MarketFamily, PriceInputs, limit_price};
use node115_twap_quantity::{State as TwapQtyState, TimestampMs, plan as plan_slice};

use crate::matching::{
    Book, BookKind, BookRiskOracle, InsertError, InsertOrderRequest, InsertOutcome,
};

/// Live TWAP order metadata tracked alongside `node115_twap_advance::Tracker`.
#[derive(Clone, Debug, PartialEq)]
pub struct ActiveTwap {
    pub twap_id: u64,
    pub user: UserAddress,
    pub side: Side,
    pub reduce_only: bool,
    pub randomize: bool,
    pub tick: u64,
}

/// Result of executing one due TWAP slice against `Book`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TwapSliceExecution {
    pub twap_id: u64,
    pub user: UserAddress,
    pub slice_oid: u64,
    pub slice_limit_px: Px,
    pub slice_sz: Sz,
    pub filled_sz: Sz,
    pub finished: bool,
    pub outcome: Result<InsertOutcome, InsertError>,
}

/// Cohesive TWAP scheduling & execution engine backed by `node115-twap-advance`,
/// `node115-twap-quantity`, and `node115-twap-limit-price`.
#[derive(Default)]
pub struct TwapEngine {
    pub tracker: twap_adv::Tracker,
    pub meta: BTreeMap<(UserAddress, u64), ActiveTwap>,
}

impl TwapEngine {
    pub fn new() -> Self {
        Self::default()
    }

    /// Register a new TWAP order into the min-heap scheduler (`TwapHeapKey`: `due`, `user`, `twap_id`).
    pub fn add_twap(
        &mut self,
        active: ActiveTwap,
        total_sz: Sz,
        duration_secs: f64,
        first_due: twap_adv::Moment,
    ) {
        twap_adv::start(
            &mut self.tracker,
            active.user,
            active.twap_id,
            total_sz.raw(),
            duration_secs,
            first_due,
        );
        self.meta.insert((active.user, active.twap_id), active);
    }

    /// Cancel an active TWAP order for `(user, twap_id)`.
    pub fn cancel_twap(&mut self, user: UserAddress, twap_id: u64) -> Option<ActiveTwap> {
        // The #115 take path checks the missing-order sentinel before
        // testing emptiness. Advance can leave an empty user on a miss.
        let user_orders = self.tracker.users.get_mut(&user)?;
        user_orders.remove(&twap_id)?;
        if user_orders.is_empty() {
            self.tracker.users.remove(&user);
        }
        self.meta.remove(&(user, twap_id))
    }

    /// Collect one #115 scheduler batch before calling execute_slice for its keys.
    /// Discard canceled heads before testing time. A live future head stops the
    /// scan, so entries behind it remain untouched until a later drain.
    pub fn drain_due(&mut self, now: twap_adv::Moment) -> Vec<(UserAddress, u64)> {
        let mut due = Vec::new();
        while let Some(&std::cmp::Reverse(key)) = self.tracker.queue.peek() {
            let live = self.tracker.users.get(&key.user)
                .is_some_and(|orders| orders.contains_key(&key.order_id));
            if live && (key.days, key.seconds, key.nanos) > now.fields() {
                break;
            }
            self.tracker.queue.pop();
            if live {
                due.push((key.user, key.order_id));
            }
        }
        due
    }

    fn advance_or_finish(&mut self, user: UserAddress, twap_id: u64, now: twap_adv::Moment) -> bool {
        let outcome = twap_adv::advance(&mut self.tracker, user, twap_id, now);
        let finished = matches!(outcome, twap_adv::Outcome::Finish);
        if finished {
            self.cancel_twap(user, twap_id);
        }
        finished
    }

    /// Execute one due TWAP slice at `(now, now_ms)` against `book`, using `#115`
    /// `node115-twap-limit-price`, `node115-twap-quantity`, and `node115-twap-advance`.
    #[allow(clippy::too_many_arguments)]
    pub fn execute_slice(
        &mut self,
        user: UserAddress,
        twap_id: u64,
        slice_oid: u64,
        now: twap_adv::Moment,
        now_ms: u64,
        spot_mid_override: Option<Px>,
        book: &mut Book,
        risk: &mut impl BookRiskOracle,
        sink: &mut impl OverflowSink,
    ) -> Option<TwapSliceExecution> {
        let active = self.meta.get(&(user, twap_id))?.clone();
        let current = *self.tracker.users.get(&user)?.get(&twap_id)?;

        let (top_bid, top_ask) = book.bbo();
        let family = match book.kind() {
            BookKind::Perp => MarketFamily::Perp,
            BookKind::Spot => MarketFamily::Spot,
        };
        let spot_mid = spot_mid_override
            .or_else(|| book.mid_px())
            .map(Px::raw)
            .unwrap_or(0);
        // #115 branches to advance before tick lookup for either missing
        // perp quote or a zero spot midpoint. Invalid ticks remain separate.
        let missing_reference = match family {
            MarketFamily::Perp => top_bid.unwrap_or(Px(0)).raw() == 0
                || top_ask.unwrap_or(Px(0)).raw() == 0,
            MarketFamily::Spot => spot_mid == 0,
        };
        if missing_reference {
            self.advance_or_finish(user, twap_id, now);
            return None;
        }
        let px_raw = limit_price(PriceInputs {
            family,
            side: active.side.as_u8(),
            top_bid: top_bid.map(Px::raw).unwrap_or(0),
            top_ask: top_ask.map(Px::raw).unwrap_or(0),
            spot_mid,
            tick: active.tick,
        })?;
        let nz_px = NonZeroU64::new(px_raw)?;
        // Same no-slice/advance decision as a missing reference or a `None`
        // plan above: a timestamp outside `TimestampMs`' qualified domain
        // must skip this slice and advance, not bail. The due entry was
        // already popped by `drain_due`, so returning here without
        // advancing strands the TWAP - its counter and due time never move,
        // no queue entry remains, and it neither executes nor finishes.
        let Some(ts) = TimestampMs::new(now_ms) else {
            self.advance_or_finish(user, twap_id, now);
            return None;
        };

        let state = TwapQtyState {
            total: current.total,
            filled: current.filled,
            slice_index: current.counter,
            duration: current.duration,
            jitter: active.randomize,
        };
        let planned = match match family {
            MarketFamily::Perp => plan_slice(state, nz_px, ts),
            MarketFamily::Spot => spot_quantity::plan(state, nz_px, now_ms),
        } {
            Some(planned) => planned,
            // `plan` returns `None` for the no-slice/advance decision
            // (target below filled, or zero quantity): the slice is
            // skipped, but the TWAP must still advance. Bailing here
            // strands it - its due entry was already popped, its
            // counter never moves, and every later tick computes the
            // same `None` again, so it never executes or finishes.
            None => {
                self.advance_or_finish(user, twap_id, now);
                return None;
            }
        };

        let slice_sz = Sz(planned.quantity);
        let slice_px = Px(px_raw);
        let outcome = if slice_sz.is_zero() {
            Err(InsertError::ZeroSize)
        } else {
            book.insert_order(
                InsertOrderRequest {
                    oid: slice_oid,
                    user,
                    side: active.side,
                    limit_px: slice_px,
                    sz: slice_sz,
                    tif: Tif::Ioc,
                    reduce_only: active.reduce_only,
                    timestamp: now_ms,
                    cloid: None,
                    builder: None,
                },
                risk,
                sink,
            )
        };

        let filled_raw: u64 = match &outcome {
            Ok(res) => res.fills.iter().map(|f| f.sz.raw()).sum(),
            Err(_) => 0,
        };
        if let Some(ord) = self.tracker.users.get_mut(&user).and_then(|m| m.get_mut(&twap_id)) {
            ord.filled = ord.filled.saturating_add(filled_raw);
        }

        let finished = self.advance_or_finish(user, twap_id, now);

        Some(TwapSliceExecution {
            twap_id,
            user,
            slice_oid,
            slice_limit_px: slice_px,
            slice_sz,
            filled_sz: Sz(filled_raw),
            finished,
            outcome,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::{ActiveTwap, TwapEngine};
    use crate::matching::{Book, BookKind, UnboundedRiskOracle};
    use node115_assets::{
        pdi::Side,
        qtys::{NoopOverflowSink, Px, Sz},
    };
    use node115_twap_advance::Moment;

    #[test]
    fn out_of_domain_timestamp_advances_instead_of_stranding() {
        let user = [1; 20];
        let now = Moment::new(739_000, 100, 0).unwrap();
        let mut engine = TwapEngine::new();
        engine.add_twap(
            ActiveTwap {
                twap_id: 7,
                user,
                side: Side::Bid,
                reduce_only: false,
                randomize: false,
                tick: 1,
            },
            Sz(100),
            600.0,
            now,
        );
        assert_eq!(engine.drain_due(now), vec![(user, 7)]);
        let mut book = Book::new_with_kind(BookKind::Spot);
        let mut risk = UnboundedRiskOracle::default();
        // 2^53 is the first millisecond outside TimestampMs' domain.
        assert!(
            engine
                .execute_slice(
                    user,
                    7,
                    8,
                    now,
                    1u64 << 53,
                    Some(Px(100)),
                    &mut book,
                    &mut risk,
                    &mut NoopOverflowSink,
                )
                .is_none()
        );
        // The slice is skipped, but the TWAP advances and is rescheduled
        // 30 seconds later instead of being stranded with no queue entry.
        assert_eq!(engine.tracker.users[&user][&7].counter, 2);
        assert_eq!(engine.tracker.queue.len(), 1);
        assert_eq!(engine.tracker.queue.peek().unwrap().0.seconds, 130);
        assert!(engine.meta.contains_key(&(user, 7)));
    }
}

#[path = "twap_result_reducer.rs"]
pub mod result_reducer;

#[path = "twap_secondary_take.rs"]
pub mod secondary_take;
