//! `scheduleCancel`: a time at which #115 cancels the open orders of an account.
//!
//! The request (`0x2c2cb40`), the search for what is due and the count of each
//! day are those of `node115-schedule-cancel`. This module runs the cancels,
//! which `0x2bf9910` makes before the actions of a block, and stores the times.

use action_wire::Address;
use action_wire::user::orders::OrderId;
pub(crate) use exchange::action_dispatch::schedule_cancel::Tracker;
use exchange::action_dispatch::schedule_cancel::{self, Entry, Moment, Outcome};
use node115_assets::PerpAsset;
use node115_assets::qtys::NoopOverflowSink;
use node115_orderbook::Books;

use crate::ledgers::{put, take};
use crate::perp_ledger;
use crate::trades::Venue;

const DAY_MS: u64 = 86_400_000;

type Row = (Address, (u64, Option<(i32, (u32, u32))>));

/// One zero byte if there is nothing to store.
pub(crate) fn encode(tracker: &Tracker) -> Vec<u8> {
    let row = |(user, entry): (&Address, &Entry)| {
        let deadline = entry.deadline.map(Moment::fields);
        (*user, (entry.fired_count, deadline.map(|(days, seconds, nanos)| (days, (seconds, nanos)))))
    };
    let mut out = Vec::new();
    put(&mut out, tracker.entries.iter().map(row).collect::<Vec<Row>>());
    out
}

pub(crate) fn decode(input: &mut &[u8]) -> Result<Tracker, String> {
    let mut tracker = Tracker::default();
    for (user, (fired_count, deadline)) in take::<Vec<Row>>(input)? {
        let moment = |(days, (seconds, nanos))| Moment::new(days, seconds, nanos).ok_or("a deadline out of range");
        let deadline = deadline.map(moment).transpose()?;
        tracker.entries.insert(user, Entry { fired_count, deadline });
    }
    Ok(tracker)
}

/// Set the time, or remove it. An error is a #115 tag.
pub(crate) fn request(
    tracker: &mut Tracker,
    venue: &Venue,
    user: Address,
    time: Option<u64>,
    now_ms: u64,
) -> Result<(), u16> {
    let now = Moment::from_unix_millis(now_ms).expect("block times are checked in `plan`");
    match schedule_cancel::request(tracker, &venue.open_orders.volumes, user, time, now) {
        Outcome::Accepted => Ok(()),
        refused => Err(refused.native_tag()),
    }
}

/// Cancel the orders of all accounts whose time has come (`0x2be22ca`). `books`
/// has the books of markets that the main DEX does not list.
pub(crate) fn expire(
    tracker: &mut Tracker,
    venue: &mut Venue,
    books: &mut Books<u32>,
    previous_ms: u64,
    now_ms: u64,
) -> Result<(), String> {
    let now = Moment::from_unix_millis(now_ms).expect("block times are checked in `plan`");
    // Plan every due account before collecting any deadline or cancelling
    // anything: a linked order refuses the block, and that refusal must not
    // consume the schedules (or the orders) of the other due accounts.
    let due: Vec<Address> = tracker
        .entries
        .iter()
        .filter(|(_, entry)| entry.deadline.is_some_and(|deadline| deadline <= now))
        .map(|(user, _)| *user)
        .collect();
    let mut plans = Vec::new();
    for user in &due {
        // The books of the other markets hold the spot orders. They are
        // open orders of the account, so the scheduled cancel removes
        // them like the perpetual ones below.
        let mut spot_orders = Vec::new();
        for (asset, book) in books.iter() {
            for order in book.open_orders_for_user(user) {
                if order.parent_oid.is_some() || order.peer_oid.is_some() || !order.child_oids.is_empty() {
                    return Err("a scheduled cancel of linked spot orders is not implemented".into());
                }
                spot_orders.push((*asset, order.oid));
            }
        }
        // The stored trigger orders stay: the last argument at `0x2be2411` is 0.
        let mut orders = Vec::new();
        for (asset, book) in venue.perp_books.iter() {
            for order in book.open_orders().into_iter().filter(|order| order.user == *user) {
                if order.parent_oid.is_some() || order.peer_oid.is_some() || !order.child_oids.is_empty() {
                    return Err("a scheduled cancel of linked orders is not implemented".into());
                }
                orders.push((*asset, order.oid));
            }
        }
        plans.push((*user, spot_orders, orders));
    }
    schedule_cancel::collect_due(tracker, now);
    for (user, spot_orders, orders) in plans {
        for (asset, oid) in spot_orders {
            books
                .cancel_order(&asset, &user, oid, &mut NoopOverflowSink)
                .map_err(|error| format!("order not removed: {error:?}"))?;
        }
        for (PerpAsset(asset), oid) in orders {
            perp_ledger::cancel(venue, &user, asset as u32, OrderId::Numeric(oid))?
                .map_err(|error| format!("order not removed: {error:?}"))?;
        }
    }
    // `0x2be249d` compares the dates of the last two block times.
    if previous_ms / DAY_MS < now_ms / DAY_MS {
        schedule_cancel::reset_counts(tracker);
    }
    Ok(())
}

#[cfg(test)]
pub(crate) fn sample() -> Tracker {
    let entry = |fired_count, deadline| Entry { fired_count, deadline };
    let entries = [([125; 20], entry(126, None)), ([127; 20], entry(0, Moment::new(739_000, 1, 2)))];
    Tracker { entries: entries.into() }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn stored_times_are_valid() {
        let read = |tracker: &Tracker| decode(&mut &encode(tracker)[..]);
        assert_eq!(read(&sample()), Ok(sample()));
        assert_eq!(encode(&Tracker::default()), [0]);
        let mut bytes = Vec::new();
        let rows: Vec<Row> = vec![([1; 20], (0, Some((739_000, (86_400, 0)))))];
        put(&mut bytes, rows);
        assert!(decode(&mut &bytes[..]).is_err());
    }

    #[test]
    fn a_due_schedule_cancels_spot_orders_too() {
        use crate::trades::Live;
        use exchange::orchestrator::Exchange;
        use node115_assets::Side;
        use node115_assets::qtys::{Px, Sz};
        use node115_orderbook::matching::{InsertOrderRequest, UnboundedRiskOracle};
        use node115_orderbook::tif_name_codec::Tif;

        let (user, other) = ([1; 20], [2; 20]);
        let mut books = Books::new();
        for (oid, owner) in [(50, user), (51, other)] {
            let request = InsertOrderRequest {
                oid,
                user: owner,
                side: Side::Bid,
                limit_px: Px(8_000),
                sz: Sz(2_000),
                tif: Tif::Gtc,
                reduce_only: false,
                timestamp: 0,
                cloid: None,
                builder: None,
            };
            let (risk, sink) = (&mut UnboundedRiskOracle::default(), &mut NoopOverflowSink);
            books.insert_order(10_000, request, risk, sink).unwrap();
        }
        let deadline = Moment::from_unix_millis(10_000);
        let mut tracker = Tracker { entries: [(user, Entry { fired_count: 0, deadline })].into() };
        let mut venue = Venue { ex: Exchange::new(), live: Live::default() };
        expire(&mut tracker, &mut venue, &mut books, 0, 10_000).unwrap();
        let book = books.get(&10_000).unwrap();
        assert_eq!(book.open_order_count(&user), 0);
        assert_eq!(book.open_order_count(&other), 1);
        assert_eq!(tracker.entries[&user], Entry { fired_count: 1, deadline: None });
    }
}
