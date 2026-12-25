//! `scheduleCancel`: a time at which #115 cancels the open orders of an account.
//!
//! The request (`0x2c2cb40`), the search for what is due and the count of each
//! day are those of `node115-schedule-cancel`. This module runs the cancels,
//! which `0x2bf9910` makes before the actions of a block, and stores the times.

use action_wire::Address;
use action_wire::user::orders::OrderId;
use clearinghouse::spot_clearinghouse::SpotClearinghouse;
pub(crate) use exchange::action_dispatch::schedule_cancel::Tracker;
use exchange::action_dispatch::schedule_cancel::{self, Entry, Moment, Outcome};
use node115_assets::PerpAsset;
use node115_orderbook::{Book, Books};
use node115_orderbook::trigger::TriggerBook;

use crate::ledgers::{put, take};
use crate::perp_ledger;
use crate::spot_deployment::SpotMarketInputs;
use crate::spot_orders;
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
///
/// A sweep takes every order of the account in the book, so their links do not
/// matter (`0x23ce3e0`, `0x23d0600`). The spot books come after the perpetual ones
/// (`0x22f2160`) and need `market` for the token that an order holds.
/// Evidence: `RE-010-i3919-scheduled-cancel-spot-linked`.
///
/// Stored trigger orders go too: `0x22f2109` sweeps each book in mode 1, which
/// also selects the orders that the owner has off the book (`0x23f64c0`). The
/// last argument at `0x2be2411` is 0, but it only keeps the TWAPs (`0x2d34fc0`).
/// Evidence: `RE-010-node115-scheduled-cancel-triggers`.
pub(crate) fn expire(
    tracker: &mut Tracker,
    venue: &mut Venue,
    books: &mut Books<u32>,
    triggers: &mut TriggerBook,
    (spot, market): (&mut SpotClearinghouse, Option<&SpotMarketInputs>),
    (previous_ms, now_ms): (u64, u64),
) -> Result<(), String> {
    let now = Moment::from_unix_millis(now_ms).expect("block times are checked in `plan`");
    for user in schedule_cancel::collect_due(tracker, now) {
        let held = |book: &Book| -> Vec<u64> {
            book.open_orders().into_iter().filter(|order| order.user == user).map(|order| order.oid).collect()
        };
        let rows = venue.perp_books.iter().flat_map(|(asset, book)| held(book).into_iter().map(|oid| (*asset, oid)));
        let orders: Vec<_> = rows.collect();
        for (PerpAsset(asset), oid) in orders {
            perp_ledger::cancel(venue, &user, asset as u32, OrderId::Numeric(oid))?
                .map_err(|error| format!("order not removed: {error:?}"))?;
        }
        let rows = books.iter().map(|(asset, book)| (*asset, held(book))).filter(|(_, oids)| !oids.is_empty());
        for (asset, oids) in rows.collect::<Vec<_>>() {
            let market = market.ok_or("a scheduled cancel of spot orders without the spot pairs is not implemented")?;
            for oid in oids {
                // A cancel takes the children that the order still has.
                if books.get(&asset).is_some_and(|book| book.get_order(oid).is_none()) {
                    continue;
                }
                spot_orders::cancel(venue, books, (&mut *spot, market), &user, asset, (oid, 15), now_ms)?;
            }
        }
        // They hold no margin. Their market is not stored, so the client ID is
        // looked for in every book. An entry that names another order stays.
        for order in triggers.cancel_all_for_user(&user) {
            let count = venue.ex.open_orders.counts.entry(user).or_default();
            *count = count.saturating_sub(1);
            let Some(cloid) = order.cloid else { continue };
            let perps: Vec<_> = venue.perp_books.iter().map(|(asset, _)| *asset).collect();
            for asset in perps {
                venue.perp_books.entry_or_default(asset).untrack_cloid(user, cloid, order.oid);
            }
            let others: Vec<_> = books.iter().map(|(asset, _)| *asset).collect();
            for asset in others {
                books.entry_or_default(asset).untrack_cloid(user, cloid, order.oid);
            }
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
}
