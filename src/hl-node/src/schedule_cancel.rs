//! `scheduleCancel`: a time at which #115 cancels the open orders of an account.
//!
//! The request (`0x2c2cb40`), the search for what is due and the count of each
//! day are those of `node115-schedule-cancel`. This module runs the cancels,
//! which `0x2bf9910` makes before the actions of a block, and stores the times.

use action_wire::Address;
use action_wire::user::orders::OrderId;
use clearinghouse::spot_clearinghouse::SpotClearinghouse;
use exchange::action_dispatch::accounts::AccountState;
pub(crate) use exchange::action_dispatch::schedule_cancel::Tracker;
use exchange::action_dispatch::schedule_cancel::{self, Entry, Moment, Outcome};
use exchange::spot_preprocess::SpotCancellation;
use node115_assets::qtys::NoopOverflowSink;
use node115_assets::{PerpAsset, SpotAsset, SpotMeta, SpotPairMeta, SpotTokenMeta, Token};
use node115_orderbook::Books;
use node115_orderbook::trigger::TriggerBook;

use crate::ledgers::{put, take};
use crate::perp_ledger;
use crate::spot_pairs::SpotPair;
use crate::trades::Venue;

const DAY_MS: u64 = 86_400_000;
/// `0x46aae30`: ordinary spot assets use `10_000 + pair_index` (`pair_index < 100_000`).
const FIRST_SPOT_ASSET: u32 = 10_000;
const MAX_ORDINARY_SPOT_PAIRS: usize = 100_000;
/// Cancel reason passed by `0x2be2411` into `0x2bf9910` (`scheduleCancel`).
const SCHEDULED_CANCEL_CODE: u8 = 15;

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

fn has_links(order: &node115_orderbook::OrderRecord) -> bool {
    order.parent_oid.is_some() || order.peer_oid.is_some() || !order.child_oids.is_empty()
}

/// Cancel the orders of all accounts whose time has come (`0x2be22ca`). `books`
/// has the books of markets that the main DEX does not list.
///
/// In #115, `0x2bf9910` sweeps every perpetual DEX (`0x22f2000` -> `0x23e33b0`
/// in mode 1, which also selects stored trigger orders at `+0x20` via `0x23f64c0`)
/// and then sweeps every spot book (`0x2bf9ce9` -> `0x22f2160` -> `0x23e3680` in
/// mode 1 -> `0x23cdf70` / `Exchange::cancel_spot_order`). The last argument at
/// `0x2be2411` is 0, keeping TWAPs (`0x2d34fc0`).
/// Evidence: `RE-010-node115-scheduled-cancel-triggers`, `RE-010-node115-exchange-spot-removal`.
#[allow(clippy::too_many_arguments)]
pub(crate) fn expire(
    tracker: &mut Tracker,
    venue: &mut Venue,
    books: &mut Books<u32>,
    spot: &mut SpotClearinghouse,
    spot_pairs: &[SpotPair],
    triggers: &mut TriggerBook,
    previous_ms: u64,
    now_ms: u64,
) -> Result<(), String> {
    let now = Moment::from_unix_millis(now_ms).expect("block times are checked in `plan`");
    // Pre-check every due account before `collect_due` clears any deadline or
    // increments `fired_count`, and before cancelling any earlier account's orders.
    let due_users: Vec<Address> = tracker
        .entries
        .iter()
        .filter(|(_, entry)| entry.deadline.is_some_and(|deadline| deadline <= now))
        .map(|(&user, _)| user)
        .collect();

    let mut planned: Vec<(Address, Vec<(PerpAsset, u64)>, Vec<(u32, u64, u64)>)> =
        Vec::with_capacity(due_users.len());
    for user in due_users {
        let mut perp_orders = Vec::new();
        for (asset, book) in venue.perp_books.iter() {
            for order in book.open_orders().into_iter().filter(|order| order.user == user) {
                if has_links(&order) {
                    return Err("a scheduled cancel of linked orders is not implemented".into());
                }
                perp_orders.push((*asset, order.oid));
            }
        }
        let mut spot_orders = Vec::new();
        for (&asset, book) in books.iter() {
            if book.open_order_count(&user) == 0 {
                continue;
            }
            let Some(spot_idx) = asset
                .checked_sub(FIRST_SPOT_ASSET)
                .map(|i| i as usize)
                .filter(|&i| i < MAX_ORDINARY_SPOT_PAIRS)
            else {
                return Err("a scheduled cancel of spot orders is not implemented".into());
            };
            let Some(pair) = spot_pairs.get(spot_idx) else {
                return Err("a scheduled cancel of spot orders is not implemented".into());
            };
            let (Some(base_spec), Some(_quote_spec)) = (spot.tokens.get(pair.base), spot.tokens.get(pair.quote))
            else {
                return Err("a scheduled cancel of spot orders is not implemented".into());
            };
            if base_spec.wei_decimals < base_spec.sz_decimals {
                return Err("a scheduled cancel of spot orders is not implemented".into());
            }
            for order in book.open_orders().into_iter().filter(|order| order.user == user) {
                if has_links(&order) {
                    return Err("a scheduled cancel of linked orders is not implemented".into());
                }
                spot_orders.push((asset, spot_idx as u64, order.oid));
            }
        }
        planned.push((user, perp_orders, spot_orders));
    }

    let has_spot_cancels = planned.iter().any(|(_, _, s)| !s.is_empty());
    let exchange_now = if has_spot_cancels {
        Some(perp_ledger::exchange_time(now_ms).ok_or("block time out of range")?)
    } else {
        None
    };

    // All due accounts passed validation; now consume their schedules and run cancels.
    let _ = schedule_cancel::collect_due(tracker, now);

    let spot_meta = if has_spot_cancels {
        let universe = spot_pairs
            .iter()
            .map(|pair| SpotPairMeta { base: Token(pair.base as u64), quote: Token(pair.quote as u64) })
            .collect();
        let tokens = spot
            .tokens
            .iter()
            .map(|spec| SpotTokenMeta { sz_decimals: spec.sz_decimals, wei_decimals: spec.wei_decimals })
            .collect();
        Some(SpotMeta::new(universe, tokens))
    } else {
        None
    };

    for (user, perp_orders, spot_orders) in planned {
        for (PerpAsset(asset), oid) in perp_orders {
            perp_ledger::cancel(venue, &user, asset as u32, OrderId::Numeric(oid))?
                .map_err(|error| format!("order not removed: {error:?}"))?;
        }
        if !spot_orders.is_empty() {
            let meta = spot_meta.clone().expect("built when spot cancels exist");
            let time = exchange_now.expect("checked when spot cancels exist");
            let prev_meta = std::mem::replace(&mut venue.ex.spot_meta, meta);
            let mut accounts = AccountState::default();
            std::mem::swap(spot, &mut accounts.rewards.spot);
            let outcome: Result<(), String> = (|| {
                let mut sink = NoopOverflowSink;
                for (asset, spot_idx, oid) in spot_orders {
                    let spot_asset = SpotAsset(spot_idx);
                    let book = std::mem::take(books.entry_or_default(asset));
                    venue.ex.spot_orders.books.insert(spot_asset, book);
                    let req = SpotCancellation {
                        asset: spot_asset,
                        user,
                        oid,
                        code: SCHEDULED_CANCEL_CODE,
                    };
                    let res = venue.ex.cancel_spot_order(&mut accounts, req, time, &mut sink);
                    if let Some(updated) = venue.ex.spot_orders.books.remove(&spot_asset) {
                        *books.entry_or_default(asset) = updated;
                    }
                    res.map_err(|error| format!("spot order not removed: {error:?}"))?;
                }
                Ok(())
            })();
            std::mem::swap(spot, &mut accounts.rewards.spot);
            venue.ex.spot_meta = prev_meta;
            outcome?;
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
