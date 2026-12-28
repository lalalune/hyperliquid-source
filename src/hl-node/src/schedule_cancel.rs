//! `scheduleCancel`: a time at which #115 cancels the open orders of an account.
//!
//! The request (`0x2c2cb40`), the search for what is due and the count of each
//! day are those of `node115-schedule-cancel`. This module runs the cancels,
//! which `0x2bf9910` makes before the actions of a block, and stores the times.

use std::collections::{BTreeMap, BTreeSet};

use action_wire::Address;
use action_wire::user::orders::OrderId;
use clearinghouse::spot_clearinghouse::SpotClearinghouse;
pub(crate) use exchange::action_dispatch::schedule_cancel::Tracker;
use exchange::action_dispatch::schedule_cancel::{self, Entry, Moment, Outcome, Volume, Volumes};
use node115_abci::state::named_checkpoint_typed::NamedCheckpoint;
use node115_assets::PerpAsset;
use node115_orderbook::Books;
use node115_orderbook::trigger::TriggerBook;

use crate::ledgers::{put, take};
use crate::perp_ledger;
use crate::spot_orders::{self, FIRST_SPOT_ASSET};
use crate::spot_pairs::SpotPair;
use crate::trades::Venue;

const DAY_MS: u64 = 86_400_000;
/// `0x46aae30`: ordinary spot assets use `10_000 + pair_index` (`pair_index < 100_000`).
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

pub(crate) fn moment(time_ms: u64) -> Option<Moment> {
    Moment::from_unix_millis(time_ms)
}

/// The two S fields of each user, in perpetual DEX order and then spot.
/// None of the actions admitted after a state-file start can change them.
#[derive(Clone, Debug)]
pub(crate) struct ScheduleVolumes(pub Volumes);

impl PartialEq for ScheduleVolumes {
    fn eq(&self, other: &Self) -> bool {
        self.0.perpetual == other.0.perpetual && self.0.spot == other.0.spot
    }
}

impl Eq for ScheduleVolumes {}

type VolumeRow = (Address, (u64, u64));

impl ScheduleVolumes {
    pub fn read(state: &NamedCheckpoint) -> Self {
        // 0x556962e reads +0x50/+0x58 in every house. 0x556974c reads
        // +0x40/+0x48 on spot. Both missing-user defaults are zero.
        let locus = &state.locus;
        let entry = |user, scaled, raw| ((scaled, raw) != (0, 0)).then_some((user, Volume { scaled, raw }));
        let perpetual = locus.cls.0.iter().map(|house| {
            let rows = &house.user_states.user_to_state.0;
            rows.iter().filter_map(|(u, v)| entry(u.0, v.volume.scaled, v.volume.raw)).collect()
        }).collect();
        let rows = &locus.scl.user_states.0;
        let spot = rows.iter().filter_map(|(u, v)| entry(u.0, v.volume.scaled, v.volume.raw)).collect();
        Self(Volumes { perpetual, spot })
    }

    pub fn encode(&self, out: &mut Vec<u8>) {
        let rows = |map: &BTreeMap<Address, Volume>| {
            map.iter().map(|(&user, v)| (user, (v.scaled, v.raw))).collect::<Vec<_>>()
        };
        put(out, self.0.perpetual.iter().map(rows).collect::<Vec<_>>());
        put(out, rows(&self.0.spot));
    }

    pub fn decode(input: &mut &[u8]) -> Result<Self, String> {
        let map = |rows: Vec<VolumeRow>| {
            rows.into_iter().filter_map(|(user, (scaled, raw))| {
                ((scaled, raw) != (0, 0)).then_some((user, Volume { scaled, raw }))
            }).collect()
        };
        let perpetual = take::<Vec<Vec<VolumeRow>>>(input)?.into_iter().map(map).collect();
        let spot = map(take(input)?);
        Ok(Self(Volumes { perpetual, spot }))
    }
}

/// Set the time, or remove it. An error is a #115 tag.
pub(crate) fn request(
    tracker: &mut Tracker,
    volumes: &Volumes,
    user: Address,
    time: Option<u64>,
    now_ms: u64,
) -> Result<(), u16> {
    // The wrapper at 0x5535d67 checks a present time before the volume
    // lookup at 0x5569580. A smaller, unrepresentable date still gets 0x89.
    if time.is_some_and(|ms| ms >= 0x0ccc_cccc_cccc_cccc) {
        return Err(0x154);
    }
    let now = Moment::from_unix_millis(now_ms).expect("block times are checked in `plan`");
    match schedule_cancel::request(tracker, volumes, user, time, now) {
        Outcome::Accepted => Ok(()),
        refused => Err(refused.native_tag()),
    }
}

/// A time with the nanoseconds below its millisecond.
pub(crate) fn precise(time_ms: u64, sub_ms_ns: u32) -> Option<Moment> {
    let (days, seconds, nanos) = moment(time_ms)?.fields();
    Moment::new(days, seconds, nanos + sub_ms_ns)
}

/// The accounts whose time has come, in the order of #115. Each counts as fired,
/// and a new day clears the counts as in [`expire`].
pub(crate) fn take_due(tracker: &mut Tracker, previous_ms: u64, (now_ms, sub_ms_ns): (u64, u32)) -> BTreeSet<Address> {
    let now = precise(now_ms, sub_ms_ns).expect("block times are checked in `plan`");
    let due = schedule_cancel::collect_due(tracker, now);
    if previous_ms / DAY_MS < now_ms / DAY_MS {
        schedule_cancel::reset_counts(tracker);
    }
    due
}

/// Cancel the orders of all accounts whose time has come (`0x2be22ca`). `books`
/// has the books of markets that the main DEX does not list.
///
/// In #115, `0x2bf9910` sweeps every perpetual DEX (`0x22f2000` -> `0x23e33b0`
/// in mode 1, which also selects stored trigger orders at `+0x20` via `0x23f64c0`)
/// and then sweeps every spot book (`0x2bf9ce9` -> `0x22f2160` -> `0x23e3680` in
/// mode 1 -> `0x23cdf70` / `Exchange::cancel_spot_order`). The last argument at
/// `0x2be2411` is 0, keeping TWAPs (`0x2d34fc0`).
/// Each sweep takes every order of the account in the book, so the links between
/// them do not change the result.
/// Evidence: `RE-010-node115-scheduled-cancel-triggers`, `RE-010-node115-exchange-spot-removal`,
/// `RE-010-i3919-scheduled-cancel-spot-linked`.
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

    let mut planned: Vec<(Address, Vec<(PerpAsset, u64)>, Vec<(u32, u64)>)> =
        Vec::with_capacity(due_users.len());
    for user in due_users {
        let mut perp_orders = Vec::new();
        for (asset, book) in venue.perp_books.iter() {
            for order in book.open_orders().into_iter().filter(|order| order.user == user) {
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
                spot_orders.push((asset, order.oid));
            }
        }
        planned.push((user, perp_orders, spot_orders));
    }

    if planned.iter().any(|(_, _, spot_orders)| !spot_orders.is_empty()) {
        perp_ledger::exchange_time(now_ms).ok_or("block time out of range")?;
    }

    // All due accounts passed validation; now consume their schedules and run cancels.
    let _ = schedule_cancel::collect_due(tracker, now);

    for (user, perp_orders, spot_orders) in planned {
        for (asset, oid) in perp_orders {
            // The cancel of a parent has already taken its children.
            if venue.perp_books.get(&asset).is_some_and(|book| book.get_order(oid).is_none()) {
                continue;
            }
            let PerpAsset(asset) = asset;
            perp_ledger::cancel(venue, &user, asset as u32, OrderId::Numeric(oid))?
                .map_err(|error| format!("order not removed: {error:?}"))?;
        }
        for (asset, oid) in spot_orders {
            if books.get(&asset).is_some_and(|book| book.get_order(oid).is_none()) {
                continue;
            }
            let order = (oid, SCHEDULED_CANCEL_CODE);
            spot_orders::cancel(&mut venue.ex, books, (&mut *spot, spot_pairs), &user, asset, order, now_ms)?;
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
