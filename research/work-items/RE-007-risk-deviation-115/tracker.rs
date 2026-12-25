// SPDX-License-Identifier: MIT
//! #115 ELF VA 0x433d930. Separate module to preserve the caller boundary.
use books::*;

extern "Rust" {
    fn external_clear(map: &mut TrackerMap, key: &Key) -> Removed;
    fn external_entry(map: &mut TrackerMap, key: Key) -> Entry;
    fn external_ensure(entry: Entry) -> *mut Tracker;
    fn elapsed(now: &Stamp, start: &Stamp) -> (i64, i32);
}

// Model three direct calls without claiming additional code identity for them.
#[inline(never)]
pub unsafe fn entry(map: &mut TrackerMap, key: Key) -> Entry {
    external_entry(map, key)
}
#[inline(never)]
pub unsafe fn ensure(e: Entry) -> *mut Tracker {
    external_ensure(e)
}

#[inline(never)]
pub unsafe fn clear(map: &mut TrackerMap, key: &Key) -> Removed {
    external_clear(map, key)
}

/// # Safety
/// The fixture entry helpers must give exclusive access to a valid Tracker,
/// and elapsed must return a normalized seconds and nanoseconds pair.
#[inline(never)]
#[no_mangle]
pub unsafe fn update(
    map: &mut TrackerMap,
    flag: u8,
    time: &Stamp,
    key: &mut Key,
    amount: Option<i64>,
    _meta: &Meta,
) -> u8 {
    let tracker = &mut *ensure(entry(map, *key));
    let start = tracker.first.get_or_insert(*time);
    tracker.last = Some(*time);
    let (seconds, fraction) = elapsed(time, start);
    let adjust = (seconds < 0) & (fraction > 0);
    let whole = seconds.wrapping_add(adjust as i64);
    let part = if adjust {
        fraction - 1_000_000_000
    } else {
        fraction
    };
    let delta = (whole as f64 + part as f64 / 1e9).max(0.);
    let duration = if delta.is_finite() { delta } else { 0. };
    let limit = tracker.limit;
    let overdue = match key {
        Key::Perp(id, _) if flag == 2 => duration > limit && !matches!(*id, 125 | 135),
        _ => duration > limit,
    };
    if overdue {
        if amount.is_some_and(|n| n <= 10_000_000_000_000) {
            1
        } else {
            2
        }
    } else {
        0
    }
}
