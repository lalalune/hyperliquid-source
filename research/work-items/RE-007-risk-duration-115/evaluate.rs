// SPDX-License-Identifier: MIT
//! RE-007 #3916. Independent duration check for the special-key path at
//! 0x366f900. Build only with the offline fixture library in this packet.
use books::*;
use std::mem::MaybeUninit;

extern "Rust" {
    fn current(which: Special, proposed: f64) -> Current;
    fn config(map: &PolicyMap, key: PolicyKey) -> Policy;
    fn external_discard(e: &mut Current);
    fn external_clear(map: &mut TrackerMap, key: &ClearKey) -> Removed;
    fn external_entry(map: &mut TrackerMap, key: EntryKey) -> Entry;
    fn external_ensure(entry: Entry) -> *mut Tracker;
    fn elapsed(now: &Stamp, start: &Stamp) -> (i64, i32);
    #[track_caller]
    fn alert(code: u8);
}

// Preserve direct Rust call boundaries. The forwarding functions implement
// no helper behavior. The separate offline harness supplies the test doubles.
#[inline(never)]
unsafe fn clear(map: &mut TrackerMap, key: &ClearKey) -> Removed {
    external_clear(map, key)
}

#[inline(never)]
unsafe fn discard(e: &mut Current) {
    external_discard(e)
}

#[inline(never)]
unsafe fn entry(map: &mut TrackerMap, key: EntryKey) -> Entry {
    external_entry(map, key)
}

#[inline(never)]
unsafe fn ensure(e: Entry) -> *mut Tracker {
    external_ensure(e)
}

/// # Safety
/// The helpers must satisfy the modeled Rust ABI, initialize the payload on
/// tag 418 and give exclusive access to a valid tracker through the update.
#[no_mangle]
pub unsafe fn evaluate(
    oracle: &mut Oracle,
    now: &Stamp,
    _flag: u8,
    which: Special,
    proposed: f64,
    _old: f64,
    _base: *const u8,
) -> bool {
    // Snapshot both fields before cleanup. Only read the payload on success.
    let (tag, price) = {
        let mut result = current(which, proposed);
        let tag = result.tag;
        let payload = result.price;
        if tag != 418 {
            discard(&mut result);
        }
        (tag, payload)
    };

    let key = ClearKey(0, which, MaybeUninit::uninit());
    let (active, tracker) = {
        let policy = config(&oracle.policy, PolicyKey(0, which, MaybeUninit::uninit()));
        let active = match policy.mode {
            0 => policy.enabled,
            1 => false,
            _ => return false,
        };
        let tolerance = policy.tolerance.max(0.);
        if let Some(stored) = lookup(&oracle.prices, &Key::Special(which)) {
            if stored.price != 0 && tag == 418 {
                let px = price.assume_init();
                let lo = stored.price.min(px);
                let hi = stored.price.max(px);
                let deviation = hi as f64 / lo as f64 - 1.;
                if deviation < tolerance {
                    clear(&mut oracle.trackers, &key);
                    return false;
                }
            }
        }
        let tracker = &mut *ensure(entry(
            &mut oracle.trackers,
            EntryKey(0, which, MaybeUninit::uninit()),
        ));
        (active, tracker)
    };

    let start = tracker.first.get_or_insert(*now);
    tracker.last = Some(*now);
    // Turn the normalized negative pair into whole seconds and a signed
    // fractional remainder before converting either component to binary64.
    let (secs, ns) = elapsed(now, start);
    let borrow = (secs < 0) & (ns > 0);
    let whole = secs.wrapping_add(borrow as i64);
    let part = if borrow { ns - 1_000_000_000 } else { ns };
    let seconds = (whole as f64 + part as f64 / 1e9).max(0.);
    let duration = if seconds.is_finite() { seconds } else { 0. };
    if duration > tracker.limit {
        if !active {
            return false;
        }
        alert(8);
    }
    active
}

fn main() {
    fixtures::exercise(evaluate);
}
