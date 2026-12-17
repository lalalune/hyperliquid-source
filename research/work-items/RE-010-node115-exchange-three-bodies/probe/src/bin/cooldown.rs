//! RE-010 probe for the 183-day comparison at #115 0x2c59360.
#![forbid(unsafe_code)]
use chrono::{NaiveDateTime, TimeDelta};

#[cfg(not(local_helper))]
use support::saturating_add;

/// Negative control: the same expression defined in the calling crate.
#[cfg(local_helper)]
fn saturating_add(time: &NaiveDateTime, delta: TimeDelta) -> NaiveDateTime {
    time.checked_add_signed(delta).unwrap_or(NaiveDateTime::MAX)
}

/// Only the current time at +0x60 is read. The preceding bytes are unassigned.
pub struct Row {
    _prefix: [u64; 12],
    pub now: NaiveDateTime,
}

#[inline(never)]
pub fn past_cooldown(row: &Row, since: &NaiveDateTime) -> bool {
    let now = row.now;
    now > saturating_add(since, TimeDelta::seconds(183 * 86_400))
}

fn main() {
    // Keep the function reachable for ThinLTO.
    let keep: fn(&Row, &NaiveDateTime) -> bool = past_cooldown;
    std::hint::black_box(keep);
}
