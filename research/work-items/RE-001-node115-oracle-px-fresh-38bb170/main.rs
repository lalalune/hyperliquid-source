//! Clean-room model of the oracle price freshness read at node 115 0x38bb170 (MIT).
#![forbid(unsafe_code)]
use chrono::{NaiveDateTime, TimeDelta};
use std::num::NonZeroU64;
use support::{duration_from_secs, saturating_add};

/// One 96-byte oracle row. Only the price at +0x40 and the update time at +0x50 are read;
/// the other words are unassigned stand-ins. repr(C) pins the offsets observed in node 115.
#[repr(C)]
pub struct Row {
    pub _head: [u64; 8],
    pub px: NonZeroU64,
    pub _other: u64,
    pub time: NaiveDateTime,
    pub _tail: u32,
}

pub struct Oracle {
    pub rows: Vec<Row>,
}

impl Oracle {
    /// The price of asset (asset mod 10000) while now is at most 60 s (1800 s when slow)
    /// after its update time; None for a missing row or a stale price.
    #[inline(never)]
    pub fn px(&self, asset: u64, now: &NaiveDateTime, slow: bool) -> Option<NonZeroU64> {
        let row = self.rows.get((asset % 10000) as usize)?;
        let ttl = if slow { 1800.0 } else { 60.0 };
        let t = row.time;
        let d = duration_from_secs(ttl);
        let delta = TimeDelta::nanoseconds(i64::try_from(d.as_nanos()).unwrap_or(i64::MAX));
        if *now <= saturating_add(&t, delta) { Some(row.px) } else { None }
    }
}

fn main() {
    let keep: fn(&Oracle, u64, &NaiveDateTime, bool) -> Option<NonZeroU64> = Oracle::px;
    std::hint::black_box(keep);
}
