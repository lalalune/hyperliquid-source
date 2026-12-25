#![allow(dead_code)]
//! Upstream types of the exchange state used by the history recorder.
use node115_base::time::Sample;
use chrono::{NaiveDateTime, TimeDelta};
use std::collections::VecDeque;
use std::time::Duration;

/// 32-byte leg: 16 + 8 + 4 bytes (stand-in field types).
#[derive(Clone)]
pub struct Leg {
    pub a: [u64; 2],
    pub b: u64,
    pub c: u32,
}

/// 96-byte row of three legs.
#[derive(Clone)]
pub struct Snap(pub [Leg; 3]);

/// One history entry: time and a copy of the rows (40 B).
#[repr(C)]
pub struct Hist {
    pub time: Sample,
    pub snaps: Vec<Snap>,
}

/// Appends to the history; ThinLTO imports it into the recorder.
pub fn push_hist(history: &mut VecDeque<Hist>, h: Hist) {
    history.push_back(h);
}

/// The wide nanosecond count is capped at `i64::MAX`, as in node115-base.
fn delta(period: Duration) -> TimeDelta {
    TimeDelta::nanoseconds(period.as_nanos().min(i64::MAX as u128) as i64)
}

/// The sum of node115-base's `Sample + f64` for a period of whole seconds. The recorder calls it with 300, and LLVM folds the conversion.
/// The two copies in 0x54df000 and 0x54df490 call the conversion of an `f64` instead.
pub fn after(time: Sample, seconds: u64) -> Sample {
    Sample(time.0.checked_add_signed(delta(Duration::from_secs(seconds))).unwrap_or(NaiveDateTime::MAX))
}
