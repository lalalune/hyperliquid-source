//! Standalone deadline, compared with #115 0x1570f30 (already registered by
//! RE-001-node115-foundation-observer). Control for the comparison script (MIT).
use chrono::{NaiveDateTime, TimeDelta};
use std::time::Duration;

unsafe extern "Rust" {
    fn hl_secs_to_duration(x: f64) -> Duration;
}

fn ns(secs: f64) -> TimeDelta {
    let d = unsafe { hl_secs_to_duration(secs) };
    TimeDelta::nanoseconds(i64::try_from(d.as_nanos()).unwrap_or(i64::MAX))
}

#[unsafe(no_mangle)]
pub fn w_deadline(t: &NaiveDateTime, secs: f64) -> NaiveDateTime {
    t.checked_add_signed(ns(secs)).unwrap_or(NaiveDateTime::MAX)
}
