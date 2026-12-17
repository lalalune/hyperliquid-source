//! Helper crate for the probe3 shapes (MIT). Called across crates under ThinLTO.
use chrono::{NaiveDateTime, TimeDelta};
use std::time::Duration;

unsafe extern "Rust" {
    /// Stand-in for the out-of-line seconds-to-Duration helper at #115 0x15ed960 (GOT call).
    pub fn hl_secs_to_duration(x: f64) -> Duration;
}

/// Same body as the matched cooldown helper in RE-010-node115-exchange-three-bodies.
pub fn saturating_add(time: &NaiveDateTime, delta: TimeDelta) -> NaiveDateTime {
    time.checked_add_signed(delta).unwrap_or(NaiveDateTime::MAX)
}

/// Same body as the foundation observer deadline (matched at #115 0x1570f30).
pub fn deadline(start: &NaiveDateTime, seconds: f64) -> NaiveDateTime {
    let start = *start;
    let nanos = unsafe { hl_secs_to_duration(seconds) }.as_nanos().min(i64::MAX as u128) as i64;
    start.checked_add_signed(TimeDelta::nanoseconds(nanos)).unwrap_or(NaiveDateTime::MAX)
}
