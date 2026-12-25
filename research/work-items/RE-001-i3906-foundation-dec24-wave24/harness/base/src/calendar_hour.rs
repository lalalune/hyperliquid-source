//! Calendar hour helper (node 115 0x1567ad0..0x1567b94, 196 B).
//!
//! This split and the one-line version in `crate::time::calendar_hour` both
//! reproduce the body with different ThinLTO settings. The latter needs the
//! sink pass in the RE-001-node115-foundation-hour replay. The two panic
//! locations at line 57, columns 44 and 54 leave the source shape open.

use crate::time::NaiveDateTime;
use chrono::Timelike;

fn hour_of(time: &NaiveDateTime) -> u8 {
    time.hour().try_into().unwrap()
}

fn checked_hour(hour: u8) -> anyhow::Result<u8> {
    anyhow::ensure!(hour <= 24, "hour out of range: {hour}");
    Ok(hour)
}

/// Hour of day after the u8 conversion and the 0..=24 check, both unwrapped.
pub fn calendar_hour(time: &NaiveDateTime) -> u8 {
    checked_hour(hour_of(time)).unwrap()
}
