//! Calendar hour helper (node 115 0x1567ad0..0x1567b94, 196 B).
//!
//! The body matches only when the u8 conversion sits in its own function that
//! is inlined during ThinLTO; crate::time::calendar_hour, the one-line form,
//! compares the seconds as a 64-bit value instead. The target's two panic
//! Locations are line 57, columns 44 and 54, so the original source shape is
//! not established by this split.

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
