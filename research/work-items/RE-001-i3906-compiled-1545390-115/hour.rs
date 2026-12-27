// SPDX-License-Identifier: MIT
use chrono::{NaiveDateTime, Timelike};
#[inline(never)]
pub fn calendar_hour(time: &NaiveDateTime) -> u8 {
    let hour = u8::try_from(time.hour()).unwrap();
    assert!(hour <= 24);
    hour
}
