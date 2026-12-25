use chrono::{NaiveDateTime, Timelike};
#[inline(never)]
pub fn calendar_hour(t: &NaiveDateTime) -> u8 { std::hint::black_box(t.hour() as u8) }
