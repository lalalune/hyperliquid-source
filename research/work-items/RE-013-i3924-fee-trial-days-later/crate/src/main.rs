use chrono::{NaiveDate, TimeDelta};
use std::hint::black_box;

pub mod days {
    use super::*;

    /// date plus a whole number of days; panics like chrono's Add<TimeDelta> on overflow.
    #[inline(never)]
    pub fn later(date: NaiveDate, days: u32) -> NaiveDate {
        date + TimeDelta::days(days.into())
    }
}

fn main() {
    let d = NaiveDate::from_ymd_opt(2025, 1, 1).unwrap();
    black_box(days::later(black_box(d), black_box(90)));
}
