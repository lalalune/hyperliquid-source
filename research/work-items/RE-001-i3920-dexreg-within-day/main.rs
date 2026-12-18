//! Clean-room model of the dex-registry one-day window test at node 115 0x3be11d0 (MIT).
#![forbid(unsafe_code)]
use chrono::{NaiveDateTime, TimeDelta};
use support::{duration_from_secs, saturating_add};

/// Only the timestamp at +0x60 is read. The preceding bytes are unassigned stand-ins.
pub struct Row {
    _prefix: [u64; 12],
    pub t: NaiveDateTime,
}

/// True while other is earlier than one day after the row timestamp.
#[inline(never)]
pub fn within_day(row: &Row, other: &NaiveDateTime) -> bool {
    let t = row.t;
    let d = duration_from_secs(86400.0);
    let delta = TimeDelta::nanoseconds(i64::try_from(d.as_nanos()).unwrap_or(i64::MAX));
    *other < saturating_add(&t, delta)
}

fn main() {
    let keep: fn(&Row, &NaiveDateTime) -> bool = within_day;
    std::hint::black_box(keep);
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::NaiveDate;

    fn at(d: u32, h: u32) -> NaiveDateTime { NaiveDate::from_ymd_opt(2026, 1, d).unwrap().and_hms_opt(h, 0, 0).unwrap() }

    #[test]
    fn one_day_window() {
        let row = Row { _prefix: [0; 12], t: at(1, 12) };
        assert!(within_day(&row, &at(2, 11)));
        assert!(!within_day(&row, &at(2, 12)));
        assert!(!within_day(&row, &at(3, 0)));
    }

    #[test]
    fn overflow_saturates_to_max() {
        let row = Row { _prefix: [0; 12], t: NaiveDateTime::MAX };
        assert!(within_day(&row, &at(1, 0)));
        assert!(!within_day(&row, &NaiveDateTime::MAX));
    }
}
