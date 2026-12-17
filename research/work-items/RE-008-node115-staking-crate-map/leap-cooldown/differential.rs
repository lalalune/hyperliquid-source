use chrono::{Datelike, NaiveDate, NaiveDateTime, TimeDelta, Timelike};

fn main() {
    let mut count = 0;
    for day in [1, 739_000, 95_745_398, 95_745_399] {
        let date = NaiveDate::from_num_days_from_ce_opt(day).unwrap();
        for nano in [0, 999_999_999, 1_000_000_000, 1_500_000_000, 1_999_999_999] {
            let start = date.and_hms_nano_opt(23, 59, 59, nano).unwrap();
            for secs in [0, 1, 300, 86_400, 9_223_372_036, u64::MAX] {
                for sub in [0, 1, 499_999_999, 500_000_000, 999_999_999] {
                    let ns = u128::from(secs) * 1_000_000_000 + u128::from(sub);
                    let delta = TimeDelta::nanoseconds(ns.min(i64::MAX as u128) as i64);
                    let end = start.checked_add_signed(delta).unwrap_or(NaiveDateTime::MAX);
                    let observed = JailingTime::new(day, 86_399, nano).cooldown_deadline(secs, sub);
                    let expected = JailingTime::new(
                        end.num_days_from_ce(),
                        end.num_seconds_from_midnight(),
                        end.nanosecond(),
                    );
                    assert_eq!(observed, expected, "{start} + {ns}ns");
                    count += 1;
                }
            }
        }
    }
    println!("{count} Chrono comparisons passed");
}
