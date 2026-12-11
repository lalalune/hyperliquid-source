// Compare the native-shaped result with an independent public calendar library.
use chrono::{Datelike, NaiveDate, NaiveDateTime, NaiveTime, Timelike};
use node115_oracle_entry_lifecycle::TimeDifference;

fn encode(t: NaiveDateTime) -> [u8; 12] {
    let mut bytes = [0; 12];
    let date = (t.year() << 13) | (t.ordinal() as i32) << 4 | 7;
    bytes[..4].copy_from_slice(&date.to_le_bytes());
    bytes[4..8].copy_from_slice(&t.num_seconds_from_midnight().to_le_bytes());
    bytes[8..].copy_from_slice(&t.nanosecond().to_le_bytes());
    bytes
}

fn compare(t: NaiveDateTime, baseline: NaiveDateTime) {
    let dt = t.signed_duration_since(baseline);
    let fraction = dt.subsec_nanos();
    let expected = (
        dt.num_seconds() - i64::from(fraction < 0),
        fraction.rem_euclid(1_000_000_000) as u32,
    );
    let observed = TimeDifference::between(&encode(t), &encode(baseline)).unwrap();
    assert_eq!(
        (observed.seconds, observed.nanoseconds),
        expected,
        "{t:?}, {baseline:?}"
    );
}

fn main() {
    let epoch = NaiveDate::from_ymd_opt(2000, 1, 1)
        .unwrap()
        .and_hms_opt(0, 0, 0)
        .unwrap();
    let mut pairs = 0;
    for year in -800..=800 {
        for ordinal in [1, 59, 60, 61, 365, 366] {
            if let Some(day) = NaiveDate::from_yo_opt(year, ordinal) {
                let date = day.and_hms_nano_opt(23, 59, 59, 999_999_999).unwrap();
                compare(date, epoch);
                compare(epoch, date);
                pairs += 2;
            }
        }
    }
    for year in [-262_000, -1, 0, 100, 400, 262_000] {
        let day = NaiveDate::from_yo_opt(year, 1).unwrap();
        for offset in [-1, 0, 1] {
            let other_day = day.checked_add_days(chrono::Days::new(1)).unwrap();
            let other_day = match offset {
                -1 => day.pred_opt().unwrap(),
                0 => day,
                _ => other_day,
            };
            let times = [
                (0, 0),
                (58, 999_999_999),
                (59, 0),
                (59, 1_000_000_000),
                (59, 1_999_999_999),
                (60, 1),
                (86399, 999_999_999),
                (86399, 1_500_000_000),
            ];
            for (s, n) in times {
                for (s2, n2) in times {
                    let t =
                        day.and_time(NaiveTime::from_num_seconds_from_midnight_opt(s, n).unwrap());
                    let u = other_day
                        .and_time(NaiveTime::from_num_seconds_from_midnight_opt(s2, n2).unwrap());
                    compare(t, u);
                    pairs += 1;
                }
            }
        }
    }
    println!("{pairs} signed differences matched chrono 0.4.45");
}
