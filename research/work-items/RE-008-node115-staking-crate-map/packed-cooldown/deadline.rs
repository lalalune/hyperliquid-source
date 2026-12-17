use chrono::{NaiveDateTime, TimeDelta};
use duration::profile_duration;
#[unsafe(no_mangle)]
pub fn deadline(start: &NaiveDateTime, seconds: f64) -> NaiveDateTime {
    let start = *start;
    let nanos = profile_duration(seconds).as_nanos().min(i64::MAX as u128);
    start
        .checked_add_signed(TimeDelta::nanoseconds(nanos as i64))
        .as_ref()
        .unwrap_or(&NaiveDateTime::MAX)
        .to_owned()
}

#[test]
fn packed_deadlines() {
    use chrono::NaiveDate;
    let date = NaiveDate::from_ymd_opt(2016, 12, 31).unwrap();
    let leap = date.and_hms_nano_opt(23, 59, 59, 1_500_000_000).unwrap();
    let next = date.succ_opt().unwrap();
    assert_eq!(
        deadline(&leap, 0.25),
        date.and_hms_nano_opt(23, 59, 59, 1_750_000_000).unwrap()
    );
    assert_eq!(deadline(&leap, 0.5), next.and_hms_opt(0, 0, 0).unwrap());
    assert_eq!(
        deadline(&leap, 300.),
        next.and_hms_nano_opt(0, 4, 59, 500_000_000).unwrap()
    );
    assert_eq!(deadline(&leap, f64::NAN), leap);
    assert_eq!(deadline(&NaiveDateTime::MAX, 1.), NaiveDateTime::MAX);
}
