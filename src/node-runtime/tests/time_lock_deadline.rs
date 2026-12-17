use chrono::{NaiveDate, NaiveDateTime, TimeDelta};
use node_runtime::time_lock::{Release, check_release};

#[test]
fn social_check_starts_at_the_exact_deadline() {
    let seen = NaiveDate::from_ymd_opt(2024, 2, 27)
        .unwrap()
        .and_hms_nano_opt(12, 0, 1, 42)
        .unwrap();
    let deadline = NaiveDate::from_ymd_opt(2024, 3, 1)
        .unwrap()
        .and_hms_nano_opt(12, 0, 1, 42)
        .unwrap();
    for early in [
        deadline - TimeDelta::days(1),
        deadline - TimeDelta::seconds(1),
        deadline - TimeDelta::nanoseconds(1),
    ] {
        for social in [false, true] {
            assert_eq!(check_release(seen, early, social), Release::TooEarly);
        }
    }
    for now in [deadline, deadline + TimeDelta::nanoseconds(1)] {
        assert_eq!(check_release(seen, now, false), Release::Unverified);
        assert_eq!(check_release(seen, now, true), Release::Allowed);
    }
}

#[test]
fn unrepresentable_deadline_falls_back_to_last_instant() {
    let end = NaiveDateTime::MAX;
    let seen = end - TimeDelta::days(2);
    let prior = end - TimeDelta::nanoseconds(1);
    assert_eq!(check_release(seen, prior, true), Release::TooEarly);
    assert_eq!(check_release(seen, end, false), Release::Unverified);
    assert_eq!(check_release(seen, end, true), Release::Allowed);
}
