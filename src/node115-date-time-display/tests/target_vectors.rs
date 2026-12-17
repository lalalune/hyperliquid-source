//! Target-grounded boundary and adversarial tests for node #115
//! date/time display renderer (`RE-012-date-time-display-115`, `#3906`).

use node115_date_time_display::{Date, Time, render, render_date, render_time};

#[test]
fn date_constructor_rejects_out_of_range_and_handles_leap_years() {
    assert!(Date::new(2024, 0).is_none());
    assert!(Date::new(2024, 367).is_none());
    assert!(Date::new(2023, 366).is_none());
    assert!(Date::new(1900, 366).is_none()); // century non-leap
    assert!(Date::new(2000, 366).is_some()); // 400-year leap
    assert!(Date::new(262_143, 1).is_none());
    assert!(Date::new(-262_144, 1).is_none());

    let leap_day = Date::new(2024, 60).unwrap();
    assert_eq!(leap_day.year_ordinal(), (2024, 60));
    assert_eq!(render_date(leap_day).as_str(), "2024-02-29");
}

#[test]
fn renders_signed_large_negative_and_four_digit_years() {
    let min_date = Date::new(-262_143, 1).unwrap();
    assert_eq!(render_date(min_date).as_str(), "-262143-01-01");
    let max_date = Date::new(262_142, 365).unwrap();
    assert_eq!(render_date(max_date).as_str(), "+262142-12-31");
    let year_zero = Date::new(0, 1).unwrap();
    assert_eq!(render_date(year_zero).as_str(), "0000-01-01");
    let ten_k = Date::new(10_000, 1).unwrap();
    assert_eq!(render_date(ten_k).as_str(), "+10000-01-01");
}

#[test]
fn time_constructor_and_fractional_width_and_leap_second_rendering() {
    assert!(Time::new(86_400, 0).is_none());
    assert!(Time::new(0, 1_000_000_000).is_none()); // leap second only at sec%60 == 59
    assert!(Time::new(59, 2_000_000_000).is_none());

    assert_eq!(render_time(Time::new(0, 0).unwrap()).as_str(), "00:00:00");
    assert_eq!(
        render_time(Time::new(3661, 123_000_000).unwrap()).as_str(),
        "01:01:01.123"
    );
    assert_eq!(
        render_time(Time::new(3661, 123_456_000).unwrap()).as_str(),
        "01:01:01.123456"
    );
    assert_eq!(
        render_time(Time::new(3661, 123_456_789).unwrap()).as_str(),
        "01:01:01.123456789"
    );
    let leap = Time::new(86_399, 1_500_000_000).unwrap();
    assert_eq!(leap.seconds_nanos(), (86_399, 1_500_000_000));
    assert_eq!(render_time(leap).as_str(), "23:59:60.500");

    let combined = render(Date::new(2026, 298).unwrap(), Time::new(60_493, 0).unwrap());
    assert_eq!(combined.as_str(), "2026-10-25 16:48:13");
}
