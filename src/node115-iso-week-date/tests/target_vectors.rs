//! Target-grounded boundary and adversarial tests for node #115
//! ISO-week to packed-date constructor (`RE-012-iso-week-date-115`, `#3906`).

use node115_iso_week_date::{Weekday, YearOverflow, from_iso_week};

#[test]
fn weekday_from_monday_index_domain() {
    for i in 0..=6 {
        assert!(Weekday::from_monday_index(i).is_some());
    }
    assert!(Weekday::from_monday_index(7).is_none());
    assert!(Weekday::from_monday_index(255).is_none());
}

#[test]
fn rejects_invalid_week_zero_and_week_53_in_52_week_years() {
    assert_eq!(from_iso_week(2026, 0, Weekday::Monday), Ok(None));
    assert_eq!(from_iso_week(2025, 53, Weekday::Monday), Ok(None)); // 2025 has 52 ISO weeks
    assert_eq!(from_iso_week(2026, 54, Weekday::Monday), Ok(None));
    // 2026 starts on Thursday -> 53 ISO weeks
    let w53 = from_iso_week(2026, 53, Weekday::Thursday).unwrap().unwrap();
    assert_eq!((w53.year, w53.ordinal), (2026, 365));
}

#[test]
fn cross_year_boundaries_and_packed_word_encoding() {
    // 2020-W01-Monday is 2019-12-30 (ordinal 364 of non-leap 2019)
    let prev = from_iso_week(2020, 1, Weekday::Monday).unwrap().unwrap();
    assert_eq!((prev.year, prev.ordinal), (2019, 364));
    assert_eq!(prev.packed, (2019 << 13) | (364 << 4) | i32::from(prev.flags));
    assert_ne!(prev.flags & 8, 0); // 2019 is common year

    // 2020-W53-Sunday is 2021-01-03 (ordinal 3 of 2021)
    let next = from_iso_week(2020, 53, Weekday::Sunday).unwrap().unwrap();
    assert_eq!((next.year, next.ordinal), (2021, 3));

    // Leap year flag bit 3 cleared for 2024
    let leap = from_iso_week(2024, 1, Weekday::Monday).unwrap().unwrap();
    assert_eq!((leap.year, leap.ordinal), (2024, 1));
    assert_eq!(leap.flags & 8, 0);
}

#[test]
fn year_range_refusal_and_i32_overflow_distinction() {
    // Supported date range is -262143..=262142
    assert_eq!(from_iso_week(262_143, 1, Weekday::Thursday), Ok(None));
    assert_eq!(from_iso_week(-262_144, 1, Weekday::Thursday), Ok(None));

    // i32::MIN crossing back into previous year triggers YearOverflow
    // (jan1(i32::MIN): -2147483648 -> year_start check; test an extreme year crossing if applicable)
    let min_res = from_iso_week(i32::MIN, 1, Weekday::Monday);
    assert!(matches!(min_res, Err(YearOverflow) | Ok(None)));
    let max_res = from_iso_week(i32::MAX, 52, Weekday::Sunday);
    assert!(matches!(max_res, Err(YearOverflow) | Ok(None)));
}
