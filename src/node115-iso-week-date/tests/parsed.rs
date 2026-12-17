#[path = "../src/parsed.rs"]
mod parsed;
use node115_iso_week_date::Weekday::*;
use parsed::{CalendarChecks, IsoDateError::*, resolve_iso_date};

#[test]
fn priority_and_rollover() {
    let mut checks = CalendarChecks {
        year: Some(2020),
        ..Default::default()
    };
    assert_eq!(
        resolve_iso_date(Some(2021), Some(53), None, checks),
        Err(Missing)
    );
    assert_eq!(
        resolve_iso_date(None, Some(0), Some(Monday), checks),
        Err(Missing)
    );
    assert_eq!(
        resolve_iso_date(Some(2020), None, Some(Monday), checks),
        Err(Missing)
    );
    assert_eq!(
        resolve_iso_date(Some(2021), Some(53), Some(Friday), checks),
        Err(OutOfRange)
    );
    let resolve = |c| resolve_iso_date(Some(2020), Some(53), Some(Friday), c);
    assert_eq!(resolve(checks), Err(Conflict));
    checks.year = Some(2021);
    checks.sunday_week = Some(0);
    checks.monday_week = Some(0);
    assert_eq!(resolve(checks).unwrap().ordinal, 1);
}

#[test]
fn split_year_requires_nonnegative_civil_year() {
    let mut checks = CalendarChecks::default();
    let resolve = |c| resolve_iso_date(Some(-1), Some(1), Some(Thursday), c);
    assert_eq!(resolve(checks).unwrap().year, -1);
    checks.century = Some(0);
    assert_eq!(resolve(checks), Err(Conflict));
    checks.century = None;
    checks.year_in_century = Some(99);
    assert_eq!(resolve(checks), Err(Conflict));
}
