// Keep Chrono's calendar, parse, and local timezone code live for static inspection.
use chrono::{DateTime, Datelike, Local, NaiveDate, NaiveDateTime, TimeDelta, Utc};
use std::hint::black_box;

fn main() {
    let text = black_box("2025-02-07T13:00:00Z");
    let date = black_box(NaiveDate::from_isoywd_opt(2025, 5, chrono::Weekday::Mon).unwrap());
    black_box(date.iso_week());
    black_box(date.checked_add_days(chrono::Days::new(black_box(3))));
    black_box(Local::now());
    black_box(Utc::now());
    let _ = black_box(DateTime::parse_from_rfc2822(text));
    let _ = black_box(DateTime::parse_from_rfc3339(text));
    let _ = black_box(NaiveDateTime::parse_from_str(text, "%FT%T%z"));
    let _ = black_box(text.parse::<NaiveDateTime>());
    let local = black_box(Local::now().naive_local());
    black_box(local.checked_sub_signed(black_box(TimeDelta::seconds(3))));
    black_box(local.signed_duration_since(black_box(local)));
    black_box(format!("{date:?} {:?} {}", local.time(), local.format(text)));
}
