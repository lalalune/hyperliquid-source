//! Check vectors derived from the two target tables by verify.py.
#[path = "../../../src/node115-iso-week-date/src/parsed.rs"]
mod parsed;
use node115_iso_week_date::Weekday;
use parsed::{CalendarChecks, IsoDateError::Conflict, resolve_iso_date};
use std::io::{self, BufRead};

fn main() {
    let mut count = 0;
    for line in io::stdin().lock().lines() {
        let line = line.unwrap();
        let mut values = line
            .split_ascii_whitespace()
            .map(|x| x.parse::<i32>().unwrap());
        let [
            iso,
            week,
            index,
            packed,
            year,
            month,
            day,
            ordinal,
            sun,
            mon,
        ] = std::array::from_fn(|_| values.next().unwrap());
        assert!(values.next().is_none());
        let run = |c| {
            resolve_iso_date(
                Some(iso),
                Some(week as u32),
                Weekday::from_monday_index(index as u8),
                c,
            )
        };
        let c = CalendarChecks {
            year: Some(year),
            century: (year >= 0).then_some(year as u32 / 100),
            year_in_century: (year >= 0).then_some(year as u32 % 100),
            month: Some(month as u32),
            day: Some(day as u32),
            ordinal: Some(ordinal as u32),
            sunday_week: Some(sun as u32),
            monday_week: Some(mon as u32),
        };
        assert_eq!(run(c).unwrap().packed, packed, "{line}");
        macro_rules! reject {
            ($field:ident) => {{
                let mut bad = c;
                bad.$field = Some(c.$field.unwrap_or(0) ^ 1);
                assert_eq!(run(bad), Err(Conflict), "{} {line}", stringify!($field));
            }};
        }
        reject!(year);
        reject!(century);
        reject!(year_in_century);
        reject!(month);
        reject!(day);
        reject!(ordinal);
        reject!(sunday_week);
        reject!(monday_week);
        count += 1;
    }
    assert_eq!(count, 146097);
    println!(
        "accepted={count} rejected single-field conflicts={}",
        count * 8
    );
}
