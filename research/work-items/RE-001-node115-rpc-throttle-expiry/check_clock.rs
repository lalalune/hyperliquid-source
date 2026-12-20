//! Cross-check both request deadlines against the repository's pinned Chrono.
use chrono::{Datelike, NaiveDate, NaiveDateTime, TimeDelta, Timelike};
use node115_consensus::voting::request::{
    prune_if_due,
    state::{RequestBook, RequestTime},
    timed_requests,
};

fn packed(input: NaiveDateTime) -> RequestTime {
    let first = input.date().with_ordinal(1).unwrap();
    let common = first.with_ordinal(366).is_none();
    let weekday = first.weekday().pred().num_days_from_monday();
    let flags = (u32::from(common) << 3) | if weekday == 0 { 7 } else { weekday };
    let date = (input.year() << 13) | ((input.ordinal() << 4) | flags) as i32;
    (date, input.num_seconds_from_midnight(), input.nanosecond())
}

fn main() {
    let mut count = 0;
    let mut day = NaiveDate::from_ymd_opt(-200, 1, 1).unwrap();
    while day.year() < 200 {
        for nanos in [19, 1_000_000_019] {
            let end = day.and_hms_nano_opt(23, 59, 59, nanos).unwrap();
            let start = packed(end);
            let mut book = RequestBook::new();
            let mut actions = Vec::new();
            {
                let mut requests = timed_requests(&mut book, &mut actions, start, 71);
                assert_eq!((requests.decide)([1; 32], 3), Some(71));
            }
            for delta in [-1, 0, 1] {
                let check = |seconds| {
                    packed(end + TimeDelta::seconds(seconds) + TimeDelta::nanoseconds(delta))
                };
                let mut mark = Some(start);
                let gate = check(60);
                let fired = prune_if_due(&mut RequestBook::new(), &mut mark, gate).is_some();
                assert_eq!(fired, delta > 0, "{end} gate {delta}");
                assert_eq!(mark, Some(if fired { gate } else { start }));
                let report = prune_if_due(&mut book, &mut None, check(30)).unwrap();
                assert_eq!(
                    report.pending.len(),
                    usize::from(delta > 0),
                    "{end} lifetime {delta}"
                );
                assert_eq!(report.after, usize::from(delta <= 0));
                count += 2;
            }
        }
        day = day.succ_opt().unwrap();
    }
    assert_eq!(count, 1_753_164);
    println!("146097 days, two subsecond forms, three boundaries, two decisions: {count} passed");
}
