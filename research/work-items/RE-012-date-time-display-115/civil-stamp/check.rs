use chrono::{
    Datelike, NaiveDate, Timelike,
    format::{ParseErrorKind, Parsed},
};
use civil_stamp::Civil;
use epoch_fallback::{Error, Fields};
fn main() {
    let elf = std::fs::read("artifacts/node/115/hl-node").unwrap();
    let mut totals = [0usize; 4];
    let mut check = |year, month, day, ordinal, weekday: Option<chrono::Weekday>, epoch| {
        let civil = Civil {
            month,
            day,
            weekday: weekday.map(|w| w.num_days_from_monday() as u8),
        };
        let mut p = Parsed::new();
        p.year = year;
        p.month = month;
        p.day = day;
        p.ordinal = ordinal;
        p.weekday = weekday;
        p.timestamp = epoch;
        if epoch.is_none() {
            p.hour_div_12 = Some(0);
            p.hour_mod_12 = Some(0);
            p.minute = Some(0);
        }
        let f = Fields {
            year,
            ordinal,
            half: p.hour_div_12,
            hour: p.hour_mod_12,
            minute: p.minute,
            ..Fields::default()
        };
        let expected = p
            .to_naive_datetime_with_offset(0)
            .map(|v| {
                let flags = elf[0x46be3b + v.year().rem_euclid(400) as usize];
                (
                    ((v.year() as u32) << 13) | (v.ordinal() << 4) | u32::from(flags),
                    v.num_seconds_from_midnight(),
                    v.nanosecond(),
                )
            })
            .map_err(|e| match e.kind() {
                ParseErrorKind::OutOfRange => Error::Range,
                ParseErrorKind::Impossible => Error::Conflict,
                ParseErrorKind::NotEnough => Error::Missing,
                _ => panic!(),
            });
        let got = civil
            .convert(f, epoch, 0)
            .map(|s| (s.date, s.clock[0], s.clock[1]));
        assert_eq!(got, expected, "{p:?}");
        totals[got.err().map_or(0, |e| 1 + e as usize)] += 1;
    };
    let mut entries = 0;
    for y in -200i32..200 {
        let common = (elf[0x46be3b + y.rem_euclid(400) as usize] >> 3) as usize;
        for m in 0..13u32 {
            for d in 0..32u32 {
                let index = (m * 64 + d * 2) as usize + common;
                let delta = elf[0x46c2a8 + index] as i8;
                let date = NaiveDate::from_ymd_opt(y, m, d);
                assert_eq!(delta != 0, date.is_some());
                entries += 1;
                check(Some(y), Some(m), Some(d), None, None, None);
                if let Some(v) = date {
                    let o = v.ordinal();
                    assert_eq!(
                        index as i32 - i32::from(delta),
                        (2 * o) as i32 + common as i32
                    );
                    let w = v.weekday();
                    let t = v.and_hms_opt(12, 34, 56).unwrap().and_utc().timestamp();
                    for (day, ord, wd) in [(d, o, w), (d, o + 1, w), (d, o, w.succ())] {
                        check(Some(y), Some(m), Some(day), Some(ord), Some(wd), None);
                    }
                    for day in [d, d + 1] {
                        check(Some(y), None, Some(day), Some(o), Some(w), None);
                        check(None, Some(m), Some(day), None, Some(w), Some(t));
                    }
                    check(Some(y), Some(m), Some(d), None, None, Some(t + 86400));
                }
            }
        }
    }
    for y in [
        None,
        Some(-262144),
        Some(-262143),
        Some(262142),
        Some(262143),
        Some(i32::MIN),
        Some(i32::MAX),
    ] {
        for m in [None, Some(1), Some(13), Some(u32::MAX)] {
            for d in [None, Some(1), Some(32), Some(u32::MAX)] {
                for o in [None, Some(0), Some(1), Some(u32::MAX)] {
                    for t in [None, Some(0)] {
                        check(y, m, d, o, None, t);
                    }
                }
            }
        }
    }
    println!(
        "calendar table checks {entries}, caller {} [ok,range,conflict,missing] {totals:?}",
        totals.iter().sum::<usize>()
    );
}
