use chrono::{
    Datelike, NaiveDate, Timelike,
    format::{ParseErrorKind, Parsed},
};
use civil_stamp::Civil;
use epoch_fallback::{Error, Fields};
fn main() {
    let elf = std::fs::read("artifacts/node/115/hl-node").unwrap();
    let mut totals = [0usize; 4];
    use iso_stamp::Iso;
    use split_stamp::Split;
    let mut check = |iso: Iso,
                     calendar: Split,
                     year,
                     ordinal,
                     month,
                     day,
                     weekday: Option<chrono::Weekday>,
                     epoch| {
        let civil = Civil {
            month,
            day,
            weekday: weekday.map(|w| w.num_days_from_monday() as u8),
        };
        let mut p = Parsed::new();
        p.year = year;
        p.year_div_100 = calendar.century;
        p.year_mod_100 = calendar.suffix;
        p.isoyear = iso.year;
        p.isoyear_div_100 = iso.parts.century;
        p.isoyear_mod_100 = iso.parts.suffix;
        p.isoweek = iso.week;
        p.ordinal = ordinal;
        p.month = month;
        p.day = day;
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
        let got = iso
            .convert(calendar, civil, f, epoch, 0)
            .map(|s| (s.date, s.clock[0], s.clock[1]));
        assert_eq!(got, expected, "{p:?}");
        totals[got.err().map_or(0, |e| 1 + e as usize)] += 1;
    };
    let none = Split::default();
    let mut probes = 0;
    for y in (-200..200i32).chain([
        -262144, -262143, 1969, 1970, 1999, 2000, 2069, 2070, 262142, 262143,
    ]) {
        let flags = elf[0x46be3b + y.rem_euclid(400) as usize];
        let limit = 52 + ((0x406u32 >> flags) & 1);
        for w in (0..=54u32).chain([u32::MAX]) {
            let iso = Iso {
                year: Some(y),
                parts: none,
                week: Some(w),
            };
            check(iso, none, None, None, None, None, None, None);
            for n in 0..7 {
                let wd = chrono::Weekday::try_from(n as u8).unwrap();
                let weekday = Some(wd);
                let date = NaiveDate::from_isoywd_opt(y, w, wd);
                if (-200..200).contains(&y) {
                    assert_eq!(date.is_some(), (1..=limit).contains(&w));
                    if let Some(v) = date {
                        let k = i32::from(flags & 7);
                        let ordinal = 7 * w as i32 + n - if k < 3 { k + 7 } else { k };
                        let jan = NaiveDate::from_yo_opt(y, 1).unwrap();
                        assert_eq!((v - jan).num_days() + 1, i64::from(ordinal));
                    }
                    probes += 1;
                }
                check(iso, none, None, None, None, None, weekday, None);
                if let Some(v) = date {
                    let yr = Some(v.year());
                    let m = Some(v.month());
                    let d = Some(v.day());
                    let o = Some(v.ordinal());
                    let epoch = Some(v.and_hms_opt(12, 0, 0).unwrap().and_utc().timestamp());
                    check(iso, none, yr, o, None, None, weekday, None);
                    check(iso, none, yr, None, m, d, None, None);
                    check(iso, none, None, o, m, d, weekday, epoch);
                    check(iso, none, None, None, m, Some(v.day() + 1), weekday, None);
                    check(
                        Iso {
                            week: Some(w + 1),
                            ..iso
                        },
                        none,
                        yr,
                        o,
                        None,
                        None,
                        None,
                        None,
                    );
                    check(
                        Iso {
                            year: Some(y + 1),
                            ..iso
                        },
                        none,
                        yr,
                        None,
                        m,
                        d,
                        None,
                        None,
                    );
                    check(
                        iso,
                        Split {
                            century: None,
                            suffix: Some(v.year() % 100),
                        },
                        None,
                        None,
                        None,
                        None,
                        weekday,
                        None,
                    );
                    for parts in [
                        Split {
                            century: None,
                            suffix: Some(y % 100),
                        },
                        Split {
                            century: Some(y / 100),
                            suffix: Some(y % 100),
                        },
                        Split {
                            century: Some(20),
                            suffix: None,
                        },
                    ] {
                        let split = Iso {
                            year: None,
                            parts,
                            ..iso
                        };
                        check(split, none, yr, o, None, None, None, None);
                        check(split, none, None, None, None, None, weekday, epoch);
                    }
                }
            }
        }
    }
    println!(
        "target probes={probes} total={} success/range/conflict/missing={totals:?}",
        totals.iter().sum::<usize>()
    );
}
