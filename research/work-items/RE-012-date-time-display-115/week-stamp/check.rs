use chrono::{
    Datelike, Timelike,
    format::{ParseErrorKind, Parsed},
};
use civil_stamp::Civil;
use epoch_fallback::{Error, Fields};
fn main() {
    let elf = std::fs::read("artifacts/node/115/hl-node").unwrap();
    let mut totals = [0usize; 4];
    use iso_stamp::Iso;
    use split_stamp::Split;
    let mut check = |sunday,
                     monday,
                     iso: Iso,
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
        p.week_from_sun = sunday;
        p.week_from_mon = monday;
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
        let got = week_stamp::Weeks {
            sunday,
            monday,
            iso,
        }
        .convert(calendar, civil, f, epoch, 0)
        .map(|s| (s.date, s.clock[0], s.clock[1]));
        assert_eq!(got, expected, "{p:?}");
        totals[got.err().map_or(0, |e| 1 + e as usize)] += 1;
    };
    let none = Split::default();
    let mut probes = 0;
    for y in (-200..200i32).chain([
        -262144,
        -262143,
        1969,
        1970,
        2000,
        262142,
        262143,
        i32::MAX,
        i32::MIN,
    ]) {
        let flags = elf[0x46be3b + y.rem_euclid(400) as usize];
        for w in (0..=54u32).chain([u32::MAX]) {
            for start in [0, 6] {
                let sun = (start == 6).then_some(w);
                let mon = (start == 0).then_some(w);
                for n in 0..7 {
                    let wd = chrono::Weekday::try_from(n as u8).unwrap();
                    let day = Some(wd);
                    let iso = Iso::default();
                    check(sun, mon, iso, none, Some(y), None, None, None, day, None);
                    // Direct instruction model, including the signed ordinal
                    // test, packed common-year guard and early Range return.
                    let target = if w >= 54 || (y as u32).wrapping_sub(0x3ffff) < 0xfff80002 {
                        Err(Error::Range)
                    } else {
                        let jan = i32::from((flags & 7) + 1) % 7;
                        let o = n + if n < start { 7 } else { 0 } + w as i32 * 7 - jan
                            + if start < jan { 7 } else { 0 }
                            - 6;
                        let packed = (y as u32) << 13 | (o as u32) << 4 | flags as u32;
                        if o <= 0 || o > 366 || packed & 0x1ff8 >= 0x16e1 {
                            Err(Error::Conflict)
                        } else {
                            Ok(packed)
                        }
                    };
                    assert_eq!(
                        week_stamp::Weeks {
                            sunday: sun,
                            monday: mon,
                            iso
                        }
                        .date(
                            none,
                            Civil {
                                weekday: Some(n as u8),
                                ..Default::default()
                            },
                            Fields {
                                year: Some(y),
                                ..Default::default()
                            }
                        ),
                        target
                    );
                    probes += 1;
                    let other = Iso {
                        year: Some(1970),
                        week: Some(1),
                        parts: none,
                    };
                    check(sun, mon, other, none, None, None, None, None, day, None);
                    check(
                        Some(w),
                        Some(1),
                        other,
                        none,
                        Some(y),
                        None,
                        None,
                        None,
                        day,
                        None,
                    );
                    check(sun, mon, iso, none, Some(y), Some(1), None, None, day, None);
                    check(
                        sun,
                        mon,
                        iso,
                        none,
                        Some(y),
                        None,
                        Some(12),
                        Some(31),
                        day,
                        None,
                    );
                    check(sun, mon, iso, none, Some(y), None, Some(0), None, day, None);
                }
                check(
                    sun,
                    mon,
                    Iso::default(),
                    none,
                    Some(y),
                    None,
                    None,
                    None,
                    None,
                    None,
                );
                check(
                    sun,
                    mon,
                    Iso::default(),
                    none,
                    None,
                    None,
                    None,
                    None,
                    Some(chrono::Weekday::Thu),
                    None,
                );
                for epoch in [0, -1, 31536000] {
                    check(
                        sun,
                        mon,
                        Iso::default(),
                        none,
                        None,
                        None,
                        None,
                        None,
                        None,
                        Some(epoch),
                    );
                    check(
                        sun,
                        mon,
                        Iso::default(),
                        Split {
                            suffix: Some(70),
                            century: None,
                        },
                        None,
                        None,
                        None,
                        None,
                        Some(chrono::Weekday::Thu),
                        Some(epoch),
                    );
                }
            }
        }
    }
    println!(
        "direct target probes {probes}, Chrono ok/range/conflict/missing {totals:?}, total {}",
        totals.iter().sum::<usize>()
    );
}
