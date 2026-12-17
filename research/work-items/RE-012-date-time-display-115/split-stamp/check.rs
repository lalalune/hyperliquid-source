use chrono::{
    Datelike, NaiveDate, Timelike,
    format::{ParseErrorKind, Parsed},
};
use civil_stamp::Civil;
use epoch_fallback::{Error, Fields};
fn main() {
    let elf = std::fs::read("artifacts/node/115/hl-node").unwrap();
    let mut totals = [0usize; 4];
    use split_stamp::Split;
    let mut check = |year, century, suffix, ordinal, epoch, offset| {
        let split = Split { century, suffix };
        let civil = Civil::default();
        let mut p = Parsed::new();
        p.year = year;
        p.year_div_100 = century;
        p.year_mod_100 = suffix;
        p.ordinal = ordinal;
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
            .to_naive_datetime_with_offset(offset)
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
        let got = split
            .convert(civil, f, epoch, offset)
            .map(|s| (s.date, s.clock[0], s.clock[1]));
        assert_eq!(got, expected, "{p:?}");
        totals[got.err().map_or(0, |e| 1 + e as usize)] += 1;
    };
    for y in -400..=2399i32 {
        let t = NaiveDate::from_yo_opt(y, 1)
            .unwrap()
            .and_hms_opt(0, 0, 0)
            .unwrap()
            .and_utc()
            .timestamp();
        for c in [None, Some(y / 100), Some(y / 100 + 1)] {
            for s in [None, Some(y % 100), Some((y + 1) % 100), Some(100)] {
                for full in [None, Some(y)] {
                    for o in [None, Some(1), Some(366)] {
                        check(full, c, s, o, None, 0);
                        for offset in [-1, 0, 3600] {
                            check(full, c, s, o, Some(t), offset);
                        }
                    }
                }
            }
        }
    }
    for y in [None, Some(i32::MIN), Some(-1), Some(0), Some(i32::MAX)] {
        for c in [
            None,
            Some(i32::MIN),
            Some(-1),
            Some(0),
            Some(21474836),
            Some(21474837),
            Some(i32::MAX),
        ] {
            for s in [i32::MIN, -1, 0, 47, 48, 69, 70, 99, 100, i32::MAX] {
                for o in [None, Some(1)] {
                    check(y, c, Some(s), o, None, 0);
                }
            }
        }
    }
    println!(
        "total={} success/range/conflict/missing={totals:?}",
        totals.iter().sum::<usize>()
    );
}
