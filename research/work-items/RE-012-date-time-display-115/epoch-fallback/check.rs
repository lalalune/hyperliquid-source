use chrono::{
    Datelike, NaiveDate, Timelike,
    format::{ParseErrorKind, Parsed},
};
use epoch_fallback::{Error, Fields, fill};

fn reference(f: Fields, epoch: i64, offset: i32) -> Result<[i32; 4], Error> {
    let mut p = Parsed::new();
    p.timestamp = Some(epoch);
    p.year = f.year;
    p.ordinal = f.ordinal;
    p.hour_div_12 = f.half;
    p.hour_mod_12 = f.hour;
    p.minute = f.minute;
    p.second = f.second;
    p.nanosecond = f.nanos;
    p.to_naive_datetime_with_offset(offset)
        .map(|v| {
            [
                v.year(),
                v.ordinal() as i32,
                v.num_seconds_from_midnight() as i32,
                v.nanosecond() as i32,
            ]
        })
        .map_err(|e| match e.kind() {
            ParseErrorKind::OutOfRange => Error::Range,
            ParseErrorKind::Impossible => Error::Conflict,
            ParseErrorKind::NotEnough => Error::Missing,
            _ => panic!(),
        })
}

fn main() {
    let mut totals = [0; 4];
    let mut check = |f: Fields, epoch, offset| {
        let expected = reference(f, epoch, offset);
        let actual = fill(f, epoch, offset).map(|v| {
            assert_eq!(v.nanos, f.nanos);
            let second = v.second.unwrap();
            let s = (12 * v.half.unwrap() + v.hour.unwrap()) * 3600
                + 60 * v.minute.unwrap()
                + second.min(59);
            let n = v.nanos.unwrap_or_default() + if second == 60 { 1_000_000_000 } else { 0 };
            [
                v.year.unwrap(),
                v.ordinal.unwrap() as i32,
                s as i32,
                n as i32,
            ]
        });
        assert_eq!(actual, expected, "{f:?} {epoch} {offset}");
        totals[actual.err().map_or(0, |e| 1 + e as usize)] += 1;
    };
    let empty = Fields::default();
    let leap = Fields {
        second: Some(60),
        nanos: Some(999999999),
        ..empty
    };
    for day in -73048..=73048 {
        let epoch = day * 86400;
        check(leap, epoch, 0);
        check(leap, epoch - 1, 0);
        check(empty, epoch - 1, 1);
    }
    for s in 0..86400 {
        check(leap, s - 86400, 0);
        check(
            Fields {
                second: Some(12),
                ..empty
            },
            s,
            0,
        );
    }
    let min = NaiveDate::MIN
        .and_hms_opt(0, 0, 0)
        .unwrap()
        .and_utc()
        .timestamp();
    let max = NaiveDate::MAX
        .and_hms_opt(23, 59, 59)
        .unwrap()
        .and_utc()
        .timestamp();
    for epoch in [
        i64::MIN,
        min - 1,
        min,
        min + 1,
        -1,
        0,
        max,
        max + 1,
        i64::MAX,
    ] {
        for offset in [i32::MIN, -1, 0, 1, i32::MAX] {
            for f in [
                empty,
                Fields {
                    year: Some(1970),
                    ..empty
                },
                Fields {
                    ordinal: Some(1),
                    ..empty
                },
                Fields {
                    half: Some(1),
                    ..empty
                },
                Fields {
                    hour: Some(11),
                    ..empty
                },
                Fields {
                    minute: Some(59),
                    ..empty
                },
            ] {
                check(f, epoch, offset);
            }
        }
    }
    std::panic::set_hook(Box::new(|_| {}));
    for result in [
        std::panic::catch_unwind(|| fill(leap, min, 0)).unwrap_err(),
        std::panic::catch_unwind(|| reference(leap, min, 0)).unwrap_err(),
    ] {
        let msg = result
            .downcast_ref::<String>()
            .map(String::as_str)
            .or_else(|| result.downcast_ref::<&str>().copied());
        assert_eq!(msg, Some("`NaiveDateTime - TimeDelta` overflowed"));
    }
    println!(
        "comparisons {} [ok,range,conflict,missing] {totals:?}, minimum leap panic same",
        totals.iter().sum::<usize>()
    );
}
