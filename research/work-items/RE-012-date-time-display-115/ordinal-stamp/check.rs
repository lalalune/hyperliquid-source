use chrono::{
    Datelike, Timelike,
    format::{ParseError, ParseErrorKind, Parsed},
};
use epoch_fallback::{Error, Fields};

fn error(e: ParseError) -> Error {
    match e.kind() {
        ParseErrorKind::OutOfRange => Error::Range,
        ParseErrorKind::Impossible => Error::Conflict,
        ParseErrorKind::NotEnough => Error::Missing,
        _ => panic!(),
    }
}
fn main() {
    let elf = std::fs::read("artifacts/node/115/hl-node").unwrap();
    let pack = |y: i32, o: u32| {
        ((y as u32) << 13) | (o << 4) | u32::from(elf[0x46be3b + y.rem_euclid(400) as usize])
    };
    let mut totals = [0usize; 4];
    let mut check = |year, ordinal, month, epoch| {
        let f = Fields {
            year,
            ordinal,
            half: Some(0),
            hour: Some(0),
            minute: Some(0),
            ..Fields::default()
        };
        let mut p = Parsed::new();
        p.year = year;
        p.ordinal = ordinal;
        p.month = month;
        p.timestamp = epoch;
        p.hour_div_12 = f.half;
        p.hour_mod_12 = f.hour;
        p.minute = f.minute;
        let want = p
            .to_naive_datetime_with_offset(0)
            .map(|v| {
                (
                    pack(v.year(), v.ordinal()),
                    v.num_seconds_from_midnight(),
                    v.nanosecond(),
                )
            })
            .map_err(error);
        let got =
            ordinal_stamp::convert(f, month, epoch, 0).map(|s| (s.date, s.clock[0], s.clock[1]));
        assert_eq!(got, want, "{p:?}");
        totals[got.err().map_or(0, |e| 1 + e as usize)] += 1;
    };
    for y in -262143..=262142 {
        for o in [1, 365, 366] {
            check(Some(y), Some(o), None, None);
        }
    }
    for y in -200..200 {
        for o in 1..=366 {
            let index = ((pack(y, o) >> 3) & 1023) as usize;
            if index > 732 {
                continue;
            }
            let m = ((index + elf[0x46b995 + index] as usize) >> 6) as u32;
            for month in [m, m % 12 + 1, u32::MAX] {
                check(Some(y), Some(o), Some(month), None);
            }
        }
    }
    for year in [
        None,
        Some(-262144),
        Some(262143),
        Some(i32::MIN),
        Some(i32::MAX),
        Some(1970),
    ] {
        for ordinal in [None, Some(0), Some(1), Some(367), Some(u32::MAX)] {
            for month in [None, Some(0), Some(1), Some(2), Some(13)] {
                for epoch in [None, Some(0), Some(-1), Some(31 * 86400), Some(i64::MAX)] {
                    check(year, ordinal, month, epoch);
                }
            }
        }
    }
    println!(
        "ordinal caller {} [ok,range,conflict,missing] {totals:?}",
        totals.iter().sum::<usize>()
    );
}
