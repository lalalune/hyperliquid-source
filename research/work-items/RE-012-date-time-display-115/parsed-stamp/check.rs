use chrono::{
    Datelike, NaiveDate, Timelike,
    format::{ParseError, ParseErrorKind, Parsed},
};
use epoch_fallback::{Error, Fields};
use parsed_stamp::{clock, convert, store};

fn error(e: ParseError) -> Error {
    match e.kind() {
        ParseErrorKind::OutOfRange => Error::Range,
        ParseErrorKind::Impossible => Error::Conflict,
        ParseErrorKind::NotEnough => Error::Missing,
        _ => panic!(),
    }
}
fn main() {
    let mut totals = [0usize; 4];
    let mut check = |f: Fields, epoch: Option<i64>, offset: i32, month: Option<u32>| {
        let mut p = Parsed::new();
        p.timestamp = epoch;
        p.year = f.year;
        p.ordinal = f.ordinal;
        p.month = month;
        p.hour_div_12 = f.half;
        p.hour_mod_12 = f.hour;
        p.minute = f.minute;
        p.second = f.second;
        p.nanosecond = f.nanos;
        let expected = p.to_naive_datetime_with_offset(offset).map_err(error);
        assert_eq!(
            clock(f),
            p.to_naive_time()
                .map(|v| [v.num_seconds_from_midnight(), v.nanosecond()])
                .map_err(error)
        );
        let mut bytes = [0xa5; 12];
        let result = convert(f, epoch, offset, |v| {
            let mut q = p.clone();
            q.year = v.year;
            q.ordinal = v.ordinal;
            q.to_naive_date()
                .map(|d| node115_daycount_date::node115_date_from_ce_days(d.num_days_from_ce()))
                .map_err(error)
        });
        store(&mut bytes, result);
        let word = |i: usize| u32::from_le_bytes(bytes[i..i + 4].try_into().unwrap());
        match expected {
            Ok(v) => {
                assert_eq!(
                    [
                        (word(0) as i32) >> 13,
                        ((word(0) >> 4) & 511) as i32,
                        word(4) as i32,
                        word(8) as i32
                    ],
                    [
                        v.year(),
                        v.ordinal() as i32,
                        v.num_seconds_from_midnight() as i32,
                        v.nanosecond() as i32
                    ],
                    "{p:?} {offset}"
                );
                totals[0] += 1;
            }
            Err(e) => {
                let mut sentinel = [0xa5; 12];
                sentinel[..4].fill(0);
                sentinel[4] = e as u8;
                assert_eq!(bytes, sentinel, "{p:?} {offset}");
                totals[1 + e as usize] += 1;
            }
        }
    };
    let base = Fields {
        year: Some(1970),
        ordinal: Some(1),
        half: Some(0),
        hour: Some(0),
        minute: Some(0),
        second: Some(0),
        nanos: None,
    };
    for half in [None, Some(0), Some(1), Some(2)] {
        for hour in [None, Some(0), Some(11), Some(12)] {
            for minute in [None, Some(0), Some(59), Some(60)] {
                for second in [None, Some(0), Some(59), Some(60), Some(61)] {
                    for nanos in [None, Some(0), Some(999999999), Some(1000000000)] {
                        for (year, ordinal, month) in [
                            (None, None, None),
                            (Some(1970), Some(1), None),
                            (Some(1970), Some(1), Some(2)),
                            (Some(1970), Some(400), None),
                            (None, None, Some(2)),
                        ] {
                            for epoch in
                                [None, Some(-1), Some(0), Some(59), Some(60), Some(i64::MAX)]
                            {
                                check(
                                    Fields {
                                        half,
                                        hour,
                                        minute,
                                        second,
                                        nanos,
                                        year,
                                        ordinal,
                                    },
                                    epoch,
                                    0,
                                    month,
                                );
                            }
                        }
                    }
                }
            }
        }
    }
    for y in -262143..=262142 {
        let date = NaiveDate::from_yo_opt(y, 1).unwrap();
        let offset = if y % 2 == 0 { i32::MAX } else { i32::MIN };
        let epoch = date.and_hms_opt(0, 0, 59).unwrap().and_utc().timestamp() - i64::from(offset);
        let f = Fields {
            year: Some(y),
            second: Some(60),
            ..base
        };
        for delta in [0, 1, 2] {
            check(f, Some(epoch + delta), offset, None);
        }
        check(
            Fields {
                year: Some(y),
                second: Some(59),
                ..base
            },
            Some(epoch + 1),
            offset,
            None,
        );
    }
    println!(
        "clock and caller pairs {} [ok,range,conflict,missing] {totals:?}",
        totals.iter().sum::<usize>()
    );
}
