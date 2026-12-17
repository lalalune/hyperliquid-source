use chrono::{
    Datelike, Timelike, Weekday,
    format::{ParseErrorKind, Parsed},
};
use parsed_record::foundation_parsed_timestamp as convert;
use std::mem::{offset_of, size_of};

fn main() {
    let elf = std::fs::read("artifacts/node/115/hl-node").unwrap();
    assert_eq!(size_of::<Parsed>(), 168);
    let mut count = [0usize; 4];
    let mut check = |p: Parsed, offset: i32| {
        let expected = p.to_naive_datetime_with_offset(offset);
        for poison in [0x55, 0xaa] {
            // Use compiler offsets, never inspect uninitialized Rust padding.
            let mut buf = [poison; 168];
            let t = offset_of!(Parsed, timestamp);
            buf[t..t + 8].copy_from_slice(&u64::from(p.timestamp.is_some()).to_le_bytes());
            if let Some(v) = p.timestamp {
                buf[t + 8..t + 16].copy_from_slice(&v.to_le_bytes());
            }
            macro_rules! fields {($($name:ident),*)=>{$({
                let i=offset_of!(Parsed,$name);
                buf[i..i+4].copy_from_slice(&u32::from(p.$name.is_some()).to_le_bytes());
                if let Some(n)=p.$name {buf[i+4..i+8].copy_from_slice(&n.to_le_bytes());}
            })*}}
            fields!(
                year,
                year_div_100,
                year_mod_100,
                isoyear,
                isoyear_div_100,
                isoyear_mod_100,
                month,
                week_from_sun,
                week_from_mon,
                isoweek,
                ordinal,
                day,
                hour_div_12,
                hour_mod_12,
                minute,
                second,
                nanosecond,
                offset
            );
            buf[offset_of!(Parsed, weekday)] =
                p.weekday.map_or(7, |w| w.num_days_from_monday() as u8);
            let mut got = [poison; 12];
            let mut want = got;
            match expected {
                Ok(v) => {
                    let flags = elf[0x46be3b + v.year().rem_euclid(400) as usize];
                    let date = ((v.year() as u32) << 13) | (v.ordinal() << 4) | flags as u32;
                    want[..4].copy_from_slice(&date.to_le_bytes());
                    want[4..8].copy_from_slice(&v.num_seconds_from_midnight().to_le_bytes());
                    want[8..].copy_from_slice(&v.nanosecond().to_le_bytes());
                    count[0] += 1;
                }
                Err(e) => {
                    want[..4].fill(0);
                    want[4] = match e.kind() {
                        ParseErrorKind::OutOfRange => 0,
                        ParseErrorKind::Impossible => 1,
                        ParseErrorKind::NotEnough => 2,
                        _ => panic!(),
                    };
                    count[1 + want[4] as usize] += 1;
                }
            }
            convert(&mut got, &buf, offset);
            assert_eq!(got, want, "{p:?} offset {offset}");
        }
    };
    for epoch in [
        None,
        Some(-1),
        Some(0),
        Some(1),
        Some(86400),
        Some(951782400),
        Some(1609459200),
        Some(-2208988800),
    ] {
        for offset in [-86399, -3600, 0, 1, 3600, 86399] {
            for mask in 0..2048 {
                for mode in 0..8 {
                    let mut p = Parsed::new();
                    let flag = |n: u32| mask & (1i32 << n) != 0;
                    p.timestamp = epoch;
                    p.offset = Some(12345);
                    p.year = flag(0).then_some(1970);
                    p.weekday = flag(1).then_some(Weekday::Thu);
                    p.hour_div_12 = flag(2).then_some(0);
                    p.hour_mod_12 = flag(3).then_some(0);
                    p.minute = flag(4).then_some(0);
                    p.second = flag(5).then_some(if flag(6) { 60 } else { 0 });
                    p.nanosecond =
                        flag(7).then_some(if flag(8) { 1_000_000_000 } else { 987654321 });
                    p.ordinal = flag(9).then_some(1);
                    let k = u32::from(flag(10));
                    match mode {
                        0 => {
                            p.month = Some(1);
                            p.day = Some(1 + k);
                        }
                        1 => p.week_from_sun = Some(k),
                        2 => p.week_from_mon = Some(k),
                        3 => {
                            p.isoyear = Some(1970);
                            p.isoweek = Some(k + 1);
                        }
                        4 => {
                            p.year_div_100 = Some(19);
                            p.year_mod_100 = Some(70 + k as i32);
                        }
                        5 => {
                            p.isoyear_div_100 = Some(19);
                            p.isoyear_mod_100 = Some(70);
                            p.isoweek = Some(1 + k);
                        }
                        6 => {
                            p.minute = Some(59 + k);
                            p.day = Some(31);
                        }
                        _ => {}
                    }
                    check(p, offset);
                }
            }
        }
    }
    println!(
        "record comparisons ok/range/conflict/missing {count:?} total {}",
        count.iter().sum::<usize>()
    );
}
