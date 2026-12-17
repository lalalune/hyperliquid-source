#[allow(unused_attributes)]
#[path = "../../../../src/node115-date-time-display/src/token_stamp.rs"]
mod token_stamp;
use chrono::{Datelike, NaiveDateTime, Timelike};
use serde_core::Deserialize;
use serde_json::Deserializer;
use token_stamp::foundation_stamp_token;

fn main() {
    let elf = std::fs::read("artifacts/node/115/hl-node").unwrap();
    target_controls(&elf);
    let mut counts = [0usize; 5];
    let mut check = |s: &str| {
        let mut actual = Deserializer::from_str(s);
        let mut oracle = Deserializer::from_str(s);
        match (
            foundation_stamp_token(&mut actual),
            NaiveDateTime::deserialize(&mut oracle),
        ) {
            (Ok(v), Ok(reference)) => {
                counts[0] += 1;
                let flags = elf[0x46be3b + reference.year().rem_euclid(400) as usize];
                let date =
                    ((reference.year() as u32) << 13) | (reference.ordinal() << 4) | flags as u32;
                let words = [
                    date,
                    reference.num_seconds_from_midnight(),
                    reference.nanosecond(),
                ];
                assert_eq!(v.0.as_slice(), words.map(u32::to_le_bytes).concat());
            }
            (Err(a), Err(b)) => {
                assert_eq!(a.classify(), b.classify());
                assert_eq!((a.line(), a.column()), (b.line(), b.column()));
                assert_eq!(a.to_string(), b.to_string(), "{s:?}");
                counts[if a.is_eof() {
                    1
                } else if a.is_syntax() {
                    2
                } else if a.is_data() {
                    3
                } else {
                    4
                }] += 1;
            }
            pair => panic!("{s:?} {pair:?}"),
        }
        let offset = |d: Deserializer<_>| d.into_iter::<bool>().byte_offset();
        assert_eq!(offset(actual), offset(oracle), "{s:?}");
    };
    for prefix in ["", "\r\n", " \t", "\n\n  "] {
        for c in 0..128u8 {
            for stem in [
                "", "t", "tr", "tru", "f", "fa", "fal", "fals", "n", "nu", "nul", "-", "0.", "1e",
                "1e+", "\"\\", "\"\\u000",
            ] {
                check(&format!("{prefix}{stem}{}!", char::from(c)));
            }
        }
        for text in [
            "",
            "[",
            "{",
            "true",
            "false",
            "null",
            "0",
            "-0",
            "-9223372036854775808",
            "18446744073709551615",
            "18446744073709551616",
            "1e400",
            "1e-400",
            "01",
            "-3.5",
            "\"\\uD800\"",
            "\"2024-02-29T12:34:56\"",
            "\"2016-12-31T23:59:60.123Z\"",
            "\"2016-12-31T23:59:60.123\"",
            "\"2023-02-29T12:34:56\"",
            "\"\\u0032024-01-01T00:00:00\"",
            "\"é\"",
            "\"",
            "\"bad",
        ] {
            for suffix in ["", ",true"] {
                check(&format!("{prefix}{text}{suffix}"));
            }
        }
    }
    println!(
        "{} cases [success, EOF, syntax, data, IO] {counts:?}",
        counts.iter().sum::<usize>()
    );
}

fn target_controls(elf: &[u8]) {
    let expectation = std::str::from_utf8(&elf[0x457c60..0x457c80]).unwrap();
    let mut count = 0;
    let mut verify = |token: &str, consumed: usize, column: usize, reason: &str| {
        let stream = format!("\n  {token}");
        let mut reader = Deserializer::from_str(&stream);
        let err = foundation_stamp_token(&mut reader).unwrap_err();
        assert_eq!(
            reader.into_iter::<bool>().byte_offset(),
            3 + consumed,
            "{token:?}"
        );
        assert_eq!((err.line(), err.column()), (2, 2 + column));
        assert_eq!(
            err.to_string(),
            format!("{reason} at line 2 column {}", 2 + column)
        );
        count += 1;
    };
    for (literal, kind) in [
        ("true", "boolean `true`"),
        ("false", "boolean `false`"),
        ("null", "null"),
        ("[", "sequence"),
        ("{", "map"),
    ] {
        let n = if literal.len() == 1 { 0 } else { literal.len() };
        verify(
            &format!("{literal},"),
            n,
            n,
            &format!("invalid type: {kind}, expected {expectation}"),
        );
        for i in 1..n {
            verify(&literal[..i], i, i, "EOF while parsing a value");
            for bad in 32u8..127 {
                if bad != literal.as_bytes()[i] {
                    verify(
                        &format!("{}{}!", &literal[..i], char::from(bad)),
                        i + 1,
                        i + 1,
                        "expected ident",
                    );
                }
            }
        }
    }
    verify("?", 0, 1, "expected value");
    println!("{count} static branch controls passed");
}
