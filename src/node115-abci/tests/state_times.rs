//! Time Exchange field values against the outcomes of #115 map reader
//! 0x2fd7260 interpreted on 191 encodings per field
//! (`RE-012-i11358-state-file-times/records.tsv`).

use node115_abci::state::named_checkpoint::{CheckpointField, encode_named_checkpoint};
use node115_abci::state::state_file::{EXCHANGE_FIELDS, read_state_file};
use node115_abci::state::state_times::{
    EXCHANGE_TIMES, ParseKind, TimeError, decode_time, parse_time, read_times, time_code,
};
use node115_checkpoint_clock_text::parse_checkpoint_clock;

const RECORDS: &str =
    include_str!("../../../research/work-items/RE-012-i11358-state-file-times/records.tsv");

fn hex(text: &str) -> Vec<u8> {
    if text == "-" {
        return Vec::new();
    }
    (0..text.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&text[i..i + 2], 16).unwrap())
        .collect()
}

fn rows() -> Vec<(usize, String, Vec<u8>, String, String)> {
    RECORDS
        .lines()
        .skip(1)
        .map(|line| {
            let c: Vec<&str> = line.split('\t').collect();
            assert_eq!(c.len(), 6, "{line}");
            assert_eq!(c[3], "0x2f6fa30", "{line}");
            (
                c[0].parse().unwrap(),
                c[1].to_owned(),
                hex(c[2]),
                c[4].to_owned(),
                c[5].to_owned(),
            )
        })
        .collect()
}

fn outcome(bytes: &[u8]) -> (String, String) {
    match decode_time(bytes) {
        Ok((value, used)) => {
            assert_eq!(used, bytes.len(), "{bytes:02x?} leaves bytes");
            ("ok".to_owned(), time_code(&value))
        }
        Err(e) => ("err".to_owned(), e.to_string()),
    }
}

/// The text of a fixstr or str8 record, if it is UTF-8.
fn text(bytes: &[u8]) -> Option<&str> {
    let body = match bytes.first()? {
        0xa0..=0xbf => &bytes[1..],
        0xd9 => bytes.get(2..)?,
        _ => return None,
    };
    let len = if bytes[0] == 0xd9 {
        usize::from(bytes[1])
    } else {
        usize::from(bytes[0] & 31)
    };
    std::str::from_utf8(body.get(..len)?)
        .ok()
        .filter(|_| body.len() == len)
}

#[test]
fn every_record_matches_the_interpreted_reader() {
    let rows = rows();
    assert_eq!(rows.len(), 3 * 191);
    let mut fields: Vec<usize> = rows.iter().map(|r| r.0).collect();
    fields.dedup();
    assert_eq!(fields, EXCHANGE_TIMES);
    for (index, name, bytes, result, detail) in &rows {
        assert_eq!(EXCHANGE_FIELDS[*index], name);
        assert_eq!(
            outcome(bytes),
            (result.clone(), detail.clone()),
            "field {index} {name} value {bytes:02x?}"
        );
    }
}

#[test]
fn the_checkpoint_clock_parser_agrees_on_every_text() {
    // node115-checkpoint-clock-text (RE-017) parses the same text for the
    // checkpoint Context; #115 uses the same reader 0x2f6fa30 there. Its
    // acceptance and value must equal #115's on every str record.
    let mut texts = 0;
    for (index, _, bytes, result, detail) in rows() {
        if index != 15 {
            continue;
        }
        let Some(text) = text(&bytes) else { continue };
        texts += 1;
        let clock = parse_checkpoint_clock(text);
        match result.as_str() {
            "ok" => assert_eq!(clock.map(|c| time_code(&c)), Some(detail), "{text:?}"),
            _ => assert_eq!(clock, None, "{text:?} is refused by #115 ({detail})"),
        }
    }
    assert_eq!(texts, 88);
}

#[test]
fn a_changed_record_is_caught() {
    // Control: the comparison is not vacuous. Each mutated expectation differs.
    for (_, _, bytes, result, detail) in rows().into_iter().step_by(17) {
        let got = outcome(&bytes);
        assert_eq!(got, (result.clone(), detail.clone()));
        let flipped = if result == "ok" { "err" } else { "ok" };
        assert_ne!(got, (flipped.to_owned(), detail.clone()));
        assert_ne!(got, (result, format!("{detail}x")));
    }
}

#[test]
fn range_checks_happen_while_scanning() {
    // A month, hour or i32-overflowing year out of range is refused at once,
    // before the missing tail is noticed; a bad day of month or a year past
    // the date range only after the whole text was scanned.
    assert_eq!(parse_time("2024-13-01T00:00"), Err(ParseKind::OutOfRange));
    assert_eq!(parse_time("2024-01-01T24:00"), Err(ParseKind::OutOfRange));
    assert_eq!(parse_time("+2147483648"), Err(ParseKind::OutOfRange));
    assert_eq!(parse_time("2024-02-30"), Err(ParseKind::TooShort));
    assert_eq!(parse_time("+262143"), Err(ParseKind::TooShort));
    assert_eq!(
        parse_time("2024-02-30T00:00:00"),
        Err(ParseKind::OutOfRange)
    );
    assert_eq!(
        decode_time(&[0xa1, b'x']),
        Err(TimeError::Parse(ParseKind::Invalid))
    );
}

/// Named writer output with `value` for the Time fields and a fixint elsewhere.
fn state_with(value: impl Fn(usize) -> Vec<u8>) -> Vec<u8> {
    encode_named_checkpoint(|field, out| {
        match field {
            CheckpointField::Exchange { slot, .. } if EXCHANGE_TIMES.contains(&slot) => {
                out.extend_from_slice(&value(slot))
            }
            _ => out.push(0),
        }
        Ok::<(), ()>(())
    })
    .unwrap()
}

fn str_of(text: &str) -> Vec<u8> {
    let mut v = vec![0xa0 | text.len() as u8];
    v.extend_from_slice(text.as_bytes());
    v
}

#[test]
fn a_whole_state_file_yields_its_times() {
    let bytes = state_with(|slot| match slot {
        15 => str_of("2024-01-02T03:04:05.678"),
        16 => str_of("1970-01-01T00:00:00"),
        _ => str_of("2024-12-31T23:59:60"),
    });
    let state = read_state_file(&bytes).unwrap();
    let values = read_times(&state).unwrap();
    let codes: Vec<String> = values
        .iter()
        .map(|v| time_code(v.as_ref().unwrap()))
        .collect();
    assert_eq!(
        codes,
        [
            "time:00fd0026:11045:678000000",
            "time:00f6401a:0:0",
            "time:00fd16e6:86399:1000000000"
        ]
    );

    // A Time written as an integer (the other writers' fixint) is refused, naming the field.
    let bad = state_with(|slot| match slot {
        16 => vec![0x05],
        _ => str_of("2024-01-02T03:04:05"),
    });
    let state = read_state_file(&bad).unwrap();
    let (name, error) = read_times(&state).unwrap_err();
    assert_eq!(
        (name, error.to_string()),
        ("post_only_until_time", "invalid_type:unsigned:5".to_owned())
    );
}
