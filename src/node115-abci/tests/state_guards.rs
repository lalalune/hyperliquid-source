//! Guard Exchange field values against the outcomes of #115 map reader
//! 0x2fd7260 interpreted on 400 encodings per field
//! (`RE-012-i11358-state-file-guards/records.tsv`).

use node115_abci::state::named_checkpoint::{CheckpointField, encode_named_checkpoint};
use node115_abci::state::state_file::{EXCHANGE_FIELDS, read_state_file};
use node115_abci::state::state_guards::{
    EXCHANGE_BUCKET_GUARDS, EXCHANGE_ERR_DUR_GUARD, GuardError, bucket_code, decode_bucket_guard,
    decode_err_dur_guard, err_dur_code, read_guards,
};

const RECORDS: &str =
    include_str!("../../../research/work-items/RE-012-i11358-state-file-guards/records.tsv");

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
            let index: usize = c[0].parse().unwrap();
            let reader = if index == EXCHANGE_ERR_DUR_GUARD {
                "0x32a9920"
            } else {
                "0x2f413a0"
            };
            assert_eq!(c[3], reader, "{line}");
            (
                index,
                c[1].to_owned(),
                hex(c[2]),
                c[4].to_owned(),
                c[5].to_owned(),
            )
        })
        .collect()
}

fn outcome(index: usize, bytes: &[u8]) -> (String, String) {
    let result = if index == EXCHANGE_ERR_DUR_GUARD {
        decode_err_dur_guard(bytes).map(|(g, used)| (err_dur_code(&g), used))
    } else {
        decode_bucket_guard(bytes).map(|(g, used)| (bucket_code(&g), used))
    };
    match result {
        Ok((code, used)) => {
            assert_eq!(used, bytes.len(), "{bytes:02x?} leaves bytes");
            ("ok".to_owned(), code)
        }
        Err(e) => ("err".to_owned(), e.to_string()),
    }
}

#[test]
fn every_record_matches_the_interpreted_reader() {
    let rows = rows();
    assert_eq!(rows.len(), 7 * 400);
    let mut fields: Vec<usize> = rows.iter().map(|r| r.0).collect();
    fields.dedup();
    assert_eq!(fields, [4, 5, 11, 14, 20, 33, 43]);
    let mut accepted = 0;
    for (index, name, bytes, result, detail) in &rows {
        assert_eq!(EXCHANGE_FIELDS[*index], name);
        assert!(*index == EXCHANGE_ERR_DUR_GUARD || EXCHANGE_BUCKET_GUARDS.contains(index));
        accepted += usize::from(result == "ok");
        assert_eq!(
            outcome(*index, bytes),
            (result.clone(), detail.clone()),
            "field {index} {name} value {bytes:02x?}"
        );
    }
    assert_eq!(accepted, 6 * 87 + 27);
}

#[test]
fn a_changed_record_is_caught() {
    // Control: the comparison is not vacuous. Each mutated expectation differs.
    for (index, _, bytes, result, detail) in rows().into_iter().step_by(13) {
        let got = outcome(index, &bytes);
        assert_eq!(got, (result.clone(), detail.clone()));
        let flipped = if result == "ok" { "err" } else { "ok" };
        assert_ne!(got, (flipped.to_owned(), detail.clone()));
        assert_ne!(got, (result, format!("{detail}x")));
    }
}

#[test]
fn bucket_millis_is_non_zero_and_extra_bin_bytes_are_ignored() {
    // [5, 0]: the zero is refused with the Unexpected of its own marker family.
    let err = decode_bucket_guard(&[0x92, 0x05, 0x00]).unwrap_err();
    assert_eq!(err.to_string(), "invalid_value:unsigned:0");
    let err = decode_bucket_guard(&[0x92, 0x05, 0xd0, 0x00]).unwrap_err();
    assert_eq!(err.to_string(), "invalid_value:signed:0");
    // a bin value is a sequence of u8; a third byte is not a length mismatch
    let (g, used) = decode_bucket_guard(&[0xc4, 0x03, 0x05, 0x01, 0x01]).unwrap();
    assert_eq!((bucket_code(&g), used), ("bg:5:1".to_owned(), 5));
    // a third array element is
    let err = decode_bucket_guard(&[0x93, 0x05, 0x01, 0x01]).unwrap_err();
    assert_eq!(err.to_string(), "length_mismatch:2");
    // an absent time of ErrDurGuard is None; an absent err_duration is refused
    let only_duration = [&[0x81, 0xac][..], b"err_duration", &[0x05]].concat();
    let (g, _) = decode_err_dur_guard(&only_duration).unwrap();
    assert_eq!(err_dur_code(&g), "edg:4014000000000000:none:none");
    assert_eq!(
        decode_err_dur_guard(&[0x80]).unwrap_err(),
        GuardError::MissingField("err_duration")
    );
}

/// Named writer output with `value` for the guard fields and a fixint elsewhere.
fn state_with(value: impl Fn(usize) -> Vec<u8>) -> Vec<u8> {
    encode_named_checkpoint(|field, out| {
        match field {
            CheckpointField::Exchange { slot, .. }
                if slot == EXCHANGE_ERR_DUR_GUARD || EXCHANGE_BUCKET_GUARDS.contains(&slot) =>
            {
                out.extend_from_slice(&value(slot))
            }
            _ => out.push(0),
        }
        Ok::<(), ()>(())
    })
    .unwrap()
}

#[test]
fn a_whole_state_file_yields_its_guards() {
    let time = b"2024-01-02T03:04:05";
    let bytes = state_with(|slot| match slot {
        11 => [
            &[0x93, 0xcb, 0x3f, 0xf8, 0, 0, 0, 0, 0, 0, 0xc0, 0xb3][..],
            time,
        ]
        .concat(),
        _ => vec![0x92, slot as u8, 0xcd, 0x03, 0xe8],
    });
    let state = read_state_file(&bytes).unwrap();
    let guards = read_guards(&state).unwrap();
    assert_eq!(guards.count(), 7);
    let codes: Vec<String> = guards
        .bucket
        .iter()
        .map(|g| bucket_code(&g.unwrap()))
        .collect();
    assert_eq!(
        codes,
        [
            "bg:4:1000",
            "bg:5:1000",
            "bg:14:1000",
            "bg:20:1000",
            "bg:33:1000",
            "bg:43:1000"
        ]
    );
    assert_eq!(
        err_dur_code(&guards.err_dur.unwrap()),
        "edg:3ff8000000000000:none:00fd0026:11045:0"
    );

    // A guard written as an integer (the other writers' fixint) is refused, naming the field.
    let bad = state_with(|slot| match slot {
        14 => vec![0x05],
        11 => vec![0x91, 0x05],
        _ => vec![0x92, 0x00, 0x01],
    });
    let state = read_state_file(&bad).unwrap();
    let (name, error) = read_guards(&state).unwrap_err();
    assert_eq!(
        (name, error.to_string()),
        ("funding_err_dur_guard", "invalid_length:1".to_owned())
    );
}
