//! Scalar Exchange field values against the outcomes of #115 map reader
//! 0x2fd7260 interpreted on 65 encodings per field
//! (`RE-012-i11358-state-file-scalars/records.tsv`).

use node115_abci::state::named_checkpoint::{CheckpointField, encode_named_checkpoint};
use node115_abci::state::state_file::{EXCHANGE_FIELDS, read_state_file};
use node115_abci::state::state_scalars::{
    Codec, EXCHANGE_SCALARS, Scalar, ScalarError, decode_scalar, read_scalars,
};

const RECORDS: &str =
    include_str!("../../../research/work-items/RE-012-i11358-state-file-scalars/records.tsv");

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

fn outcome(index: usize, bytes: &[u8]) -> (String, String) {
    let field = EXCHANGE_SCALARS.iter().find(|f| f.index == index).unwrap();
    match decode_scalar(field, bytes) {
        Ok((value, used)) => {
            assert_eq!(used, bytes.len(), "field {index} {bytes:02x?} leaves bytes");
            ("ok".to_owned(), value.code())
        }
        Err(e) => ("err".to_owned(), e.to_string()),
    }
}

#[test]
fn every_record_matches_the_interpreted_reader() {
    let rows = rows();
    assert_eq!(rows.len(), 12 * 65);
    let mut fields: Vec<usize> = rows.iter().map(|r| r.0).collect();
    fields.dedup();
    assert_eq!(
        fields,
        EXCHANGE_SCALARS.iter().map(|f| f.index).collect::<Vec<_>>()
    );
    for (index, name, bytes, result, detail) in &rows {
        assert_eq!(EXCHANGE_FIELDS[*index], name);
        assert_eq!(
            outcome(*index, bytes),
            (result.clone(), detail.clone()),
            "field {index} {name} value {bytes:02x?}"
        );
    }
}

#[test]
fn a_changed_record_is_caught() {
    // Control: the comparison is not vacuous. Each mutated expectation differs.
    for (index, _, bytes, result, detail) in rows().into_iter().step_by(37) {
        let got = outcome(index, &bytes);
        assert_eq!(got, (result.clone(), detail.clone()));
        let flipped = if result == "ok" { "err" } else { "ok" };
        assert_ne!(got, (flipped.to_owned(), detail.clone()));
        assert_ne!(got, (result, format!("{detail}x")));
    }
}

#[test]
fn codecs_differ_where_the_records_say() {
    let by = |codec: Codec, optional: bool| {
        *EXCHANGE_SCALARS
            .iter()
            .find(|f| f.codec == codec && f.optional == optional)
            .unwrap()
    };
    // -1 is a number, refused by the unsigned helper, and reported by the
    // NtlPriv visitor with its own message; a Duration must not be negative.
    let minus_one = [0xff];
    assert_eq!(
        decode_scalar(&by(Codec::Number, false), &minus_one)
            .unwrap()
            .0,
        Scalar::F64((-1.0f64).to_bits())
    );
    assert!(matches!(
        decode_scalar(&by(Codec::Unsigned, false), &minus_one),
        Err(ScalarError::InvalidValue(_))
    ));
    assert_eq!(
        decode_scalar(&by(Codec::Ntl, true), &minus_one),
        Err(ScalarError::NtlNegative(-1))
    );
    assert_eq!(
        decode_scalar(&by(Codec::Duration, true), &minus_one),
        Err(ScalarError::InvalidDuration)
    );
    // nil is None only in an Option arm.
    assert_eq!(
        decode_scalar(&by(Codec::Unsigned, true), &[0xc0])
            .unwrap()
            .0,
        Scalar::None
    );
    assert!(decode_scalar(&by(Codec::Unsigned, false), &[0xc0]).is_err());
}

/// Named writer output with `value` for the scalar fields and a fixint elsewhere.
fn state_with(value: impl Fn(usize) -> Vec<u8>) -> Vec<u8> {
    encode_named_checkpoint(|field, out| {
        match field {
            CheckpointField::Exchange { slot, .. }
                if EXCHANGE_SCALARS.iter().any(|f| f.index == slot) =>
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
fn a_whole_state_file_yields_its_scalars() {
    let bytes = state_with(|slot| match slot {
        12 => vec![0xcb, 0x3f, 0xf8, 0, 0, 0, 0, 0, 0],
        13 => vec![0xc0],
        23 | 50 => vec![0xc3],
        26 => vec![0x91, 0x07],
        37 => vec![0xca, 0x3f, 0xc0, 0, 0],
        38 | 46 => vec![0xc2],
        _ => vec![0xcd, 0x01, 0x02],
    });
    let state = read_state_file(&bytes).unwrap();
    let values = read_scalars(&state).unwrap();
    let expected = [
        Scalar::F64(1.5f64.to_bits()),
        Scalar::None,
        Scalar::U64(258),
        Scalar::Bool(true),
        Scalar::U64(258),
        Scalar::F64(258.0f64.to_bits()),
        Scalar::U64(7),
        Scalar::F64(1.5f64.to_bits()),
        Scalar::Bool(false),
        Scalar::Bool(false),
        Scalar::Bool(true),
        Scalar::U64(258),
    ];
    assert_eq!(values, expected.map(Some));

    // A bool field written as an integer is refused, naming the field.
    let bad = state_with(|slot| match slot {
        23 | 38 | 50 => vec![0xc2],
        46 => vec![0x01],
        _ => vec![0x05],
    });
    let state = read_state_file(&bad).unwrap();
    let (name, error) = read_scalars(&state).unwrap_err();
    assert_eq!(
        (name, error.to_string()),
        ("hip3_no_cross", "invalid_type:unsigned:1".to_owned())
    );
}
