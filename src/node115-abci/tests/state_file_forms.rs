//! Exchange and Locus values that are not complete records, against the
//! outcomes interpreted from #115's Exchange record reader 0x32caf70
//! (`RE-012-i11358-state-file-exchange-forms/records.tsv`).

use node115_abci::state::state_file::{StateFileError, Unexpected, read_state_file};

const RECORDS: &str = include_str!(
    "../../../research/work-items/RE-012-i11358-state-file-exchange-forms/records.tsv"
);

fn hex(text: &str) -> Vec<u8> {
    (0..text.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&text[i..i + 2], 16).unwrap())
        .collect()
}

/// Root `{"exchange": value}` with the value in the row's position.
fn root(position: &str, value: &[u8]) -> Vec<u8> {
    let mut out = vec![0x81, 0xa8];
    out.extend_from_slice(b"exchange");
    match position {
        "exchange" => {}
        "array0" => out.push(0x91),
        "locus" => {
            out.extend_from_slice(&[0x81, 0xa5]);
            out.extend_from_slice(b"locus");
        }
        other => panic!("position {other}"),
    }
    out.extend_from_slice(value);
    out
}

fn unexpected(value: &Unexpected) -> String {
    match value {
        Unexpected::Bool(b) => format!("bool:{}", u8::from(*b)),
        Unexpected::Unsigned(n) => format!("unsigned:{n}"),
        Unexpected::Signed(n) => format!("signed:{n}"),
        Unexpected::Float(bits) => format!("float:{bits:016x}"),
        Unexpected::Str(text) => format!(
            "str:{}",
            text.bytes().map(|b| format!("{b:02x}")).collect::<String>()
        ),
        Unexpected::Unit => "unit".into(),
        Unexpected::NewtypeStruct => "newtype".into(),
    }
}

/// The records.tsv outcome text of an error. rmp_serde's tag 7 leaves the
/// length byte of a `None` error_len undefined, so only the tag byte counts.
fn outcome(error: &StateFileError) -> String {
    match error {
        StateFileError::InvalidType {
            expected,
            unexpected: value,
        } => format!("invalid_type:{}:{expected}", unexpected(value)),
        StateFileError::InvalidLength {
            record,
            found,
            expected,
        } => format!("invalid_length:{found}:struct {record} with {expected} elements"),
        StateFileError::Missing { field, .. } => format!("missing:{field}"),
        StateFileError::Decoder { words, .. } => {
            let mut w = *words;
            if w[0] == 7 && w[2] & 0xff == 0 {
                w[2] = 0;
            }
            format!("rmp:{:x},{:x},{:x},{:x}", w[0], w[1], w[2], w[3])
        }
        other => format!("other:{other:?}"),
    }
}

fn normalised(row: &str) -> String {
    let mut text = row.to_owned();
    if let Some(rest) = row.strip_prefix("rmp:7,") {
        let w: Vec<u64> = rest
            .split(',')
            .map(|x| u64::from_str_radix(x, 16).unwrap())
            .collect();
        let w2 = if w[1] & 0xff == 0 { 0 } else { w[1] };
        text = format!("rmp:7,{:x},{:x},{:x}", w[0], w2, w[2]);
    }
    text
}

#[test]
fn values_that_are_not_records_fail_as_in_115() {
    let mut rows = 0;
    for line in RECORDS.lines().skip(1) {
        let cells: Vec<&str> = line.split('\t').collect();
        let (position, value, expected) = (cells[0], hex(cells[1]), cells[2]);
        let error = read_state_file(&root(position, &value))
            .map(|_| ())
            .expect_err(line);
        assert_eq!(outcome(&error), normalised(expected), "{line}");
        rows += 1;
    }
    assert_eq!(rows, 189);
}

#[test]
fn bin_records_are_byte_sequences() {
    // Empty: invalid length 0; otherwise the first byte meets the first field.
    let err = read_state_file(&root("exchange", &[0xc4, 0])).unwrap_err();
    assert_eq!(
        err.to_string(),
        "invalid length 0, expected struct Exchange with 59 elements"
    );
    let err = read_state_file(&root("exchange", &[0xc4, 2, 5, 6])).unwrap_err();
    assert_eq!(
        err.to_string(),
        "invalid type: integer `5`, expected struct Locus"
    );
    let err = read_state_file(&root("array0", &[0xc4, 1, 9])).unwrap_err();
    assert_eq!(
        err.to_string(),
        "invalid type: integer `9`, expected struct Context"
    );
}

#[test]
fn mutated_rows_are_refused() {
    // A control: the same comparison rejects a row with another outcome.
    let error = read_state_file(&root("exchange", &[0xc4, 1, 5])).unwrap_err();
    assert_ne!(outcome(&error), "invalid_type:unsigned:6:struct Locus");
    assert_ne!(outcome(&error), "invalid_type:unsigned:5:struct Exchange");
}
