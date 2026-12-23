//! The two #115 signed 64-bit varint readers against rows interpreted from the target.
//!
//! Rows come from research/work-items/RE-005-i3907-signed-reader-emulation/verify.py, which runs
//! 0x2935ae0 and 0x5659e00 (with the slow reader 0x58225c0 and the invalid-integer helper 0x5822700)
//! in tools/x86_115.py under endian bytes 0, 1 and 0x80. Each row fixes the result and the slice
//! cursor, on success and on failure. The readers charge no budget, so only result and cursor are
//! compared here.

use bincode_fork::{Decode, DecodeError, DecoderImpl, IntegerType, SliceReader, standard};

const ROWS: &str =
    include_str!("../../../research/work-items/RE-005-i3907-signed-reader-emulation/vectors.tsv");

fn hex(s: &str) -> Vec<u8> {
    if s == "-" {
        return Vec::new();
    }
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}

fn integer_type(tag: u8) -> IntegerType {
    match tag {
        8 => IntegerType::I32,
        9 => IntegerType::I64,
        10 => IntegerType::I128,
        12 => IntegerType::Reserved,
        other => panic!("integer type tag {other} not used by these rows"),
    }
}

fn error(text: &str) -> DecodeError {
    let (name, arg) = text.split_once('(').unwrap();
    let arg = arg.trim_end_matches(')');
    match name {
        "UnexpectedEnd" => DecodeError::UnexpectedEnd {
            additional: arg.parse().unwrap(),
        },
        "InvalidIntegerType" => {
            let (e, f) = arg.split_once(',').unwrap();
            DecodeError::InvalidIntegerType {
                expected: integer_type(e.parse().unwrap()),
                found: integer_type(f.parse().unwrap()),
            }
        }
        other => panic!("unexpected error text {other}"),
    }
}

#[test]
fn signed_readers_match_node115_result_and_cursor() {
    let mut lines = ROWS.lines();
    assert_eq!(
        lines.next().unwrap(),
        "kind\tendian\tinput\tstatus\toutput\tconsumed"
    );
    let mut seen = std::collections::BTreeMap::<String, usize>::new();
    for line in lines {
        let f: Vec<&str> = line.split('\t').collect();
        assert_eq!(f.len(), 6, "{line}");
        let input = hex(f[2]);
        // The target zero-tests the endian byte: 0 is little-endian, any other value big-endian.
        let config = match f[1] {
            "0" => standard().with_little_endian(),
            _ => standard().with_big_endian(),
        };
        let mut d = DecoderImpl::new(SliceReader::new(&input), config);
        let got = i64::decode(&mut d);
        match f[3] {
            "ok" => assert_eq!(got, Ok(f[4].parse::<i64>().unwrap()), "{line}"),
            "err" => assert_eq!(got, Err(error(f[4])), "{line}"),
            other => panic!("status {other}"),
        }
        let consumed: usize = f[5].parse().unwrap();
        assert_eq!(
            d.reader().remaining().len(),
            input.len() - consumed,
            "cursor {line}"
        );
        *seen.entry(f[0].to_string()).or_default() += 1;
    }
    let counts: Vec<String> = seen.iter().map(|(k, n)| format!("{k}={n}")).collect();
    assert_eq!(counts.join(" "), "i64_a=1057 i64_b=1057");
}
