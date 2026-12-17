//! RE-010 #3914: node #115 target-run vectors for one present nonce tuple.
//!
//! Every expected row is an output of the original #115 bytes of the tuple
//! element reader 0x1ddf3b0 with its has-next helper 0x1dbe700, the quoted key
//! reader 0x1e3e180, the ordered list 0x2923da0/0x1e29f50 with the u64 number
//! parser, and end_seq 0x1d77cf0, run offline by
//! research/work-items/RE-010-node115-nonce-tuple-target-vectors/verify.py.
//! A target error row is `<phase>:<kind>`, where the phase is the tuple
//! reader's active call. Set `NONCE_TUPLE_TARGET_VECTORS` to another directory
//! for that packet's corrupted-vector controls.
#![cfg(feature = "tuple")]

use node115_nonce_key_decode::quoted::FieldError;
use node115_nonce_key_decode::tuple::{read_tuple, Failure, Record, TupleError};
use node115_nonce_key_decode::Error;
use std::path::PathBuf;

const ROWS: usize = 1901;

fn vectors() -> String {
    let dir = std::env::var_os("NONCE_TUPLE_TARGET_VECTORS")
        .map(PathBuf::from)
        .unwrap_or_else(|| {
            PathBuf::from(env!("CARGO_MANIFEST_DIR"))
                .join("../../research/work-items/RE-010-node115-nonce-tuple-target-vectors")
        });
    std::fs::read_to_string(dir.join("vectors.tsv")).unwrap()
}

fn unhex(s: &str) -> Vec<u8> {
    (0..s.len() / 2)
        .map(|i| u8::from_str_radix(&s[2 * i..2 * i + 2], 16).unwrap())
        .collect()
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// Whether a target row (`result`, final `cursor`) is the model's outcome.
fn agrees(model: &Result<(Record, usize), TupleError>, result: &str, cursor: usize) -> bool {
    use TupleError::*;
    let (head, _position) = result.rsplit_once('@').unwrap_or((result, ""));
    let syntax_in = |phase: &str, codes: &[u64]| {
        head.strip_prefix(phase)
            .and_then(|rest| rest.strip_prefix(":syntax:"))
            .and_then(|code| code.parse::<u64>().ok())
            .is_some_and(|code| codes.contains(&code))
    };
    match model {
        Ok((record, consumed)) => {
            let values: Vec<String> = record.values.iter().map(u64::to_string).collect();
            result == format!("ok:{}:{}", hex(&record.key), values.join(",")) && cursor == *consumed
        }
        Err(ExpectedOpen) => head == "open:type:tuple",
        Err(DepthZero) => result == "tuple:panic:64df848:6422b68",
        Err(DepthOne) => head == "peek:syntax:24",
        Err(Missing(n)) => head == format!("missing:len:tuple:{n}"),
        Err(Separator) => syntax_in("next1", &[2]) || syntax_in("next2", &[2, 5, 7, 21]),
        Err(Key(field)) => match field {
            FieldError::Exhausted => head == "key:syntax:5",
            FieldError::ExpectedQuote => head == "key:type:key",
            FieldError::String(code) => head == format!("key:syntax:{code}"),
            FieldError::Conversion(Error::Length { payload_bytes }) => {
                head == format!("key:len:hex:{payload_bytes}")
            }
            FieldError::Conversion(Error::InvalidByte { index, byte }) => {
                head == format!("key:byte:{byte:02x}:{index}")
            }
        },
        Err(List(Failure::DepthZero)) => result == "list:panic:64df848:6422b68",
        Err(List(Failure::DepthOne)) => head == "list:syntax:24",
        Err(List(Failure::OrderingInvariant)) => result == "list:panic:64df6b8:7c958c",
        Err(List(Failure::NotAdmitted)) => {
            (head.starts_with("list:syntax:") && head != "list:syntax:24")
                || head.starts_with("list:type:")
                || head.starts_with("list:invalid_type:")
                || head.starts_with("list:invalid_value:")
        }
        Err(List(_)) => false,
        Err(ExpectedClose) => syntax_in("close", &[2, 21, 22]),
    }
}

/// The recursion guard checked before the opener: the tuple's (depths 0 and
/// 1) and, at depth 2, the list's, whose remaining depth is then 1.
fn guard_first(
    model: Result<(Record, usize), TupleError>,
    mode: u8,
    depth: u8,
    list: bool,
) -> Result<(Record, usize), TupleError> {
    use TupleError::*;
    match (mode, depth, model) {
        (0, 0, _) if !list => Err(DepthZero),
        (0, 1, _) if !list => Err(DepthOne),
        (0, 2, Err(List(Failure::NotAdmitted))) if list => Err(List(Failure::DepthOne)),
        (_, _, model) => model,
    }
}

/// The tuple's guard checked after its first has-next: a tuple that ends or
/// closes right after its `[` reports the has-next result, not the guard.
fn guard_after_first_next(
    model: Result<(Record, usize), TupleError>,
    input: &[u8],
    mode: u8,
    depth: u8,
) -> Result<(Record, usize), TupleError> {
    let blank = |b: &u8| matches!(b, 9 | 10 | 13 | 32);
    let open = input.iter().position(|b| !blank(b));
    let next = match open {
        Some(at) if input[at] == b'[' => input[at + 1..].iter().find(|b| !blank(b)),
        _ => return model,
    };
    match (mode, depth, next) {
        (0, 0 | 1, None) => Err(TupleError::Separator),
        (0, 0 | 1, Some(b']')) => Err(TupleError::Missing(0)),
        _ => model,
    }
}

#[test]
fn read_tuple_matches_target_0x1ddf3b0() {
    let text = vectors();
    let (mut rows, mut refuted) = (0, [0usize; 5]);
    for line in text.lines().skip(1) {
        let c: Vec<&str> = line.split('\t').collect();
        assert_eq!(c.len(), 6, "{line}");
        let input = unhex(c[0]);
        let (mode, depth): (u8, u8) = (c[1].parse().unwrap(), c[2].parse().unwrap());
        let cursor: usize = c[4].parse().unwrap();
        let model = read_tuple(&input, mode, depth, &mut Vec::new());
        assert!(
            agrees(&model, c[3], cursor),
            "{line}: model {model:x?}, target {}",
            c[3]
        );
        // Alternatives: no recursion guard; the list receiving the tuple's own depth.
        let unguarded = read_tuple(&input, 1, depth, &mut Vec::new());
        refuted[0] += usize::from(!agrees(&unguarded, c[3], cursor));
        let shallow = match (mode, depth) {
            (0, 1..=254) => read_tuple(&input, 0, depth + 1, &mut Vec::new()),
            _ => read_tuple(&input, mode, depth, &mut Vec::new()),
        };
        refuted[1] += usize::from(!agrees(&shallow, c[3], cursor));
        // Alternatives: the tuple's or the list's guard checked before its '['.
        for (slot, list) in [(2, false), (3, true)] {
            let early = guard_first(
                read_tuple(&input, mode, depth, &mut Vec::new()),
                mode,
                depth,
                list,
            );
            refuted[slot] += usize::from(!agrees(&early, c[3], cursor));
        }
        // Alternative: the tuple's guard checked after its first has-next.
        let late = guard_after_first_next(
            read_tuple(&input, mode, depth, &mut Vec::new()),
            &input,
            mode,
            depth,
        );
        refuted[4] += usize::from(!agrees(&late, c[3], cursor));
        rows += 1;
    }
    println!("rows {rows}, rows refuting each alteration {refuted:?}");
    assert_eq!(rows, ROWS);
    assert!(
        refuted.iter().all(|&n| n > 0),
        "undetected alteration: {refuted:?}"
    );
}
