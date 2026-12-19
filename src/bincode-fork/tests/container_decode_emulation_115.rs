//! Container decoders against rows interpreted from node #115 machine code.
//!
//! Rows come from research/work-items/RE-005-i3907-container-decode-emulation/verify.py, which runs
//! 0x5824b60 and 0x232bd60 (Vec<u8>) and 0x5824570 (Vec<T>, 400-byte T) in tools/x86_115.py.
//! Each row fixes the result, the slice cursor and the stored budget, including failures.
//! The vec_t400 element is a test double on both sides: it reads one byte without a budget
//! charge, 0xEE is InvalidBooleanValue(0xEE), an empty slice is UnexpectedEnd { additional: 1 },
//! otherwise the element is 400 copies of the byte.

use std::cell::Cell;

use bincode_fork::{Decode, DecodeError, DecoderImpl, IntegerType, Reader, SliceReader, standard};

const ROWS: &str = include_str!(
    "../../../research/work-items/RE-005-i3907-container-decode-emulation/vectors.tsv"
);

thread_local! {
    static DROPPED: Cell<usize> = const { Cell::new(0) };
}

struct Rec400([u8; 400]);

impl Drop for Rec400 {
    fn drop(&mut self) {
        DROPPED.with(|d| d.set(d.get() + 1));
    }
}

impl Decode for Rec400 {
    fn decode<R: Reader>(decoder: &mut DecoderImpl<R>) -> Result<Self, DecodeError> {
        let mut byte = [0u8; 1];
        decoder.reader_mut().read(&mut byte)?;
        if byte[0] == 0xEE {
            return Err(DecodeError::InvalidBooleanValue(0xEE));
        }
        Ok(Rec400([byte[0]; 400]))
    }
}

fn hex(s: &str) -> Vec<u8> {
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}

fn integer_type(tag: u8) -> IntegerType {
    match tag {
        2 => IntegerType::U32,
        3 => IntegerType::U64,
        4 => IntegerType::U128,
        12 => IntegerType::Reserved,
        other => panic!("integer type tag {other} not used by these rows"),
    }
}

fn error(text: &str) -> DecodeError {
    let (name, arg) = match text.split_once('(') {
        Some((name, rest)) => (name, rest.trim_end_matches(')')),
        None => (text, ""),
    };
    match name {
        "UnexpectedEnd" => DecodeError::UnexpectedEnd {
            additional: arg.parse().unwrap(),
        },
        "InvalidBytesLength" => DecodeError::InvalidBytesLength,
        "LimitExceeded" => DecodeError::LimitExceeded,
        "InvalidIntegerType" => {
            let (e, f) = arg.split_once(',').unwrap();
            DecodeError::InvalidIntegerType {
                expected: integer_type(e.parse().unwrap()),
                found: integer_type(f.parse().unwrap()),
            }
        }
        "InvalidBooleanValue" => DecodeError::InvalidBooleanValue(arg.parse().unwrap()),
        other => panic!("unexpected error text {other}"),
    }
}

struct Row<'a> {
    kind: &'a str,
    input: Vec<u8>,
    limit: Option<u64>,
    start_read: u64,
    status: &'a str,
    output: &'a str,
    capacity: &'a str,
    consumed: usize,
    bytes_read: u64,
    calls: &'a str,
}

fn rows() -> Vec<Row<'static>> {
    let mut lines = ROWS.lines();
    assert_eq!(
        lines.next().unwrap(),
        "kind\tinput\tlimit\tstart_read\tstatus\toutput\tcapacity\tconsumed\tbytes_read\tcalls"
    );
    lines
        .map(|line| {
            let f: Vec<&str> = line.split('\t').collect();
            assert_eq!(f.len(), 10, "{line}");
            Row {
                kind: f[0],
                input: hex(f[1]),
                limit: (f[2] != "-").then(|| f[2].parse().unwrap()),
                start_read: f[3].parse().unwrap(),
                status: f[4],
                output: f[5],
                capacity: f[6],
                consumed: f[7].parse().unwrap(),
                bytes_read: f[8].parse().unwrap(),
                calls: f[9],
            }
        })
        .collect()
}

fn decoder(row: &Row<'static>) -> DecoderImpl<SliceReader<'static>> {
    let config = match row.limit {
        Some(limit) => standard().with_limit_bytes(limit),
        None => standard(),
    };
    // Rows outlive the test, so the input can be leaked into a 'static slice.
    let input: &'static [u8] = Box::leak(row.input.clone().into_boxed_slice());
    DecoderImpl::with_initial_bytes_read(SliceReader::new(input), config, row.start_read)
}

fn check_state(row: &Row<'static>, d: &DecoderImpl<SliceReader<'static>>) {
    assert_eq!(
        d.reader().remaining().len(),
        row.input.len() - row.consumed,
        "cursor {} {}",
        row.kind,
        hex_of(&row.input)
    );
    assert_eq!(
        d.bytes_read(),
        row.bytes_read,
        "budget {} {}",
        row.kind,
        hex_of(&row.input)
    );
}

fn hex_of(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

#[test]
fn vec_u8_matches_both_node115_copies() {
    let mut checked = 0;
    for row in rows()
        .iter()
        .filter(|r| r.kind == "vec_u8_a" || r.kind == "vec_u8_b")
    {
        let mut d = decoder(row);
        let got = Vec::<u8>::decode(&mut d);
        match row.status {
            "ok" => {
                let v =
                    got.unwrap_or_else(|e| panic!("{} {}: {e:?}", row.kind, hex_of(&row.input)));
                assert_eq!(hex_of(&v), row.output);
                assert_eq!(v.capacity().to_string(), row.capacity);
            }
            "err" => assert_eq!(
                got,
                Err(error(row.output)),
                "{} {}",
                row.kind,
                hex_of(&row.input)
            ),
            other => panic!("status {other}"),
        }
        check_state(row, &d);
        checked += 1;
    }
    assert_eq!(checked, 124);
}

#[test]
fn vec_of_400_byte_records_matches_node115() {
    let mut checked = 0;
    for row in rows().iter().filter(|r| r.kind == "vec_t400") {
        let mut d = decoder(row);
        DROPPED.with(|c| c.set(0));
        let got = Vec::<Rec400>::decode(&mut d);
        let dropped = DROPPED.with(|c| c.get());
        match row.status {
            "ok" => {
                let v = got.unwrap_or_else(|e| panic!("{}: {e:?}", hex_of(&row.input)));
                let firsts: Vec<u8> = v.iter().map(|r| r.0[0]).collect();
                assert!(v.iter().all(|r| r.0.iter().all(|&b| b == r.0[0])));
                assert_eq!(hex_of(&firsts), row.output);
                // The target allocates min(len, 2621) elements up front; growth is a test double.
                if !row.calls.contains("grow_one") {
                    assert_eq!(v.capacity().to_string(), row.capacity);
                }
                assert_eq!(dropped, 0);
            }
            "err" => {
                assert_eq!(got.err(), Some(error(row.output)), "{}", hex_of(&row.input));
                let expected = row
                    .calls
                    .split(';')
                    .find_map(|c| c.strip_prefix("drop_elements("))
                    .map_or(0, |n| n.trim_end_matches(')').parse().unwrap());
                assert_eq!(dropped, expected, "dropped elements {}", hex_of(&row.input));
            }
            other => panic!("status {other}"),
        }
        if let Some(size) = row
            .calls
            .split(';')
            .find_map(|c| c.strip_prefix("malloc("))
            .map(|n| n.trim_end_matches(')').parse::<usize>().unwrap())
        {
            let len = row.output.len() / 2;
            if row.status == "ok" {
                assert_eq!(
                    size,
                    len.min(bincode_fork::MAX_PREALLOCATION_SIZE / 400) * 400
                );
            }
        }
        check_state(row, &d);
        checked += 1;
    }
    assert!(checked >= 25, "{checked}");
}

#[test]
fn refused_allocations_are_target_only_rows() {
    // Rust aborts on allocation failure; the target calls 0x141e264 (no return). Keep the rows visible.
    let refused: Vec<_> = rows()
        .into_iter()
        .filter(|r| r.status == "noreturn")
        .collect();
    assert_eq!(refused.len(), 5);
    assert!(
        refused
            .iter()
            .all(|r| r.calls.ends_with(")") && r.calls.contains("handle_error("))
    );
}
