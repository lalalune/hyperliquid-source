//! The 12 decoder leaves of the #115 codec closure against rows interpreted from the target.
//!
//! Rows come from research/work-items/RE-005-i3907-leaf-decoder-emulation/verify.py, which runs the
//! u8, u32, u64 and usize decoders and the [u8; 20], [u8; 32] and [u8; 2048] decoders of both code
//! units (with the slow varint readers 0x5822490, 0x58225c0, 0x5822710 and 0x5822700) in
//! tools/x86_115.py. Each row fixes the result, the slice cursor and the stored budget, on success
//! and on failure.

use bincode_fork::{Decode, DecodeError, DecoderImpl, IntegerType, SliceReader, standard};

const ROWS: &str =
    include_str!("../../../research/work-items/RE-005-i3907-leaf-decoder-emulation/vectors.tsv");

fn hex(s: &str) -> Vec<u8> {
    if s == "-" {
        return Vec::new();
    }
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}

fn hex_of(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

fn integer_type(tag: u8) -> IntegerType {
    match tag {
        2 => IntegerType::U32,
        3 => IntegerType::U64,
        4 => IntegerType::U128,
        5 => IntegerType::Usize,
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
        "LimitExceeded" => DecodeError::LimitExceeded,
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

fn decode_text(
    kind: &str,
    d: &mut DecoderImpl<SliceReader<'static>>,
) -> Result<String, DecodeError> {
    Ok(match kind {
        "u8_a" | "u8_b" => u8::decode(d)?.to_string(),
        "u32_a" | "u32_b" => u32::decode(d)?.to_string(),
        "u64_a" | "u64_b" => u64::decode(d)?.to_string(),
        "usize_a" | "usize_b" => usize::decode(d)?.to_string(),
        "u8x20" => hex_of(&<[u8; 20]>::decode(d)?),
        "u8x32_a" | "u8x32_b" => hex_of(&<[u8; 32]>::decode(d)?),
        "u8x2048" => hex_of(&<[u8; 2048]>::decode(d)?),
        other => panic!("unknown row kind {other}"),
    })
}

#[test]
fn decoder_leaves_match_node115_result_cursor_and_budget() {
    let mut lines = ROWS.lines();
    assert_eq!(
        lines.next().unwrap(),
        "kind\tinput\tlimit\tstart_read\tstatus\toutput\tconsumed\tbytes_read"
    );
    let mut seen = std::collections::BTreeMap::<String, usize>::new();
    for line in lines {
        let f: Vec<&str> = line.split('\t').collect();
        assert_eq!(f.len(), 8, "{line}");
        let input: &'static [u8] = Box::leak(hex(f[1]).into_boxed_slice());
        let config = match f[2] {
            "-" => standard(),
            limit => standard().with_limit_bytes(limit.parse().unwrap()),
        };
        let start: u64 = f[3].parse().unwrap();
        let mut d = DecoderImpl::with_initial_bytes_read(SliceReader::new(input), config, start);
        let got = decode_text(f[0], &mut d);
        match f[4] {
            "ok" => assert_eq!(got.as_deref(), Ok(f[5]), "{line}"),
            "err" => assert_eq!(got, Err(error(f[5])), "{line}"),
            other => panic!("status {other}"),
        }
        let consumed: usize = f[6].parse().unwrap();
        assert_eq!(
            d.reader().remaining().len(),
            input.len() - consumed,
            "cursor {line}"
        );
        assert_eq!(d.bytes_read().to_string(), f[7], "budget {line}");
        *seen.entry(f[0].to_string()).or_default() += 1;
    }
    let counts: Vec<String> = seen.iter().map(|(k, n)| format!("{k}={n}")).collect();
    assert_eq!(
        counts.join(" "),
        "u32_a=266 u32_b=266 u64_a=266 u64_b=266 u8_a=20 u8_b=20 u8x20=19 u8x2048=19 \
         u8x32_a=19 u8x32_b=19 usize_a=266 usize_b=266"
    );
}
