//! Five record decoders of the #115 codec closure against rows interpreted from the target.
//!
//! Rows come from research/work-items/RE-005-i3907-record-decoder-emulation/verify.py, which runs
//! 0x29356c0 ([u8; 20], u64), the three identical ([u8; 20], signature) bodies 0x2455370, 0x24e80f0
//! and 0x29357b0, and 0x2935960 ([u8; 20], u64, signature) with their callees 0x2cd7d20, 0x2cd7ac0,
//! 0x2cd7830, 0x2cd7d90, 0x58225c0 and 0x5822700 in tools/x86_115.py. Inputs are cut at every byte,
//! carry invalid markers in every varint slot and run under a limit at every claim boundary. Each row
//! fixes the result, the slice cursor and the stored budget, on success and on failure.

use bincode_fork::de::BlockSignature;
use bincode_fork::{Decode, DecodeError, DecoderImpl, IntegerType, SliceReader, standard};

const ROWS: &str =
    include_str!("../../../research/work-items/RE-005-i3907-record-decoder-emulation/vectors.tsv");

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

fn signature_text(s: &BlockSignature) -> String {
    let limbs: Vec<String> = s.limbs.iter().map(u64::to_string).collect();
    format!("{}/{}", limbs.join(","), s.recovery)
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
        "addr_u64" => {
            let (a, n) = <([u8; 20], u64)>::decode(d)?;
            format!("{}:{n}", hex_of(&a))
        }
        "addr_sig_a" | "addr_sig_b" | "addr_sig_c" => {
            let (a, s) = <([u8; 20], BlockSignature)>::decode(d)?;
            format!("{}:{}", hex_of(&a), signature_text(&s))
        }
        "addr_u64_sig" => {
            let (a, n, s) = <([u8; 20], u64, BlockSignature)>::decode(d)?;
            format!("{}:{n}:{}", hex_of(&a), signature_text(&s))
        }
        other => panic!("unknown row kind {other}"),
    })
}

#[test]
fn record_decoders_match_node115_result_cursor_and_budget() {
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
        "addr_sig_a=284 addr_sig_b=284 addr_sig_c=284 addr_u64=126 addr_u64_sig=317"
    );
}
