//! `EvmKvsMsg` against the #115 page decoder 0x5821940 and page encoder 0x232baa0, run end to end.
//!
//! Rows come from research/work-items/RE-005-i3907-page-request-codec-emulation/verify.py. Compared: the result or
//! error, the row count, the bytes used and the bytes that the target's encoder gives for the decoded page. The
//! allocator calls are not: a target row is two boxed slices (32 bytes), a row here two vectors (48 bytes).

use bincode_fork::error::AllowedEnumVariants;
use bincode_fork::{DecodeError, decode_from_slice, encode_to_vec, standard};
use net_utils::EvmKvsMsg;

const ROWS: &str = include_str!("../../../research/work-items/RE-005-i3907-page-request-codec-emulation/vectors.tsv");

fn error(e: &DecodeError) -> String {
    match e {
        DecodeError::UnexpectedEnd { additional } => format!("UnexpectedEnd({additional})"),
        DecodeError::LimitExceeded => "LimitExceeded".into(),
        DecodeError::InvalidBytesLength => "InvalidBytesLength".into(),
        DecodeError::InvalidIntegerType { expected, found } => {
            format!("InvalidIntegerType({},{})", *expected as u8, *found as u8)
        }
        DecodeError::UnexpectedVariant { type_name, found, allowed: AllowedEnumVariants::Range { min, max } } => {
            format!("UnexpectedVariant({type_name},{found},{min}..{max})")
        }
        other => panic!("unexpected error {other:?}"),
    }
}

#[test]
fn pages_match_node115() {
    let mut last = Vec::new();
    let mut compared = 0;
    let mut different = Vec::new();
    for line in ROWS.lines().skip(1) {
        let f: Vec<&str> = line.split('\t').collect();
        assert_eq!(f.len(), 11, "{line}");
        let input: Vec<u8> = match (f[2], f[2].strip_prefix('^')) {
            ("-", _) => Vec::new(),
            (_, Some(n)) => last[..n.parse().unwrap()].to_vec(),
            (hex, None) => {
                last = (0..hex.len()).step_by(2).map(|i| u8::from_str_radix(&hex[i..i + 2], 16).unwrap()).collect();
                last.clone()
            }
        };
        if !f[1].starts_with("page:") || f[5] == "noreturn" {
            continue;
        }
        compared += 1;
        let config = if f[3] == "-" { standard() } else { standard().with_limit_bytes(f[3].parse().unwrap()) };
        let got = match decode_from_slice::<EvmKvsMsg>(&input, config) {
            Ok((page, used)) => {
                let encoded = encode_to_vec(&page, standard()).unwrap();
                let text = if encoded == input { "=".into() } else { encoded.iter().map(|b| format!("{b:02x}")).collect() };
                let rows = match &page {
                    EvmKvsMsg::Batch(rows) => rows.len().to_string(),
                    EvmKvsMsg::Done => "none".into(),
                };
                ["ok".into(), rows, used.to_string(), text]
            }
            Err(e) => ["err".into(), error(&e), "-".into(), "-".into()],
        };
        let output = if f[5] == "ok" { f[6].split('/').next().unwrap() } else { f[6] };
        if got != [f[5], output, f[7], f[9]] {
            different.push(format!("case {}: {got:?} != {:?}", f[0], [f[5], output, f[7], f[9]]).chars().take(500).collect::<String>());
        }
    }
    assert!(different.is_empty(), "{} rows differ, first: {:#?}", different.len(), &different[..different.len().min(8)]);
    assert_eq!(compared, 214);
}
