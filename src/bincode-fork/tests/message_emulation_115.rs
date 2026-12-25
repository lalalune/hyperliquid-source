//! `ForwardFrame` against the #115 message decoder 0x2b6aea0 and message encoder 0x5823750, run end to end.
//!
//! Rows come from research/work-items/RE-005-i3907-message-decode-emulation/verify.py. Compared: the result or error,
//! the bytes used, the stored budget and the bytes that the target's encoder gives for the decoded message. The target
//! keeps votes, weights and addresses in ordered maps and sets, where the last row of a key wins; `ForwardFrame` keeps
//! the rows as sent, so `normalize` applies that rule before encoding. Allocator calls are not compared here.

use bincode_fork::de::{BlockParentWire, QuorumWire, TimeoutWire};
use bincode_fork::error::AllowedEnumVariants;
use bincode_fork::forward::{Body, ForwardFrame};
use bincode_fork::{Decode, DecodeError, DecoderImpl, SliceReader, encode_to_vec, standard};
use std::collections::BTreeMap;

const ROWS: &str = include_str!("../../../research/work-items/RE-005-i3907-message-decode-emulation/vectors.tsv");
const RETURNING: &str = "err=4680, ok=1296";

fn error(e: &DecodeError) -> String {
    match e {
        DecodeError::UnexpectedEnd { additional } => format!("UnexpectedEnd({additional})"),
        DecodeError::LimitExceeded => "LimitExceeded".into(),
        DecodeError::InvalidBytesLength => "InvalidBytesLength".into(),
        DecodeError::OtherString(text) => format!("OtherString({text})"),
        DecodeError::InvalidIntegerType { expected, found } => {
            format!("InvalidIntegerType({},{})", *expected as u8, *found as u8)
        }
        DecodeError::UnexpectedVariant { type_name, found, allowed: AllowedEnumVariants::Range { min, max } } => {
            format!("UnexpectedVariant({type_name},{found},{min}..{max})")
        }
        other => panic!("unexpected error {other:?}"),
    }
}

/// Keep the last row of each key, in key order.
fn last_wins<T, K: Ord>(rows: &mut Vec<T>, key: impl Fn(&T) -> K) {
    let kept: BTreeMap<K, T> = rows.drain(..).map(|row| (key(&row), row)).collect();
    rows.extend(kept.into_values());
}

fn quorum(q: &mut QuorumWire) {
    last_wins(&mut q.votes, |row| row.0);
}

fn timeout(t: &mut TimeoutWire) {
    last_wins(&mut t.votes, |row| row.0);
    quorum(&mut t.quorum);
}

fn normalize(body: &mut Body) {
    match body {
        Body::Timeout(t) => timeout(t),
        Body::Header(_, header) => match &mut header.parent {
            BlockParentWire::Quorum(q) => quorum(q),
            BlockParentWire::Timeout { certificate, extra } => {
                timeout(certificate);
                extra.iter_mut().for_each(quorum);
            }
        },
        Body::TimeoutVote(.., q) => quorum(q),
        Body::Status(_, status) => {
            let Some(snapshot) = &mut status.snapshot else { return };
            if let Some((weights, addresses)) = &mut snapshot.map_and_set {
                last_wins(weights, |row| row.0);
                last_wins(addresses, |key| *key);
            }
            snapshot.addresses.iter_mut().for_each(|keys| last_wins(keys, |key| *key));
            last_wins(&mut snapshot.values, |row| row.0);
        }
        Body::Opaque(_) | Body::Vote(..) | Body::Pair(..) => {}
    }
}

#[test]
fn messages_match_node115() {
    let mut last = Vec::new();
    let mut seen = BTreeMap::<&str, usize>::new();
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
        if f[5] == "noreturn" {
            continue; // a refused allocation does not return
        }
        *seen.entry(f[5]).or_default() += 1;
        let config = if f[3] == "-" { standard() } else { standard().with_limit_bytes(f[3].parse().unwrap()) };
        let mut d = DecoderImpl::new(SliceReader::new(&input), config);
        let (state, output, encoded) = match ForwardFrame::decode(&mut d) {
            Ok(mut frame) => {
                normalize(&mut frame.body);
                let bytes = encode_to_vec(&frame, standard()).unwrap();
                let text = if bytes == input { "=".into() } else { bytes.iter().map(|b| format!("{b:02x}")).collect() };
                ("ok", "value".into(), text)
            }
            Err(e) => ("err", error(&e), "-".into()),
        };
        let used = (input.len() - d.reader().remaining().len()).to_string();
        let got = [state.to_string(), output, used, d.bytes_read().to_string(), encoded];
        if got != f[5..10] {
            different.push(format!("case {} {}: {got:?} != {:?}", f[0], f[1], &f[5..10]).chars().take(600).collect::<String>());
        }
    }
    assert!(different.is_empty(), "{} rows differ, first: {:#?}", different.len(), &different[..different.len().min(8)]);
    let counts: Vec<String> = seen.iter().map(|(k, n)| format!("{k}={n}")).collect();
    assert_eq!(counts.join(", "), RETURNING);
}
