//! Both #115 gossip-response decoders, 0x2e466b0 and 0x5aac7c0, run end to end, against `GossipResponse`.
//!
//! Rows come from research/work-items/RE-005-i3907-gossip-response-decode-emulation/verify.py, which interprets the
//! two decoders on wire bytes and then the target's own encoder 0x5822f70 on the value they built. Each row fixes the
//! result or error, the slice cursor, the stored budget and those encoded bytes. `ClientWire` keeps votes in wire
//! order, so the test first gives it the target's map contents: the last row of a repeated signer survives, in signer
//! order. Allocator calls are recorded in the rows and not compared here.

use bincode_fork::de::{BlockHeaderWire, BlockParentWire, ClientWire, GossipResponse, QuorumWire};
use bincode_fork::error::AllowedEnumVariants;
use bincode_fork::peers::PeerSet;
use bincode_fork::{Decode, DecodeError, DecoderImpl, SliceReader, encode_to_vec, standard};
use std::collections::BTreeMap;

const ROWS: &str =
    include_str!("../../../research/work-items/RE-005-i3907-gossip-response-decode-emulation/vectors.tsv");

fn hex(s: &str) -> Vec<u8> {
    (0..s.len()).step_by(2).map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap()).collect()
}

/// An input column: hex bytes, `-` for none, or `^N` for the first N bytes of the last input written in full.
fn input_of(s: &str, last: &mut Vec<u8>) -> Vec<u8> {
    if s == "-" {
        return Vec::new();
    }
    if let Some(n) = s.strip_prefix('^') {
        return last[..n.parse().unwrap()].to_vec();
    }
    *last = hex(s);
    last.clone()
}

fn error(e: &DecodeError) -> String {
    match e {
        DecodeError::UnexpectedEnd { additional } => format!("UnexpectedEnd({additional})"),
        DecodeError::LimitExceeded => "LimitExceeded".into(),
        DecodeError::InvalidBytesLength => "InvalidBytesLength".into(),
        DecodeError::InvalidBooleanValue(found) => format!("InvalidBooleanValue({found})"),
        DecodeError::InvalidIntegerType { expected, found } => {
            format!("InvalidIntegerType({},{})", *expected as u8, *found as u8)
        }
        DecodeError::UnexpectedVariant { type_name, found, allowed: AllowedEnumVariants::Range { min, max } } => {
            format!("UnexpectedVariant({type_name},{found},{min}..{max})")
        }
        DecodeError::OtherString(text) => format!("OtherString({text})"),
        other => panic!("unexpected error {other:?}"),
    }
}

fn keep_last<T>(rows: &mut Vec<T>, signer: impl Fn(&T) -> [u8; 20]) {
    let kept: BTreeMap<_, _> = rows.drain(..).map(|r| (signer(&r), r)).collect();
    rows.extend(kept.into_values());
}

fn quorum(q: &mut QuorumWire) {
    keep_last(&mut q.votes, |r| r.0);
}

fn header(h: &mut BlockHeaderWire) {
    match &mut h.parent {
        BlockParentWire::Quorum(q) => quorum(q),
        BlockParentWire::Timeout { certificate, extra } => {
            quorum(&mut certificate.quorum);
            keep_last(&mut certificate.votes, |r| r.0);
            extra.iter_mut().for_each(quorum);
        }
    }
}

fn normalize(rows: &mut [ClientWire]) {
    for row in rows {
        header(&mut row.block.header);
        if let Some(proof) = &mut row.block.commit_proof {
            header(&mut proof.header);
            quorum(&mut proof.quorum);
        }
    }
}

/// The container that the decoder chose, with its capacity; a client row is two pointers in the target.
fn shape(r: &GossipResponse) -> String {
    match r {
        GossipResponse::ClientBlocks(Ok(rows)) => format!("clients {}", rows.len()),
        GossipResponse::ClientBlocks(Err(_)) => "client_error".into(),
        GossipResponse::Addresses(PeerSet::Small(rows)) => format!("peers ring {}/{}", rows.len(), rows.capacity()),
        GossipResponse::Addresses(PeerSet::Tree(rows)) => format!("peers tree {}", rows.len()),
        GossipResponse::Status(_) => "status".into(),
    }
}

#[test]
fn gossip_response_matches_both_node115_decoders_and_their_encoder() {
    let mut lines = ROWS.lines();
    assert_eq!(
        lines.next().unwrap(),
        "case\tkind\tinput\tlimit\trefuse\tstatus\toutput\tconsumed\tbytes_read\tencoded\tcalls"
    );
    let mut seen = BTreeMap::<String, usize>::new();
    let mut different = Vec::new();
    let mut last = Vec::new();
    for line in lines {
        let f: Vec<&str> = line.split('\t').collect();
        assert_eq!(f.len(), 11, "{line}");
        let input = input_of(f[2], &mut last);
        *seen.entry(f[5].to_string()).or_default() += 1;
        if f[5] == "noreturn" {
            continue; // refused allocations; the target does not return
        }
        let config = match f[3] {
            "-" => standard(),
            n => standard().with_limit_bytes(n.parse().unwrap()),
        };
        let mut d = DecoderImpl::new(SliceReader::new(&input), config);
        let (status, output, encoded) = match GossipResponse::decode(&mut d) {
            Ok(mut value) => {
                if let GossipResponse::ClientBlocks(Ok(rows)) = &mut value {
                    normalize(rows);
                }
                ("ok", shape(&value), Some(encode_to_vec(&value, standard()).unwrap()))
            }
            Err(e) => ("err", error(&e), None),
        };
        // The capacity of the client vector counts 16-byte rows in the target and larger ones here.
        let want_output = match f[6].strip_prefix("clients ") {
            Some(sizes) => format!("clients {}", sizes.split_once('/').unwrap().0),
            None => f[6].to_string(),
        };
        let want_encoded = match f[9] {
            "-" => None,
            "=" => Some(input.clone()),
            other => Some(hex(other)),
        };
        let consumed = input.len() - d.reader().remaining().len();
        let got = (status, output, consumed.to_string(), d.bytes_read().to_string(), encoded);
        let want = (f[5], want_output, f[7].to_string(), f[8].to_string(), want_encoded);
        if got != want {
            different.push(format!("case {} {}: {:?} != {:?}", f[0], f[1], got, want));
        }
    }
    assert!(different.is_empty(), "{} rows differ, first: {:#?}", different.len(), &different[..different.len().min(3)]);
    let counts: Vec<String> = seen.iter().map(|(k, n)| format!("{k}={n}")).collect();
    assert_eq!(counts.join(", "), ROW_COUNTS);
}

const ROW_COUNTS: &str = "err=3168, noreturn=24, ok=965";
