//! Both #115 block-header decoders, 0x2cdc130 and 0x59d5ea0, run end to end from wire bytes, against
//! `BlockHeaderWire`.
//!
//! Rows come from research/work-items/RE-005-i3907-block-header-emulation/verify.py, which interprets the two
//! bodies and everything they call (timestamp, calendar, QC, timeout certificate, optional QC, vote maps) in
//! tools/x86_115.py. Each row fixes the result or error, the slice cursor and the stored budget.
//! `BlockHeaderWire` keeps votes in wire order, so the test builds the target's map contents from them: the last
//! row of a repeated signer survives, in signer order. Allocator calls are compared by the test of the same name
//! in src/node115-bincode-container-codec, whose header type owns the same containers as the target.

use bincode_fork::de::{BlockHeaderWire, BlockParentWire, BlockSignature, QuorumWire};
use bincode_fork::{Decode, DecodeError, DecoderImpl, SliceReader, standard};
use std::collections::BTreeMap;

const ROWS: &str =
    include_str!("../../../research/work-items/RE-005-i3907-block-header-emulation/vectors.tsv");

/// An input column: hex bytes, `-` for none, or `^N` for the first N bytes of the last input written in full.
fn input_of(s: &str, last: &mut Vec<u8>) -> Vec<u8> {
    if s == "-" {
        return Vec::new();
    }
    if let Some(n) = s.strip_prefix('^') {
        return last[..n.parse().unwrap()].to_vec();
    }
    *last = (0..s.len()).step_by(2).map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap()).collect();
    last.clone()
}

fn short(b: &[u8]) -> String {
    if b.iter().all(|x| *x == b[0]) {
        format!("{:02x}*", b[0])
    } else {
        b.iter().map(|x| format!("{x:02x}")).collect()
    }
}

fn error(e: &DecodeError) -> String {
    match e {
        DecodeError::UnexpectedEnd { additional } => format!("UnexpectedEnd({additional})"),
        DecodeError::LimitExceeded => "LimitExceeded".into(),
        DecodeError::InvalidIntegerType { expected, found } => {
            format!("InvalidIntegerType({},{})", *expected as u8, *found as u8)
        }
        DecodeError::UnexpectedVariant { type_name, found, .. } => {
            format!("UnexpectedVariant({type_name},{found})")
        }
        DecodeError::OtherString(text) => format!("OtherString({text})"),
        other => panic!("unexpected error {other:?}"),
    }
}

/// The generator's vote number `idx`, checked against every field of the decoded row.
fn vote(key: &[u8; 20], sig: &BlockSignature) -> usize {
    assert_eq!(key[..19], [0x42; 19]);
    let idx = sig.limbs[0];
    assert_eq!(sig.limbs, [idx, 0xfa, idx * 3 & 0xff, 1, 0, 0x77, idx >> 8, 0xf0]);
    assert_eq!(u64::from(sig.recovery), 0x1b + (idx & 0x3f));
    idx as usize
}

/// The map the target builds: last row per signer, signer order, a ring up to 64 entries and a tree above.
fn map(rows: impl Iterator<Item = (u8, usize)>) -> String {
    let kept: BTreeMap<u8, usize> = rows.collect();
    let body: Vec<String> = kept.iter().map(|(k, i)| format!("{k:x}:{i}")).collect();
    let n = kept.len();
    if n <= 64 {
        format!("ring{n}/{n}({})", body.join(","))
    } else {
        format!("tree{n}({})", body.join(","))
    }
}

fn qc(q: &QuorumWire) -> String {
    let words: Vec<String> = q.fields.iter().map(|w| format!("{w:x}")).collect();
    let votes = map(q.votes.iter().map(|(k, s)| (k[19], vote(k, s))));
    format!("qc{{{} {} votes={votes}}}", words.join(","), short(&q.hash))
}

fn describe(h: &BlockHeaderWire) -> String {
    let hashes: Vec<String> = h.hashes.iter().map(|x| short(x)).collect();
    let parent = match &h.parent {
        BlockParentWire::Quorum(q) => qc(q),
        BlockParentWire::Timeout { certificate: t, extra } => {
            let votes = map(t.votes.iter().map(|(k, word, s)| {
                let idx = vote(k, s);
                assert_eq!(*word, 0x1000 + idx as u64);
                (k[19], idx)
            }));
            format!(
                "tc{{{:x} {} votes={votes}}} extra={}",
                t.field,
                qc(&t.quorum),
                extra.as_ref().map_or("-".into(), qc)
            )
        }
    };
    format!(
        "addr={} hashes={}/{}[{}] date={} sod={} ns={} parent={parent}",
        short(&h.address),
        h.hashes.len(),
        h.hashes.capacity(),
        hashes.join(","),
        h.packed_date,
        h.second_of_day,
        h.nanoseconds
    )
}

#[test]
fn block_header_matches_both_node115_decoders() {
    let mut lines = ROWS.lines();
    assert_eq!(
        lines.next().unwrap(),
        "kind\tinput\tlimit\trefuse\tstatus\toutput\tconsumed\tbytes_read\tcalls"
    );
    let mut seen = BTreeMap::<String, usize>::new();
    let mut different = Vec::new();
    let mut last = Vec::new();
    for line in lines {
        let f: Vec<&str> = line.split('\t').collect();
        assert_eq!(f.len(), 9, "{line}");
        let input = input_of(f[1], &mut last);
        if f[4] == "noreturn" {
            continue; // refused allocations; see the container-codec test
        }
        let config = match f[2] {
            "-" => standard(),
            n => standard().with_limit_bytes(n.parse().unwrap()),
        };
        let mut d = DecoderImpl::new(SliceReader::new(&input), config);
        let (status, output) = match BlockHeaderWire::decode(&mut d) {
            Ok(h) => ("ok", describe(&h)),
            Err(e) => ("err", error(&e)),
        };
        let consumed = (input.len() - d.reader().remaining().len()).to_string();
        let got = [status, &output, &consumed, &d.bytes_read().to_string()].join("\t");
        if got != f[4..8].join("\t") {
            different.push(format!("{} limit {}: {got} != {}", f[0], f[2], f[4..8].join("\t")));
        }
        *seen.entry(f[4].to_string()).or_default() += 1;
    }
    assert!(different.is_empty(), "{} rows differ, first: {:#?}", different.len(), &different[..different.len().min(5)]);
    let counts: Vec<String> = seen.iter().map(|(k, n)| format!("{k}={n}")).collect();
    assert_eq!(counts.join(", "), COUNTS);
}

const COUNTS: &str = "err=1868, ok=163";
