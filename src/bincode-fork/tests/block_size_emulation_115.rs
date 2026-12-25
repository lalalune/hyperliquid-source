//! The signed block row decoder 0x5b56660 and the size pass 0x5861e30, run end to end, against `BlobRow`.
//!
//! Rows come from research/work-items/RE-005-i3907-block-size-emulation/verify.py, which interprets the decoder on
//! wire bytes and then the size pass on the value that the decoder built. `BlobRow` keeps votes in wire order, so the
//! test first gives it the target's map contents: the last row of a repeated signer survives, in signer order.
//! `overflow.tsv` starts the counter so that only `room` more bytes fit; the target panics where `SizeWriter` returns
//! an error, and the counter must be the same at that point.

use bincode_fork::block_rows::BlobRow;
use bincode_fork::de::{BlockHeaderWire, BlockParentWire, BlockSignature, QuorumWire};
use bincode_fork::{
    Decode, DecodeError, DecoderImpl, Encode, EncodeError, EncoderImpl, SizeWriter, SliceReader, encode_size, standard,
};
use std::collections::BTreeMap;

const ROWS: &str = include_str!("../../../research/work-items/RE-005-i3907-block-size-emulation/vectors.tsv");
const STOPS: &str = include_str!("../../../research/work-items/RE-005-i3907-block-size-emulation/overflow.tsv");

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
        DecodeError::InvalidBytesLength => "InvalidBytesLength".into(),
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

fn describe_header(h: &BlockHeaderWire) -> String {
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

/// The generator's payload number `i`.
fn payload(i: usize, n: usize) -> Vec<u8> {
    (0..n).map(|j| (i * 31 + j * 7 + 1) as u8).collect()
}

fn describe(row: &BlobRow) -> String {
    let limbs: Vec<String> = row.signature.limbs.iter().map(|x| format!("{x:x}")).collect();
    let blobs: Vec<String> = row
        .blobs
        .iter()
        .enumerate()
        .map(|(i, b)| {
            assert_eq!(b.0, payload(i, b.0.len()));
            format!("{}/{}", b.0.len(), b.0.capacity())
        })
        .collect();
    format!(
        "sig={},{:x} payloads={}/{}[{}] {}",
        limbs.join(","),
        row.signature.recovery,
        row.blobs.len(),
        row.blobs.capacity(),
        blobs.join(","),
        describe_header(&row.header)
    )
}

/// Keep the last row of each signer, in signer order, as the target's vote maps do.
fn normalize(row: &mut BlobRow) {
    fn votes<T>(rows: &mut Vec<T>, signer: impl Fn(&T) -> [u8; 20]) {
        let kept: BTreeMap<_, _> = rows.drain(..).map(|r| (signer(&r), r)).collect();
        rows.extend(kept.into_values());
    }
    match &mut row.header.parent {
        BlockParentWire::Quorum(q) => votes(&mut q.votes, |r| r.0),
        BlockParentWire::Timeout { certificate, extra } => {
            votes(&mut certificate.quorum.votes, |r| r.0);
            votes(&mut certificate.votes, |r| r.0);
            if let Some(q) = extra {
                votes(&mut q.votes, |r| r.0);
            }
        }
    }
}

#[test]
fn signed_block_row_matches_node115_decoder_and_size_pass() {
    let mut lines = ROWS.lines();
    assert_eq!(
        lines.next().unwrap(),
        "case\tkind\tinput\tlimit\trefuse\trotate\tstatus\toutput\tconsumed\tbytes_read\tcalls\tsize"
    );
    let mut seen = BTreeMap::<String, usize>::new();
    let mut different = Vec::new();
    let mut last = Vec::new();
    let mut values = BTreeMap::new();
    for line in lines {
        let f: Vec<&str> = line.split('\t').collect();
        assert_eq!(f.len(), 12, "{line}");
        let input = input_of(f[2], &mut last);
        *seen.entry(f[6].to_string()).or_default() += 1;
        if f[6] == "noreturn" {
            continue; // refused allocations; the target does not return
        }
        let config = match f[3] {
            "-" => standard(),
            n => standard().with_limit_bytes(n.parse().unwrap()),
        };
        let mut d = DecoderImpl::new(SliceReader::new(&input), config);
        let decoded = BlobRow::decode(&mut d);
        let (status, output) = match &decoded {
            Ok(row) => ("ok", describe(row)),
            Err(e) => ("err", error(e)),
        };
        let mut size = "-".to_string();
        if let Ok(mut row) = decoded {
            normalize(&mut row);
            size = encode_size(&row, standard()).unwrap().to_string();
            values.insert(f[0].to_string(), row);
        }
        let consumed = (input.len() - d.reader().remaining().len()).to_string();
        let got = [status, &output, &consumed, &d.bytes_read().to_string(), &size].join("\t");
        let want = [f[6], f[7], f[8], f[9], f[11]].join("\t");
        if got != want {
            different.push(format!("case {} {}: {got} != {want}", f[0], f[1]));
        }
    }
    assert!(different.is_empty(), "{} rows differ, first: {:#?}", different.len(), &different[..different.len().min(3)]);
    let counts: Vec<String> = seen.iter().map(|(k, n)| format!("{k}={n}")).collect();
    assert_eq!(counts.join(", "), ROW_COUNTS);

    let mut runs = 0;
    for line in STOPS.lines().skip(1) {
        let f: Vec<&str> = line.split('\t').collect();
        let (first, end) = f[1].split_once("..").unwrap();
        for room in first.parse::<u64>().unwrap()..=end.parse().unwrap() {
            let mut e = EncoderImpl::new(SizeWriter::with_initial(u64::MAX - room), standard());
            let status = match values[f[0]].encode(&mut e) {
                Ok(()) => "ok",
                Err(EncodeError::Other("size overflow")) => "overflow",
                Err(other) => panic!("{other:?}"),
            };
            let spent = e.into_writer().bytes_written - (u64::MAX - room);
            if (status, spent) != (f[2], f[3].parse().unwrap()) {
                different.push(format!("case {} room {room}: {status} {spent} != {} {}", f[0], f[2], f[3]));
            }
            runs += 1;
        }
    }
    assert!(different.is_empty(), "{} stops differ, first: {:#?}", different.len(), &different[..different.len().min(3)]);
    assert_eq!(runs, STOP_RUNS);
}

const ROW_COUNTS: &str = "err=2000, noreturn=11, ok=289";
const STOP_RUNS: usize = 9_248;
