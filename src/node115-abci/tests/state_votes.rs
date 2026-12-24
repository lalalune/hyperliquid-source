//! The priority and signature trackers against the outcomes of #115 map reader
//! 0x2fd7260 (`RE-012-i11358-state-file-votes/records.tsv`).

use node115_abci::abci_hash::signature_tracker as root;
use node115_abci::state::named_checkpoint::{CheckpointField, encode_named_checkpoint};
use node115_abci::state::state_file::{EXCHANGE_FIELDS, read_state_file};
use node115_abci::state::state_votes::{EXCHANGE_VOTES, Hash32, QuorumState, Votes, read_votes};

const RECORDS: &str =
    include_str!("../../../research/work-items/RE-012-i11358-state-file-votes/records.tsv");
/// Every interpreted read, and how many of them #115 accepts.
const ROWS: usize = 15755;
const ACCEPTED: usize = 4184;

fn hex(text: &str) -> Vec<u8> {
    if text == "-" {
        return Vec::new();
    }
    (0..text.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&text[i..i + 2], 16).unwrap())
        .collect()
}

/// (index, value, result, detail) rows.
fn rows() -> Vec<(usize, Vec<u8>, String, String)> {
    RECORDS
        .lines()
        .skip(1)
        .map(|line| {
            let c: Vec<&str> = line.split('\t').collect();
            assert_eq!(c.len(), 5, "{line}");
            let index = c[0].parse().unwrap();
            assert_eq!(EXCHANGE_FIELDS[index], c[1]);
            (index, hex(c[2]), c[3].to_owned(), c[4].to_owned())
        })
        .collect()
}

/// The packet's escaping of characters outside printable ASCII.
fn escape(text: &str) -> String {
    text.chars()
        .map(|c| match c {
            ' '..='~' => c.to_string(),
            c => format!("\\u{{{:x}}}", u32::from(c)),
        })
        .collect()
}

fn outcome(index: usize, bytes: &[u8]) -> (String, String) {
    let mut values = Votes::default();
    match values.set(index, bytes) {
        Ok(used) => {
            assert_eq!(values.count(), 1);
            let left = match bytes.len() - used {
                0 => String::new(),
                n => format!("+left:{n}"),
            };
            ("ok".to_owned(), values.code(index).unwrap() + &left)
        }
        Err(e) => {
            assert_eq!(values, Votes::default());
            ("err".to_owned(), escape(&e.to_string()))
        }
    }
}

#[test]
fn every_record_matches_the_interpreted_reader() {
    let rows = rows();
    let mut fields: Vec<usize> = rows.iter().map(|r| r.0).collect();
    fields.dedup();
    assert_eq!(fields, EXCHANGE_VOTES);
    let mut wrong = Vec::new();
    let mut accepted = 0;
    for (index, bytes, result, detail) in &rows {
        accepted += usize::from(result == "ok");
        let got = outcome(*index, bytes);
        if got != (result.clone(), detail.clone()) {
            wrong.push(format!(
                "field {index} value {}: got {got:?}, #115 {result} {detail}",
                bytes.iter().map(|b| format!("{b:02x}")).collect::<String>()
            ));
        }
    }
    assert!(
        wrong.is_empty(),
        "{} differ:\n{}",
        wrong.len(),
        wrong.join("\n")
    );
    assert_eq!((rows.len(), accepted), (ROWS, ACCEPTED));
}

#[test]
fn a_changed_record_is_caught() {
    // Control: the comparison is not vacuous. Each mutated expectation differs.
    for (index, bytes, result, detail) in rows().into_iter().step_by(13) {
        let got = outcome(index, &bytes);
        assert_eq!(got, (result.clone(), detail.clone()));
        let flipped = if result == "ok" { "err" } else { "ok" };
        assert_ne!(got, (flipped.to_owned(), detail.clone()));
        assert_ne!(got, (result, format!("{detail}x")));
    }
}

fn bytes(n: usize, b: u8) -> Vec<u8> {
    [&[0xc4, n as u8][..], &vec![b; n]].concat()
}

/// A tracker with one height, one quorum and one time; `r` is `r` of its
/// signatures.
fn tracker(r: &[u8]) -> Vec<u8> {
    let signature = [&[0x93][..], r, b"\xa30x2\x1b"].concat();
    let one = |key: Vec<u8>, value: &[u8]| [&[0x91, 0x92][..], &key, value].concat();
    let mut out = b"\x95\x93\xa2l1\x92\x01\x02".to_vec();
    // height 7 with state Q(5..) and the votes for hash 6..
    let set = [
        &[0x92][..],
        &one(bytes(32, 8), &signature),
        &one(bytes(20, 9), &signature),
    ]
    .concat();
    let mut height = b"\x92\x81\xa1Q".to_vec();
    height.extend(bytes(32, 5));
    height.extend(one(bytes(32, 6), &set));
    out.extend(one(vec![7], &height));
    // the quorum of height 6, with one hot user and no hard voter
    let mut quorum = vec![0x93];
    quorum.extend(bytes(32, 4));
    quorum.extend(one(bytes(20, 3), &signature));
    quorum.push(0x90);
    out.extend(one(vec![6], &quorum));
    out.push(6);
    out.extend_from_slice(b"\x91\x92\x07\x91\xb32024-01-02T03:04:05\x01");
    out
}

#[test]
fn a_whole_state_file_yields_the_root_input_of_its_trackers() {
    let state = encode_named_checkpoint(|field, out| {
        match field {
            CheckpointField::Exchange { slot: 53, .. } => {
                out.extend_from_slice(b"\x81\xa3mdb\x05");
            }
            CheckpointField::Exchange { slot: 56, .. } => out.extend(tracker(b"\xa50x102")),
            CheckpointField::Exchange { slot: 57, .. } => out.extend(tracker(&bytes(32, 1))),
            _ => out.push(0),
        }
        Ok::<(), ()>(())
    })
    .unwrap();
    let votes = read_votes(&read_state_file(&state).unwrap()).unwrap();
    assert_eq!(votes.count(), 3);
    let priority = votes.pt.unwrap();
    assert_eq!((priority.gpa, priority.mdb.0), (None, 5));
    assert_eq!(f64::from_bits(priority.prp.d.0), 0.01);

    let lhvt = votes.lhvt.unwrap();
    assert_eq!(lhvt.tracker.i[&7].qst, QuorumState::Q(Hash32([5; 32])));
    // least significant byte first, as #115 keeps and hashes it
    let little = |low: &[u8]| {
        let mut word = [0; 32];
        word[..low.len()].copy_from_slice(low);
        word
    };
    let signature = root::Signature {
        r: little(&[2, 1]),
        s: little(&[2]),
        v: 27,
    };
    let expected = root::SignatureTrackerRootInput {
        name: b"l1".to_vec(),
        hsc_bits: [1f64.to_bits(), 2f64.to_bits()],
        heights: vec![(
            7,
            root::HeightRecord {
                state: root::RecordState::Digest([5; 32]),
                votes: vec![(
                    [6; 32],
                    root::SignatureSet {
                        keyed: vec![([8; 32], signature.clone())],
                        by_address: vec![([9; 20], signature.clone())],
                    },
                )],
            },
        )],
        quorum_records: vec![root::QuorumRecord {
            height: 6,
            digest: [4; 32],
            first: vec![([3; 20], signature)],
            second: Vec::new(),
        }],
        highest_quorum_height: 6,
        height_times: vec![(
            7,
            root::PackedDateTime {
                date: 2024 << 13 | 2 << 4 | 6,
                secs: 11_045,
                frac: 0,
            },
        )],
        adu_bits: 1f64.to_bits(),
        h_flag: 0,
        h_digest: None,
    };
    let input = lhvt.root_input();
    assert_eq!(
        (input.height_times[0].1.date ^ expected.height_times[0].1.date) >> 4,
        0
    );
    let same_time = root::SignatureTrackerRootInput {
        height_times: input.height_times.clone(),
        ..expected
    };
    assert_eq!(input, same_time);
    // the other tracker differs from it only in `r`
    let other = votes.advt.unwrap().root_input();
    assert_eq!(other.heights[0].1.votes[0].1.keyed[0].1.r, [1; 32]);
    assert_ne!(
        root::reduce_signature_tracker(&other),
        root::reduce_signature_tracker(&input)
    );
}
