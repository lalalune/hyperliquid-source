use node115_abci::abci_hash::{
    compute_reduction_node_root, encode_reduction_node,
    signature_tracker::{
        HeightRecord, PackedDateTime, QuorumRecord, RecordState, Signature, SignatureSet,
        SignatureTrackerRootInput, reduce_signature_tracker,
    },
};

const ORACLE: &str = include_str!(
    "../../../research/work-items/RE-009-node115-hash-signature-tracker-root/oracle.tsv"
);

fn pattern<const N: usize>(seed: u32) -> [u8; N] {
    core::array::from_fn(|i| (seed as usize * 31 + i * 7) as u8)
}

fn signature(seed: u32) -> Signature {
    Signature {
        r: pattern(seed),
        s: pattern(seed + 1),
        v: 27 + (seed & 1) as u8,
    }
}

fn packed_date(year: i32, ordinal: i32) -> i32 {
    (year << 13) | (ordinal << 4)
}

fn empty() -> SignatureTrackerRootInput {
    SignatureTrackerRootInput {
        name: Vec::new(),
        hsc_bits: [0, 0],
        heights: Vec::new(),
        quorum_records: Vec::new(),
        highest_quorum_height: 0,
        height_times: Vec::new(),
        adu_bits: 0,
        h_flag: 0,
        h_digest: None,
    }
}

fn populated() -> SignatureTrackerRootInput {
    SignatureTrackerRootInput {
        name: b"tracker-fixture".to_vec(),
        hsc_bits: [0x3ff8_0000_0000_0000, 0xc002_0000_0000_0000],
        heights: vec![
            (
                100,
                HeightRecord {
                    state: RecordState::Digest(pattern(1)),
                    votes: vec![(
                        pattern(2),
                        SignatureSet {
                            keyed: vec![(pattern(3), signature(4))],
                            by_address: vec![
                                (pattern(5), signature(6)),
                                (pattern(7), signature(8)),
                            ],
                        },
                    )],
                },
            ),
            (
                101,
                HeightRecord {
                    state: RecordState::Unresolved,
                    votes: Vec::new(),
                },
            ),
        ],
        quorum_records: vec![
            QuorumRecord {
                height: 90,
                digest: pattern(9),
                first: vec![(pattern(10), signature(11))],
                second: Vec::new(),
            },
            QuorumRecord {
                height: 95,
                digest: pattern(12),
                first: Vec::new(),
                second: vec![(pattern(13), signature(14))],
            },
        ],
        highest_quorum_height: 95,
        height_times: vec![
            (
                100,
                PackedDateTime {
                    date: packed_date(2024, 61),
                    secs: 43_205,
                    frac: 250_000_000,
                },
            ),
            (
                101,
                PackedDateTime {
                    date: packed_date(1970, 1),
                    secs: 0,
                    frac: 0,
                },
            ),
        ],
        adu_bits: 0x3fe0_0000_0000_0000,
        h_flag: 1,
        h_digest: Some(pattern(15)),
    }
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn oracle(kind: &str) -> Vec<Vec<&'static str>> {
    ORACLE
        .lines()
        .map(|line| line.split('\t').collect::<Vec<_>>())
        .filter(|fields| fields[0] == kind)
        .collect()
}

#[test]
fn tracker_subtrees_match_the_independent_reference() {
    let absent = SignatureTrackerRootInput {
        h_flag: 0,
        h_digest: None,
        ..populated()
    };
    let cases = [
        ("empty", empty()),
        ("populated", populated()),
        ("populated_h_absent", absent),
    ];
    let rows = oracle("tree");
    assert_eq!(rows.len(), cases.len());
    for ((name, input), row) in cases.iter().zip(rows) {
        assert_eq!(row[1], *name);
        let node = reduce_signature_tracker(input);
        assert_eq!(
            hex(&encode_reduction_node(&node).unwrap()),
            row[2],
            "{name}"
        );
        assert_eq!(
            hex(&compute_reduction_node_root(&node).unwrap()),
            row[3],
            "{name}"
        );
    }
}

#[test]
fn time_leaves_match_calendar_seconds_including_years_before_one() {
    let rows = oracle("time");
    assert_eq!(rows.len(), 9);
    for row in rows {
        let year: i32 = row[1].parse().unwrap();
        let ordinal: i32 = row[2].parse().unwrap();
        let time = PackedDateTime {
            date: packed_date(year, ordinal),
            secs: row[3].parse().unwrap(),
            frac: row[4].parse().unwrap(),
        };
        assert_eq!(
            hex(&time.leaf_bytes()),
            row[5],
            "year={year} ordinal={ordinal}"
        );
        let flagged = PackedDateTime {
            date: time.date | 0xf,
            ..time
        };
        assert_eq!(
            flagged.leaf_bytes(),
            time.leaf_bytes(),
            "bits 0..=3 are not read"
        );
    }
}

#[test]
fn order_discriminants_and_counts_change_the_subtree() {
    let base = compute_reduction_node_root(&reduce_signature_tracker(&populated())).unwrap();
    let mut swapped = populated();
    swapped.heights.swap(0, 1);
    let mut unresolved = populated();
    unresolved.heights[0].1.state = RecordState::Unresolved;
    let mut moved = populated();
    let vote = moved.heights[0].1.votes.pop().unwrap();
    moved.heights[1].1.votes.push(vote);
    let mut renamed = populated();
    renamed.name = b"tracker-fixturf".to_vec();
    for changed in [swapped, unresolved, moved, renamed] {
        let root = compute_reduction_node_root(&reduce_signature_tracker(&changed)).unwrap();
        assert_ne!(root, base);
    }
}
