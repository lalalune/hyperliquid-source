use node115_abci::abci_hash::{
    compute_reduction_node_root,
    signature_tracker::{
        HeightRecord, NativeMap, RecordState, SignatureTrackerRootInput, reduce_signature_tracker,
        ring_visit_indices,
    },
};

const ORACLE: &str =
    include_str!("../../../research/work-items/RE-009-node115-tracker-map-traversal/oracle.tsv");

#[test]
fn ring_visit_order_matches_the_native_replay() {
    let mut rows = 0;
    for line in ORACLE.lines() {
        let fields: Vec<&str> = line.split('\t').collect();
        assert_eq!(fields[0], "ring");
        let capacity: usize = fields[1].parse().unwrap();
        let head: u64 = fields[2].parse().unwrap();
        let len: u64 = fields[3].parse().unwrap();
        let expected = match fields[4] {
            "reject" => None,
            "-" => Some(Vec::new()),
            list => Some(list.split(',').map(|s| s.parse().unwrap()).collect()),
        };
        assert_eq!(ring_visit_indices(capacity, head, len), expected, "{line}");
        rows += 1;
    }
    assert_eq!(rows, 242);
}

fn tracker_root(heights: Vec<(u64, HeightRecord)>) -> [u8; 32] {
    let input = SignatureTrackerRootInput {
        name: b"ring".to_vec(),
        hsc_bits: [0, 0],
        heights,
        quorum_records: Vec::new(),
        highest_quorum_height: 0,
        height_times: Vec::new(),
        adu_bits: 0,
        h_flag: 0,
        h_digest: None,
    };
    compute_reduction_node_root(&reduce_signature_tracker(&input)).unwrap()
}

#[test]
fn wrapped_ring_feeds_the_tracker_in_visit_order() {
    let record = |state| HeightRecord {
        state,
        votes: Vec::new(),
    };
    // Four backing slots, head 3, three entries: the visitor reads slots 3, 0, 1.
    let slots = [
        (101, record(RecordState::Unresolved)),
        (102, record(RecordState::Digest([2; 32]))),
        (7, record(RecordState::Digest([7; 32]))),
        (100, record(RecordState::Digest([1; 32]))),
    ];
    let ring = NativeMap::Ring {
        slots: &slots,
        head: 3,
        len: 3,
    };
    let visited = ring.visit_order().unwrap();
    assert_eq!(
        visited.iter().map(|(h, _)| *h).collect::<Vec<_>>(),
        [100, 101, 102]
    );
    assert_eq!(NativeMap::Tree(&visited).visit_order().unwrap(), visited);
    let root = tracker_root(visited.clone());

    // Controls: physical slot order changes the root; the unused slot does not.
    assert_ne!(tracker_root(slots[..3].to_vec()), root);
    let mut altered = slots.clone();
    altered[2] = (9, record(RecordState::Unresolved));
    let altered_ring = NativeMap::Ring {
        slots: &altered,
        head: 3,
        len: 3,
    };
    assert_eq!(tracker_root(altered_ring.visit_order().unwrap()), root);

    // The head is reduced by the capacity once: 7 reads like 3, 11 is rejected.
    let once = NativeMap::Ring {
        slots: &slots,
        head: 7,
        len: 3,
    };
    assert_eq!(once.visit_order().unwrap(), visited);
    let beyond = NativeMap::Ring {
        slots: &slots,
        head: 11,
        len: 3,
    };
    assert!(beyond.visit_order().is_none());
    let overfull = NativeMap::Ring {
        slots: &slots,
        head: 0,
        len: 5,
    };
    assert!(overfull.visit_order().is_none());
}
