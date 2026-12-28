use std::collections::BTreeSet;

use node115_nested_certificate_decision::{
    Context,
    history::{Rounds, StakeHistory},
    stake::{StakeMap, StakeSet},
};
use node_runtime::{
    connections::ReplaySchedule,
    peer_sync::{NvExecution, NvExecutionPublisher, NvExecutionUpdate, NvProposers},
};

fn stake(v: u64) -> StakeSet {
    let mut key = [0u8; 20];
    key[..8].copy_from_slice(&v.to_le_bytes());
    StakeSet {
        stakes: StakeMap::tree([(key, 1)]),
        validators: BTreeSet::from([key]),
        validator_count: 1,
    }
}

fn make_exec(rounds: Rounds) -> NvExecution<NvProposers> {
    NvExecution {
        context: Context {
            pair: [3, 11],
            quorum_fraction_bits: 0.65_f64.to_bits(),
        },
        proposers: NvProposers::default(),
        history: StakeHistory::new(rounds, 0, 0, 0),
    }
}

#[test]
fn publisher_start_handles_malformed_ring_in_constant_time_without_wrapping() {
    let mut schedule = ReplaySchedule::default();

    // len > rows.len() is malformed; must not wrap around stale entries.
    let over_len = make_exec(Rounds::Ring {
        rows: vec![(10, stake(1)), (99, stake(2))],
        head: 0,
        len: 5,
    });
    let pub_over_len = NvExecutionPublisher::start(&over_len, &mut schedule, None, 0);
    assert_eq!(pub_over_len.stakes_through, 0);

    // head >= rows.len() (including usize::MAX) must fail closed in O(1) without spinning.
    let huge_head = make_exec(Rounds::Ring {
        rows: vec![(10, stake(1))],
        head: usize::MAX,
        len: 1,
    });
    let pub_huge_head = NvExecutionPublisher::start(&huge_head, &mut schedule, None, 0);
    assert_eq!(pub_huge_head.stakes_through, 0);
}

#[test]
fn apply_update_handles_malformed_ring_without_panicking() {
    let update = NvExecutionUpdate {
        jailed: vec![(5, BTreeSet::from([[0xaa; 20]]))],
        stakes: vec![(7, stake(7))],
        execution: 7,
    };

    for malformed in [
        Rounds::Ring {
            rows: vec![(10, stake(1))],
            head: 5,
            len: 1,
        },
        Rounds::Ring {
            rows: vec![(10, stake(1))],
            head: 0,
            len: 5,
        },
    ] {
        let mut exec = make_exec(malformed);
        exec.apply_update(&update);
        assert_eq!(exec.history.rounds, Rounds::tree([(7, stake(7))]));
        assert_eq!(exec.history.execution, 7);
        assert_eq!(exec.proposers.jailed.len(), 1);
    }
}

#[test]
fn stake_history_copies_only_live_rows_on_first_insert() {
    use node115_stake_predicate::Row;

    fn key(first: u8) -> [u8; 20] {
        std::array::from_fn(|i| first + i as u8)
    }

    type Case = (usize, usize, usize, usize, usize, usize, Vec<(u8, u64)>);
    let cases =
        include_str!("../../../research/work-items/RE-012-i3927-stake-history-clone/cases.jsonl");
    for line in cases.lines() {
        let (cap, head, len, count, size, start, copied): Case =
            serde_json::from_str(line).unwrap();
        let mut rows = vec![
            Row {
                key: [255; 20],
                weight: u64::MAX
            };
            cap
        ];
        for i in 0..len {
            rows[(head + i) % cap] = Row {
                key: key(i as u8 + 1),
                weight: 0u64.wrapping_sub(i as u64),
            };
        }
        let first = StakeSet {
            stakes: StakeMap::ring(rows, head, len).unwrap(),
            validators: (1..=count).map(|i| key(i as u8)).collect(),
            validator_count: count as u64,
        };
        let empty = StakeSet {
            stakes: StakeMap::ring(Vec::new(), 0, 0).unwrap(),
            validators: BTreeSet::new(),
            validator_count: 0,
        };
        let update = NvExecutionUpdate {
            stakes: vec![(11, first), (11, empty)],
            ..Default::default()
        };
        let mut state = make_exec(Rounds::tree([]));
        state.apply_update(&update);
        let Rounds::Tree(history) = &state.history.rounds else {
            unreachable!()
        };
        let snapshot = &history[&11];
        let StakeMap::Ring {
            rows,
            head: offset,
            len: live,
        } = &snapshot.stakes
        else {
            panic!("stake ring changed representation");
        };
        assert_eq!((rows.len(), *offset, *live), (size, start, len), "{line}");
        assert_eq!(rows.len(), copied.len());
        for (row, (byte, weight)) in rows.iter().zip(copied) {
            assert_eq!((row.key, row.weight), (key(byte), weight));
        }
        assert_eq!(snapshot.validators, update.stakes[0].1.validators);
        assert_eq!(snapshot.validator_count, count as u64);
    }
}
