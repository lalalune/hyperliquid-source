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
