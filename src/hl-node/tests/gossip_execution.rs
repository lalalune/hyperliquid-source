use hl_node::gossip::ExecutionProposers;
use node_runtime::{
    connections::ReplaySchedule,
    peer_sync::{
        NvExecution, NvExecutionPublisher, NvExecutionSnapshot, NvExecutionUpdate, NvProposers,
    },
};
use node115_consensus::{
    BlockProposerProvider, Context, ProposerError,
    nested_certificate::{
        history::{Rounds, StakeHistory},
        stake::{StakeMap, StakeSet},
    },
    stake_predicate::Row,
};

const A: [u8; 20] = [1; 20];
const B: [u8; 20] = [2; 20];

fn snapshot() -> NvExecution<NvProposers> {
    NvExecution {
        context: Context {
            pair: [3, 11],
            quorum_fraction_bits: 0.67_f64.to_bits(),
        },
        history: StakeHistory::new(Rounds::tree([]), 5, 0, u64::MAX),
        proposers: NvProposers {
            base: 3,
            ..Default::default()
        },
    }
}

fn set(stakes: StakeMap) -> StakeSet {
    StakeSet {
        stakes,
        validators: [A, B].into(),
        validator_count: 2,
    }
}

#[test]
fn missing_jailed_stops_before_the_second_warning() {
    let mut state = snapshot();
    assert_eq!(
        ExecutionProposers(&state).proposer_for_block(44, 2005),
        Err(ProposerError::MissingHistory)
    );
    assert_eq!(state.history.warnings.get(), 0);
    state.apply_update(&NvExecutionUpdate {
        jailed: vec![(3, [A].into())],
        ..Default::default()
    });
    assert_eq!(
        ExecutionProposers(&state).proposer_for_block(44, 2005),
        Err(ProposerError::MissingHistory)
    );
    assert_eq!(state.history.warnings.get(), 2);
}

#[test]
fn independent_base_rounds_and_wrapped_stakes_drive_the_same_proposer() {
    for stakes in [
        StakeMap::tree([(A, 2), (B, 1)]),
        StakeMap::ring(
            vec![
                Row { key: B, weight: 1 },
                Row {
                    key: [9; 20],
                    weight: 100,
                },
                Row { key: A, weight: 2 },
            ],
            2,
            2,
        )
        .unwrap(),
    ] {
        let mut state = snapshot();
        let mut schedule = ReplaySchedule::default();
        let mut publisher = NvExecutionPublisher::start(&state, &mut schedule, None, 0);
        assert!(publisher.publish(
            NvExecutionSnapshot {
                jailed: &[(3, [A].into()), (1803, [B].into())],
                stakes: &[
                    (5, Some(set(stakes))),
                    (1805, Some(set(StakeMap::tree([(B, 5)])))),
                    (3605, None),
                ],
                execution: 0,
                order: None,
                interval_ms: 0,
            },
            &mut schedule,
            |update| {
                state.apply_update(&update);
                true
            },
        ));
        assert_eq!(publisher.stakes_through, 1805);
        let view = ExecutionProposers(&state);
        assert_eq!(view.proposer_for_block(44, 2002), Ok(B));
        assert_eq!(view.proposer_for_block(44, 2003), Ok(A));
        assert_eq!(view.proposer_for_block(44, 2004), Ok(A));
        assert_eq!(state.history.warnings.get(), u64::MAX);
        assert_eq!(
            view.proposer_for_block(44, 2005),
            Err(ProposerError::EmptySchedule)
        );
        assert_eq!(state.history.warnings.get(), 1);
        state.apply_update(&NvExecutionUpdate {
            jailed: vec![(1803, [A].into())],
            stakes: vec![(1805, set(StakeMap::tree([(A, 5)])))],
            execution: u64::MAX,
        });
        assert_eq!(
            ExecutionProposers(&state).proposer_for_block(44, 2005),
            Err(ProposerError::EmptySchedule)
        );
        assert_eq!(state.history.warnings.get(), 1);
    }
}

#[test]
fn history_lookups_after_execution_updates_match_both_target_providers() {
    // Each token stands for a singleton set or unit-weight map. Equal
    // tokens put the sole candidate in jail, leaving an empty schedule.
    fn key(id: u64) -> [u8; 20] {
        let mut key = [0; 20];
        key[..8].copy_from_slice(&id.to_le_bytes());
        key
    }
    type Rows = Vec<(u64, u64)>;
    type Row = (Rows, Rows, u64);
    type Query = (u64, Vec<u64>, u64);
    type Case = (Row, Vec<Row>, usize, usize, Vec<Row>, Vec<Query>);
    fn update((j, s, execution): Row) -> NvExecutionUpdate {
        NvExecutionUpdate {
            jailed: j.into_iter().map(|(r, k)| (r, [key(k)].into())).collect(),
            stakes: s
                .into_iter()
                .map(|(r, k)| (r, set(StakeMap::tree([(key(k), 1)]))))
                .collect(),
            execution,
        }
    }
    let mut n = 0;
    let cases =
        include_str!("../../../research/work-items/RE-012-node115-gossip-nv-execution/cases.jsonl");
    for line in cases.lines() {
        let (initial, updates, _, _, _, queries): Case = serde_json::from_str(line).unwrap();
        let mut state = snapshot();
        let start = update(initial);
        state.proposers.jailed = start.jailed.into_iter().collect();
        state.history = StakeHistory::new(Rounds::tree(start.stakes), 5, start.execution, 7);
        for row in updates {
            state.apply_update(&update(row));
        }
        for (query, found, warnings) in queries {
            let expected = match found.as_slice() {
                [j, s] if j == s => Err(ProposerError::EmptySchedule),
                [_, s] => Ok(key(*s)),
                [] | [_] => Err(ProposerError::MissingHistory),
                _ => unreachable!(),
            };
            assert_eq!(
                ExecutionProposers(&state).proposer_for_block(5, query),
                expected
            );
            assert_eq!(state.history.warnings.get(), warnings);
            n += 1;
        }
    }
    assert_eq!(n, 369);
}

#[test]
fn projected_stakes_feed_the_checkpoint_and_the_next_proposer_lookup() {
    use node_runtime::{Chain, home_node::HomeNodeState, peer_sync::NvStakeSnapshot};
    use std::collections::{BTreeMap, BTreeSet};

    let mut home = HomeNodeState::new(Chain::Mainnet);
    let (x, y) = ([3; 20], [4; 20]);
    home.signers.insert(x, A);
    home.signers.insert(y, B);
    let source = NvStakeSnapshot {
        limit: Some(1),
        weights: [(x, 8), (y, 9)].into(),
        validators: [x, y].into(),
    };
    let first = source
        .history_value(&home, 1, &BTreeMap::from([(x, 1)]))
        .unwrap();
    assert_eq!(first.validators, BTreeSet::from([A, B]));
    let StakeMap::Ring { rows, .. } = &first.stakes else {
        panic!()
    };
    assert_eq!(
        rows[0],
        Row {
            key: A,
            weight: 1000
        }
    );
    let blocked: BTreeSet<_> = rows[1..].iter().map(|row| row.key).collect();
    assert_eq!(blocked.len(), 5);
    let mut schedule = ReplaySchedule::default();
    let (mut state, mut publisher) = NvExecutionSnapshot {
        jailed: &[(1, blocked)],
        stakes: &[(1, Some(first))],
        execution: 1,
        order: None,
        interval_ms: 0,
    }
    .initialize([0, 1], &home, &mut schedule);
    assert_eq!(ExecutionProposers(&state).proposer_for_block(7, 1), Ok(A));
    let next = source.history_value(&home, 0, &BTreeMap::new());
    let skipped = NvStakeSnapshot::default().history_value(&home, 0, &BTreeMap::new());
    assert!(publisher.publish(
        NvExecutionSnapshot {
            jailed: &[],
            stakes: &[(1801, next), (2001, skipped)],
            execution: 2001,
            order: None,
            interval_ms: 0,
        },
        &mut schedule,
        |update| {
            state.apply_update(&update);
            true
        }
    ));
    assert_eq!(publisher.stakes_through, 1801);
    assert_eq!(
        ExecutionProposers(&state).proposer_for_block(7, 2000),
        Ok(A)
    );
    assert_eq!(
        ExecutionProposers(&state).proposer_for_block(7, 2001),
        Ok(B)
    );
}
