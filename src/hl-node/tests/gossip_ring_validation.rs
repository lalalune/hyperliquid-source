use hl_node::gossip::ExecutionProposers;
use node_runtime::peer_sync::{NvExecution, NvExecutionUpdate, NvProposers};
use node115_consensus::{
    BlockProposerProvider, Context, ProposerError,
    nested_certificate::{
        history::{Rounds, StakeHistory},
        stake::{StakeMap, StakeSet},
    },
    stake_predicate::Row,
};

#[test]
fn execution_proposers_rejects_malformed_ring_snapshots() {
    let a = [1u8; 20];
    let b = [2u8; 20];
    let row_a = Row { key: a, weight: 1 };
    for malformed in [
        StakeMap::Ring {
            rows: vec![],
            head: 1,
            len: 1,
        },
        StakeMap::Ring {
            rows: vec![row_a],
            head: 0,
            len: 2,
        },
        StakeMap::Ring {
            rows: vec![row_a],
            head: usize::MAX,
            len: 2,
        },
        StakeMap::Ring {
            rows: vec![row_a],
            head: 1,
            len: 0,
        },
    ] {
        let mut state = NvExecution {
            context: Context {
                pair: [3, 11],
                quorum_fraction_bits: 0.67_f64.to_bits(),
            },
            history: StakeHistory::new(Rounds::tree([]), 5, 0, u64::MAX),
            proposers: NvProposers {
                base: 3,
                ..Default::default()
            },
        };
        state.apply_update(&NvExecutionUpdate {
            jailed: vec![(3, Default::default())],
            stakes: vec![(
                5,
                StakeSet {
                    stakes: malformed,
                    validators: [a, b].into(),
                    validator_count: 2,
                },
            )],
            ..Default::default()
        });
        assert_eq!(
            ExecutionProposers(&state).proposer_for_block(7, 5),
            Err(ProposerError::InvalidSnapshot)
        );
    }
}
