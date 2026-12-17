use node115_consensus::round_progression::PACKED_UNIX_EPOCH;
use node115_consensus::voting::{HotStuffVoteState, PendingBlockHeader, ProposalStep};
fn main() {
    for sizes in [
        vec![],
        vec![0],
        vec![5_000_001, 1],
        vec![5_000_000, 0, 1],
        vec![1, u64::MAX, 2],
        vec![0; 101],
        vec![1; 99],
        vec![1; 100],
    ] {
        for committed in [0, 1, u64::MAX - 1, u64::MAX] {
            for parent in [0, 1, u64::MAX - 1, u64::MAX] {
                for count in 0..=1 {
                    for flag in 0..=2 {
                        let mut state = HotStuffVoteState {
                            committed_round: committed,
                            ..Default::default()
                        };
                        state.pending_blocks.insert(
                            [4; 32],
                            PendingBlockHeader {
                                block_hash: [4; 32],
                                parent_hash: [0; 32],
                                parent_round: parent,
                                block_round: parent.saturating_add(1),
                                validator_set_round: 0,
                                time: PACKED_UNIX_EPOCH,
                                tx_hashes: vec![[7; 32]; count],
                            },
                        );
                        let ready = ProposalStep::<()>::AncestorsReady {
                            excluded: Default::default(),
                        };
                        let mut mark = 8;
                        let rows = sizes
                            .iter()
                            .enumerate()
                            .map(|(i, &size)| ([i as u8; 32], size));
                        let selected =
                            ready.select_ordered_batches(&state, rows, 9, &mut mark, flag);
                        let ids = selected.map(|v| {
                            v.iter()
                                .map(|h| {
                                    assert_eq!(*h, [h[0]; 32]);
                                    h[0]
                                })
                                .collect::<Vec<_>>()
                        });
                        println!(
                            "{sizes:?}|{committed}|{parent}|{count}|{flag}|{mark}|{:?}",
                            ids.as_deref().unwrap_or(&[])
                        );
                        assert_eq!(ids.is_some(), mark == 9);
                    }
                }
            }
        }
    }
}
