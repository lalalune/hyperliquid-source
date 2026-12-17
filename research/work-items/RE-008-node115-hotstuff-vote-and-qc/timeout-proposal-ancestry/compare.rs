use node115_consensus::round_progression::PACKED_UNIX_EPOCH;
use node115_consensus::{AncestorChainOutcome, HotStuffVoteState, PendingBlockHeader};

fn main() {
    let values = [0, 1, 2, (1 << 63) - 1, 1 << 63, u64::MAX - 1, u64::MAX];
    for committed_round in values {
        for zero_hash_round in values {
            let mut state = HotStuffVoteState {
                committed_round,
                zero_hash_round,
                ..Default::default()
            };
            let root = [1; 32];
            state.pending_blocks.insert(
                root,
                PendingBlockHeader {
                    block_hash: root,
                    parent_hash: [0; 32],
                    parent_round: u64::MAX - 1,
                    block_round: u64::MAX,
                    validator_set_round: 0,
                    time: PACKED_UNIX_EPOCH,
                    tx_hashes: vec![],
                },
            );
            for start in [[0; 32], root] {
                let tag = match state.collect_uncommitted_ancestors(start) {
                    AncestorChainOutcome::Complete { .. } => 0,
                    AncestorChainOutcome::MissingBlock(hash) => {
                        assert_eq!(hash, [0; 32]);
                        1
                    }
                };
                println!("{committed_round} {zero_hash_round} {} {tag}", start[0]);
            }
        }
    }
}
