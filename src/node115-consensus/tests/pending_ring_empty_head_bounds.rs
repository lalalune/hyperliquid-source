use node115_consensus::round_progression::packed_from_unix_nanos;
use node115_consensus::{GENESIS_HASH, HotStuffVoteState, PendingBlockHeader};

fn header(key: u8, round: u64) -> PendingBlockHeader {
    let mut block_hash = [4; 32];
    block_hash[31] = key;
    PendingBlockHeader {
        block_hash,
        parent_hash: GENESIS_HASH,
        parent_round: round - 1,
        block_round: round,
        validator_set_round: 1,
        time: packed_from_unix_nanos(round),
        tx_hashes: vec![],
    }
}

#[test]
fn load_pending_ring_rejects_out_of_range_head_when_len_is_zero() {
    let rows = vec![header(1, 2), header(2, 3)];
    let mut state = HotStuffVoteState::default();
    state.load_pending_ring(&rows, 0, 2).unwrap();
    assert_eq!(state.pending_blocks.len(), 2);

    // Malformed head on an empty slice must be rejected without wiping state.
    assert_eq!(state.load_pending_ring(&[], 1, 0), None);
    assert_eq!(state.pending_blocks.len(), 2);
    assert_eq!(state.load_pending_ring(&[], usize::MAX, 0), None);
    assert_eq!(state.pending_blocks.len(), 2);

    // Malformed head (>= 2 * slots.len()) on a non-empty slice with len == 0 must also reject.
    assert_eq!(state.load_pending_ring(&rows, 4, 0), None);
    assert_eq!(state.pending_blocks.len(), 2);
    assert_eq!(state.load_pending_ring(&rows, usize::MAX, 0), None);
    assert_eq!(state.pending_blocks.len(), 2);

    // Valid empty rings still clear pending_blocks cleanly.
    assert_eq!(state.load_pending_ring(&rows, 3, 0), Some(()));
    assert!(state.pending_blocks.is_empty());

    state.load_pending_ring(&rows, 0, 2).unwrap();
    assert_eq!(state.load_pending_ring(&[], 0, 0), Some(()));
    assert!(state.pending_blocks.is_empty());
}
