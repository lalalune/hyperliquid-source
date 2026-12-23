//! Registration reaches the same fallback-batch filter as commit at #115 VA 0x2e1f0ff.
use node115_consensus::{
    round_progression::PACKED_UNIX_EPOCH,
    voting::{BatchMeta, HotStuffVoteState, PendingBlockHeader, register::RegisterBlockResult},
};

type Key = [u8; 32];

fn block(id: u8, parent: u8, round: u64, txs: &[Key]) -> PendingBlockHeader {
    PendingBlockHeader {
        block_hash: [id; 32],
        parent_hash: [parent; 32],
        parent_round: round - 1,
        block_round: round,
        validator_set_round: 0,
        time: PACKED_UNIX_EPOCH,
        tx_hashes: txs.to_vec(),
    }
}

fn meta(nonce: u64) -> BatchMeta {
    BatchMeta {
        nonce,
        broadcaster: [5; 20],
        arrival: Some(PACKED_UNIX_EPOCH),
        weight: 4,
        fast_path: None,
        secondary_eligible: false,
    }
}

#[test]
fn replacement_filters_against_the_final_pending_blocks() {
    let mut state = HotStuffVoteState::default();
    let old = [10; 32];
    let new = [11; 32];
    let child = [12; 32];
    let shared = [13; 32];
    let orphan = [14; 32];
    let local = [15; 32];
    let missing = [16; 32];
    for (n, hash) in [old, new, child, shared, orphan, local]
        .into_iter()
        .enumerate()
    {
        state.fallback_tx_sizes.insert(hash, 10 + n as u64);
        state.batch_meta.insert(hash, meta(n as u64));
    }
    state.local_tx_sizes.insert(local, 99);
    // As in E12, the child of a displaced block remains in the pending map.
    state.register_block(block(1, 0, 1, &[old, shared, local]));
    state.register_block(block(2, 1, 2, &[child]));
    state.certified_blocks.insert(1, [3; 32]);
    let report = state.register_block(block(3, 0, 1, &[new, missing, shared]));
    assert_eq!(
        report.result,
        RegisterBlockResult::Registered {
            displaced: Some([1; 32])
        }
    );
    assert_eq!(report.unknown_tx_hashes, [missing]);
    assert_eq!(
        state.fallback_tx_sizes,
        [(new, 11), (child, 12), (shared, 13)].into()
    );
    assert_eq!(state.local_tx_sizes, [(local, 99)].into());
    assert_eq!(
        state.batch_meta,
        [
            (new, meta(1)),
            (child, meta(2)),
            (shared, meta(3)),
            (local, meta(5))
        ]
        .into()
    );
    assert!(!state.pending_blocks.contains_key(&[1; 32]));
    assert!(state.pending_blocks.contains_key(&[2; 32]));

    // A later registration should report both discarded hashes, in input order.
    let later = state.register_block(block(4, 2, 3, &[orphan, child, old, new, local]));
    assert_eq!(later.unknown_tx_hashes, [orphan, old]);
}

#[test]
fn empty_replacement_changes_the_next_lookup() {
    let mut state = HotStuffVoteState::default();
    let key = [9; 32];
    state.fallback_tx_sizes.insert(key, 1);
    state.register_block(block(1, 0, 1, &[key]));
    state.certified_blocks.insert(1, [2; 32]);
    state.register_block(block(2, 0, 1, &[]));
    let next = state.register_block(block(3, 2, 2, &[key]));
    assert_eq!(next.unknown_tx_hashes, [key]);
}

#[test]
fn ordinary_registrations_and_refusals_leave_fallback_batches_alone() {
    use RegisterBlockResult::*;
    let mut state = HotStuffVoteState::default();
    let key = [7; 32];
    state.fallback_tx_sizes.insert(key, 41);
    state.batch_meta.insert(key, meta(8));
    let first = block(1, 0, 2, &[]);
    assert_eq!(
        state.register_block(first.clone()).result,
        Registered { displaced: None }
    );
    assert_eq!(state.register_block(first).result, NotNew);
    let incoming = block(2, 0, 2, &[]);
    let conflict = RoundConflict { existing: [1; 32] };
    assert_eq!(state.register_block(incoming.clone()).result, conflict);
    state.committed_round = 2;
    state.certified_blocks.insert(2, [2; 32]);
    assert_eq!(state.register_block(incoming).result, conflict);
    assert_eq!(
        state.register_block(block(3, 0, 1, &[])).result,
        Stale {
            round: 1,
            committed_round: 2
        }
    );
    assert_eq!(state.fallback_tx_sizes, [(key, 41)].into());
    assert_eq!(state.batch_meta, [(key, meta(8))].into());
}
