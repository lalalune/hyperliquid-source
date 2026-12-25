use bridge::finalized_withdrawal::*;
use bridge::raw_signature_tracker::VoteStep;
use bridge::state::FinishedWithdrawals;
use bridge::{
    apply_bridge_request_mutation, BridgeRequestKey, WithdrawalMutationRequest,
    WithdrawalMutationState, WithdrawalMutationStop,
};
use node115_staking::{EpochSnapshot, SnapshotStore, ValidatorEntry};

fn append_key(row: &mut Vec<u8>, key: &BridgeRequestKey) {
    row.extend(key.word.to_le_bytes());
    row.extend(key.address);
}

#[test]
fn reassigned_signer_preserves_the_previous_key() {
    for power in 1..=10 {
        let mut state = FreshWithdrawalState {
            pending: WithdrawalMutationState {
                aggregate: 1_000_000_000_000_000_000,
                requests: Default::default(),
            },
            tracker: Default::default(),
            finished: FinishedWithdrawals::with_capacity(0),
        };
        let key = BridgeRequestKey {
            word: 0xffee_ddcc_bbaa_9988,
            address: [0x44; 20],
        };
        let request = WithdrawalMutationRequest {
            amount: 1_500_000,
            recipient: [0x88; 20],
        };
        assert_eq!(
            apply_bridge_request_mutation(&mut state.pending, key.clone(), request),
            WithdrawalMutationStop::AfterAggregateStore
        );
        let mut input = [0x71; 88];
        input[32..40].copy_from_slice(&key.word.to_le_bytes());
        input[40..48].copy_from_slice(&1_500_000u64.to_le_bytes());
        input[48..68].fill(0x44);
        input[68..].fill(0x88);
        for (i, signer) in (0u32..).zip([1, 1, 2, 3]) {
            let rows = match i {
                0 => [(1, 4), (2, 4), (3, 4)],
                1 | 2 => [(2, power), (1, 1), (3, 11 - power)],
                _ => [(2, 4), (1, 4), (3, 4)],
            };
            let mut history = SnapshotStore::new(7);
            let entries = rows
                .into_iter()
                .zip(129..)
                .map(|((signer, stake), id)| ValidatorEntry {
                    key: [id; 32],
                    signer: [signer; 20],
                    hot_address: [0; 20],
                    stake,
                })
                .collect();
            history.insert_snapshot(EpochSnapshot { epoch: 7, entries });
            let mut time = [0; 12];
            for (chunk, word) in time.chunks_exact_mut(4).zip([4100 + i, 502 + i, 603 + i]) {
                chunk.copy_from_slice(&word.to_le_bytes());
            }
            let view = ExchangeView {
                perp_dex_withdraw_fees: &[0],
                time,
            };
            let result =
                state.finalize_signed(&input, &view, &[signer; 20], &history, &mut DiscardLedger);
            let mut row = match result {
                Ok(VoteStep::Pending) => vec![0, 0xa2, 1, 0],
                Ok(VoteStep::AlreadyQuorate) => vec![1, 0xa2, 1, 0],
                Ok(VoteStep::Decided { value, .. }) => {
                    let mut r = vec![2, 0xa2, 1, 1];
                    r.extend(value);
                    r
                }
                Err(e) => {
                    let mut r = vec![3];
                    r.extend(e.result_word().to_le_bytes());
                    r
                }
                _ => panic!("unexpected vote"),
            };
            row.push(state.pending.requests.len() as u8);
            for k in state.pending.requests.keys() {
                append_key(&mut row, k);
            }
            row.push(state.tracker.entries.len() as u8);
            for (k, entry) in &state.tracker.entries {
                append_key(&mut row, k);
                for (hash, voters) in &entry.votes {
                    row.extend(hash);
                    row.extend(voters.iter().flatten());
                }
            }
            row.push(state.finished.entries().count() as u8);
            for (k, t) in state.finished.entries() {
                append_key(&mut row, k);
                row.extend(t);
            }
            assert_eq!(
                state.finished.entries().count(),
                usize::from(i == 3 || (power == 8 && i > 0))
            );
            println!("image {:02x?}", row);
        }
    }
}
