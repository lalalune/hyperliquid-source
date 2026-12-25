use bridge::finalized_withdrawal::*;
use bridge::raw_signature_tracker::VoteStep;
use bridge::state::FinishedWithdrawals;
use bridge::{
    apply_bridge_request_mutation, BridgeRequestKey, WithdrawalMutationRequest,
    WithdrawalMutationState, WithdrawalMutationStop,
};
use node115_staking::{EpochSnapshot, SnapshotStore, ValidatorEntry};

#[test]
fn competing_hashes_after_signer_swap() {
    for lane in 0..32 {
        let mut state = FreshWithdrawalState {
            pending: WithdrawalMutationState {
                aggregate: 10u64.pow(18),
                requests: Default::default(),
            },
            tracker: Default::default(),
            finished: FinishedWithdrawals::with_capacity(0),
        };
        let key = BridgeRequestKey {
            word: 7,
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
        for (i, (signer, alternate)) in [
            (1, false),
            (2, true),
            (1, true),
            (1, false),
            (3, true),
            (3, false),
        ]
        .into_iter()
        .enumerate()
        {
            let mut history = SnapshotStore::new(7);
            let signers = if i < 2 { [1, 2, 3] } else { [2, 1, 3] };
            let entries = signers
                .into_iter()
                .zip(129..)
                .map(|(s, id)| ValidatorEntry {
                    key: [id; 32],
                    signer: [s; 20],
                    hot_address: [0; 20],
                    stake: 4,
                })
                .collect();
            history.insert_snapshot(EpochSnapshot { epoch: 7, entries });
            let mut input = [0; 88];
            for (j, x) in input[..32].iter_mut().enumerate() {
                *x = j as u8;
            }
            if alternate ^ (lane % 2 == 1) {
                input[lane] ^= 0x80;
            }
            input[32..40].copy_from_slice(&key.word.to_le_bytes());
            input[40..48].copy_from_slice(&1_500_000u64.to_le_bytes());
            input[48..68].fill(0x44);
            input[68..].fill(0x88);
            let view = ExchangeView {
                perp_dex_withdraw_fees: &[0],
                time: [10 + i as u8; 12],
            };
            let mut row = match state.finalize_signed(
                &input,
                &view,
                &[signer; 20],
                &history,
                &mut DiscardLedger,
            ) {
                Ok(VoteStep::Pending) => vec![0xa2, 1, 0],
                Ok(VoteStep::Decided { value, .. }) => {
                    let mut r = vec![0xa2, 1, 1];
                    r.extend(value);
                    r
                }
                Err(e) => e.result_word().to_le_bytes().to_vec(),
                other => panic!("{other:?}"),
            };
            row.push(state.pending.requests.len() as u8);
            row.push(state.tracker.entries.len() as u8);
            if let Some(entry) = state.tracker.entries.get(&key) {
                row.push(entry.votes.len() as u8);
                for (hash, voters) in &entry.votes {
                    row.extend(hash);
                    row.push(voters.len() as u8);
                    row.extend(voters.iter().flatten());
                }
            }
            row.push(state.finished.entries().count() as u8);
            for (_, time) in state.finished.entries() {
                row.extend(time);
            }
            assert_eq!(state.finished.entries().count(), usize::from(i >= 5));
            println!("image {:02x?}", row);
        }
    }
}
