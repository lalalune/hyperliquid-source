use bridge::finalized_withdrawal::withdrawal_signer_image;
use bridge::raw_signature_tracker::{RawSignatureTracker, VoteStep};
use bridge::state::lookup_fresh_withdrawal;
use bridge::{
    apply_bridge_request_mutation, BridgeRequestKey, WithdrawalMutationRequest,
    WithdrawalMutationState, WithdrawalMutationStop,
};
use node115_staking::{EpochSnapshot, SnapshotStore, ValidatorEntry};

#[test]
fn duplicate_signer_to_stored_vote() {
    for index in 0..32 {
        let mut chosen = [33; 32];
        chosen[index] = 34;
        let mut history = SnapshotStore::new(7);
        let entries = [([33; 32], 1), (chosen, 1), ([131; 32], 2), ([132; 32], 3)]
            .into_iter()
            .map(|(key, id)| ValidatorEntry {
                key,
                signer: [id; 20],
                hot_address: [0; 20],
                stake: 1,
            })
            .collect();
        history.insert_snapshot(EpochSnapshot { epoch: 7, entries });
        let mut state = WithdrawalMutationState {
            aggregate: 1_000_000_000_000_000_000,
            requests: Default::default(),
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
            apply_bridge_request_mutation(&mut state, key.clone(), request),
            WithdrawalMutationStop::AfterAggregateStore
        );
        let mut input = std::array::from_fn(|i| i as u8);
        input[32..40].copy_from_slice(&key.word.to_le_bytes());
        input[40..48].copy_from_slice(&1_500_000u64.to_le_bytes());
        input[48..68].fill(0x44);
        input[68..].fill(0x88);
        let hit = lookup_fresh_withdrawal(&state, &input, || {
            withdrawal_signer_image(&history, &[1; 20], [0; 112])
        })
        .unwrap();
        let mut image = hit.key.word.to_le_bytes().to_vec();
        image.extend(hit.key.address);
        image.extend(hit.prefix);
        image.extend(hit.tagged_lookup);
        let mut tracker = RawSignatureTracker::default();
        let mut out = [0xa5; 112];
        assert_eq!(
            hit.vote_and_finish(&mut tracker, &history, |_| panic!(), |_| panic!(), &mut out),
            VoteStep::Pending
        );
        for (k, entry) in tracker.entries {
            image.extend(k.word.to_le_bytes());
            image.extend(k.address);
            for (hash, voters) in entry.votes {
                assert_eq!(voters.iter().copied().collect::<Vec<_>>(), vec![chosen]);
                image.extend(hash);
                image.extend(voters.into_iter().flatten());
            }
        }
        assert_eq!(image.len(), 185);
        println!("image {:02x?}", [&out[..3], &image].concat());
    }
}
