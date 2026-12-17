use bridge::finalized_withdrawal::*;
use bridge::raw_signature_tracker::{ValidatorKey, VoteAuthority, VoteStep};
use bridge::state::{FinishedWithdrawals, WithdrawalEntryError, WithdrawalLookupError};
use bridge::{
    apply_bridge_request_mutation, BridgeRequestKey, WithdrawalMutationRequest,
    WithdrawalMutationState, WithdrawalMutationStop,
};
use std::collections::BTreeSet;

struct Two;
impl VoteAuthority for Two {
    fn active_member(&self, voter: &ValidatorKey) -> Option<bool> {
        Some(*voter == [1; 32] || *voter == [2; 32])
    }
    fn has_quorum(&self, voters: &BTreeSet<ValidatorKey>) -> bool {
        voters.len() >= 2
    }
}

#[derive(Default)]
struct Events(Vec<([u8; 20], [u8; 12], [u8; 32], [u8; 32])>);
impl LedgerSink for Events {
    fn record(
        &mut self,
        users: Vec<[u8; 20]>,
        time: &[u8; 12],
        hash: &[u8; 32],
        delta: LedgerDelta,
    ) {
        assert_eq!(users.len(), 1);
        self.0.push((users[0], *time, *hash, delta.image_prefix()));
    }
}

fn voter(id: u8) -> [u8; 112] {
    let mut image = [0x77; 112];
    image[..2].copy_from_slice(&[0xa2, 1]);
    image[2..34].fill(id);
    image
}

fn fixture() -> (FreshWithdrawalState, [u8; 88], BridgeRequestKey) {
    let mut state = FreshWithdrawalState {
        pending: WithdrawalMutationState {
            aggregate: 2_000_001,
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
    let mut input = std::array::from_fn(|i| i as u8);
    input[32..40].copy_from_slice(&[0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff]);
    input[40..48].copy_from_slice(&[0x60, 0xe3, 0x16, 0, 0, 0, 0, 0]);
    input[48..68].fill(0x44);
    input[68..].fill(0x88);
    (state, input, key)
}

#[test]
fn quorum_promotes_then_replay_misses() {
    let (mut state, input, key) = fixture();
    for i in 0..64 {
        state
            .finished
            .put(
                &BridgeRequestKey {
                    word: i,
                    ..key.clone()
                },
                [9; 12],
                &mut [0; 12],
            )
            .unwrap();
    }
    let early = ExchangeView {
        perp_dex_withdraw_fees: &[],
        time: [7; 12],
    };
    let mut sink = Events::default();
    for (id, flip, step) in [
        (3, 0, VoteStep::NotMember),
        (1, 0, VoteStep::Pending),
        (1, 0, VoteStep::Pending),
        (2, 1, VoteStep::Pending),
    ] {
        let mut msg = input;
        msg[31] ^= flip;
        assert_eq!(
            state.finalize(&msg, &early, || voter(id), &Two, &mut sink),
            Ok(step)
        );
        assert!(sink.0.is_empty());
        assert!(!state.finished.is_tree());
        assert!(state.pending.requests.contains_key(&key));
    }
    let view = ExchangeView {
        perp_dex_withdraw_fees: &[250_000, 500_000],
        time: std::array::from_fn(|i| 0x51 + i as u8),
    };
    let hash = std::array::from_fn(|i| i as u8);
    assert_eq!(
        state.finalize(&input, &view, || voter(2), &Two, &mut sink),
        Ok(VoteStep::Decided {
            voters: BTreeSet::from([[1; 32], [2; 32]]),
            value: hash
        })
    );
    assert!(state.tracker.entries.is_empty() && state.pending.requests.is_empty());
    assert_eq!(state.pending.aggregate, 500_001);
    assert!(state.finished.is_tree());
    assert_eq!(state.finished.entries().count(), 65);
    assert_eq!(state.finished.entries().last(), Some(&(key, view.time)));
    assert_eq!(
        state.finalize(&input, &early, || voter(2), &Two, &mut sink),
        Err(WithdrawalLookupError::MissingRequest)
    );
    let expected = [
        0x8000_0000_0000_0000u64,
        0x3ff8_0000_0000_0000,
        0xffee_ddcc_bbaa_9988,
        0x3fd0_0000_0000_0000,
    ]
    .map(u64::to_le_bytes)
    .concat();
    assert_eq!(
        sink.0,
        vec![([0x44; 20], view.time, hash, expected.try_into().unwrap())]
    );
}

#[test]
fn gates_and_post_decision_panic() {
    let (mut state, input, key) = fixture();
    let mut sink = Events::default();
    let view = ExchangeView {
        perp_dex_withdraw_fees: &[],
        time: [6; 12],
    };
    let mut bad = input;
    bad[40..48].copy_from_slice(&0x0ccc_cccc_cccc_ccccu64.to_le_bytes());
    assert_eq!(
        state
            .finalize(&bad, &view, || panic!(), &Two, &mut sink)
            .unwrap_err()
            .result_word(),
        0x154
    );
    let err = [0x93; 112];
    assert_eq!(
        state.finalize(&input, &view, || err, &Two, &mut sink),
        Err(WithdrawalLookupError::Entry(
            WithdrawalEntryError::Forwarded(err)
        ))
    );
    for i in 32..88 {
        let mut bad = input;
        bad[i] ^= 1;
        assert_eq!(
            state
                .finalize(&bad, &view, || voter(1), &Two, &mut sink)
                .unwrap_err()
                .result_word(),
            0x94
        );
    }
    assert!(state.tracker.entries.is_empty());
    assert_eq!(
        state.finalize(&input, &view, || voter(1), &Two, &mut sink),
        Ok(VoteStep::Pending)
    );
    let panic = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        state.finalize(&input, &view, || voter(2), &Two, &mut sink)
    }))
    .unwrap_err();
    assert_eq!(
        panic.downcast_ref::<String>().unwrap(),
        MISSING_PERP_DEX_PANIC
    );
    assert!(state.pending.requests.is_empty() && state.tracker.entries.is_empty());
    assert_eq!(state.finished.entries().next(), Some(&(key, view.time)));
    assert!(sink.0.is_empty());
}
