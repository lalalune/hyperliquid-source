use bridge::finalized_withdrawal::{
    DiscardLedger, ExchangeView, FreshWithdrawalState, AMOUNT_LIMIT,
};
use bridge::raw_signature_tracker::VoteStep;
use bridge::state::{FinishedWithdrawals, WithdrawalEntryError, WithdrawalLookupError};
use bridge::{
    apply_bridge_request_mutation, BridgeRequestKey, WithdrawalMutationRequest,
    WithdrawalMutationState, WithdrawalMutationStop,
};
use node115_staking::{EpochSnapshot, SnapshotStore, ValidatorEntry};

const EPOCH: u64 = 0x1_0000_0007;
const VIEW: ExchangeView = ExchangeView {
    perp_dex_withdraw_fees: &[1],
    time: [8; 12],
};

fn history(weights: [u64; 3]) -> SnapshotStore {
    let mut store = SnapshotStore::new(EPOCH);
    store.insert_snapshot(EpochSnapshot {
        epoch: EPOCH,
        entries: [(3, 1), (2, 2), (1, 1)]
            .into_iter()
            .map(|(key, addr)| ValidatorEntry {
                key: [key; 32],
                signer: [addr; 20],
                hot_address: [4; 20],
                stake: weights[key as usize - 1],
            })
            .collect(),
    });
    store
}

fn fresh() -> (FreshWithdrawalState, [u8; 88]) {
    let mut state = FreshWithdrawalState {
        pending: WithdrawalMutationState {
            aggregate: 91,
            requests: Default::default(),
        },
        tracker: Default::default(),
        finished: FinishedWithdrawals::with_capacity(0),
    };
    let key = BridgeRequestKey {
        word: 55,
        address: [5; 20],
    };
    assert_eq!(
        apply_bridge_request_mutation(
            &mut state.pending,
            key,
            WithdrawalMutationRequest {
                amount: 90,
                recipient: [6; 20]
            }
        ),
        WithdrawalMutationStop::AfterAggregateStore
    );
    let mut msg = [9; 88];
    msg[32..40].copy_from_slice(&55u64.to_le_bytes());
    msg[40..48].copy_from_slice(&90u64.to_le_bytes());
    msg[48..68].fill(5);
    msg[68..].fill(6);
    (state, msg)
}

#[test]
fn errors_precede_request_miss() {
    let (mut state, mut msg) = fresh();
    msg[67] ^= 1;
    let mut store = history([0, 1, 2]);
    let mut call = |msg: &[u8; 88], store: &SnapshotStore, signer: &[u8; 20]| {
        state
            .finalize_signed(msg, &VIEW, signer, store, &mut DiscardLedger)
            .unwrap_err()
    };
    assert_eq!(call(&msg, &store, &[1; 20]).result_word(), 0x94);
    for i in 0..20 {
        let mut wrong = [1; 20];
        wrong[i] ^= 1;
        assert_eq!(call(&msg, &store, &wrong).result_word(), 0x2b);
    }
    assert_eq!(call(&msg, &store, &[4; 20]).result_word(), 0x2b);
    store.active_epoch = 7;
    let err = call(&msg, &store, &[1; 20]);
    assert_eq!(err.result_word(), 0x9b);
    let WithdrawalLookupError::Entry(WithdrawalEntryError::Forwarded(image)) = err else {
        panic!()
    };
    assert_eq!(&image[8..16], &[0; 8]);
    msg[40..48].copy_from_slice(&AMOUNT_LIMIT.to_le_bytes());
    assert_eq!(call(&msg, &store, &[1; 20]).result_word(), 0x154);
    assert_eq!(state.pending.requests.len(), 1);
    assert!(state.tracker.entries.is_empty());
    assert_eq!(state.finished.entries().count(), 0);
}

#[test]
fn last_key_wins_and_exact_two_thirds_stays_pending() {
    let (mut state, msg) = fresh();
    let store = history([0, 1, 2]);
    for _ in 0..2 {
        assert_eq!(
            state.finalize_signed(&msg, &VIEW, &[1; 20], &store, &mut DiscardLedger),
            Ok(VoteStep::Pending)
        );
    }
    assert_eq!(
        state.finalize_signed(&msg, &VIEW, &[2; 20], &store, &mut DiscardLedger),
        Ok(VoteStep::Decided {
            voters: [[2; 32], [3; 32]].into(),
            value: [9; 32]
        })
    );
    assert!(state.tracker.entries.is_empty() && state.pending.requests.is_empty());
    assert_eq!(state.finished.entries().next().unwrap().1, VIEW.time);
}

#[test]
fn reweight_before_insert_and_overflow() {
    let (mut state, msg) = fresh();
    for (weights, signer, step) in [
        ([0, 1, 2], 1, VoteStep::Pending),
        ([0, 1, 3], 2, VoteStep::AlreadyQuorate),
        ([0, 1, u64::MAX], 1, VoteStep::Pending),
    ] {
        assert_eq!(
            state.finalize_signed(
                &msg,
                &VIEW,
                &[signer; 20],
                &history(weights),
                &mut DiscardLedger
            ),
            Ok(step)
        );
    }
    assert_eq!(state.pending.requests.len(), 1);
    assert_eq!(state.finished.entries().count(), 0);
}
