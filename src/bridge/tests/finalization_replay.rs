use bridge::finalize_vote::FinalizationAction;
use bridge::{
    Bridge2State, BridgeRequestKey, BridgeTime, BridgeVoteOutcome, ValidatorSetSnapshot,
    ValidatorStake, BRIDGE2_MAINNET_ADDRESS,
};
use global_constants::ChainName;

const ACTION: FinalizationAction =
    FinalizationAction { hash: [7; 32], nonce: 42, amount: 12, user: [9; 20], destination: [8; 20] };

fn pending() -> (Bridge2State, BridgeRequestKey, ValidatorSetSnapshot) {
    let mut state = Bridge2State::new(ChainName::Mainnet, BRIDGE2_MAINNET_ADDRESS);
    state.bal = 20;
    let key = BridgeRequestKey {
        address: [9; 20],
        word: 42,
    };
    state
        .request_withdrawal(key.address, [8; 20], 12, key.word)
        .unwrap();
    let validators = (1..=3)
        .map(|id| ValidatorStake {
            key: [id; 32],
            hot_address: [id; 20],
            cold_address: [id + 4; 20],
            power: 1,
        })
        .collect();
    (
        state,
        key,
        ValidatorSetSnapshot {
            epoch: 3,
            validators,
        },
    )
}

#[test]
fn membership_change_cannot_itself_finalize() {
    let (mut state, key, mut snapshot) = pending();
    let now = BridgeTime::new(3, 4, 5);
    state
        .vote_withdrawal_finalized([1; 20], &ACTION, now, &snapshot)
        .unwrap();
    snapshot.epoch += 1;
    snapshot.validators[0].power = 5; // 5/7 before insertion
    for _ in 0..2 {
        let result = state
            .vote_withdrawal_finalized([2; 20], &ACTION, now, &snapshot)
            .unwrap();
        assert_eq!(
            result,
            BridgeVoteOutcome::Pending {
                votes: 2,
                ok_discriminant: 0x1a2
            }
        );
        assert!(state.pending_withdrawals.contains_key(&key));
        assert!(state.withdrawal_finalized_votes[&key][&ACTION.hash].contains(&[2; 32]));
        assert!(state.finished_withdrawal_to_time.is_empty());
    }
    snapshot.epoch += 1;
    snapshot.validators[0].power = 1; // 2/3 before insertion
    assert_eq!(
        state
            .vote_withdrawal_finalized([3; 20], &ACTION, now, &snapshot)
            .unwrap(),
        BridgeVoteOutcome::QuorumReached {
            votes: 3,
            ok_discriminant: 0x1a2
        }
    );
    assert_eq!(state.finished_withdrawal_to_time[&key], now);
}

#[test]
fn absent_after_removal_returns_lookup_error() {
    let (mut state, key, snapshot) = pending();
    let now = BridgeTime::new(3, 4, 5);
    for id in 1..=3 {
        state
            .vote_withdrawal_finalized([id; 20], &ACTION, now, &snapshot)
            .unwrap();
    }
    assert!(state.pending_withdrawals.is_empty());
    assert!(state.withdrawal_signatures.is_empty());
    assert!(state.withdrawal_finalized_votes.is_empty());
    assert_eq!(state.finished_withdrawal_to_time[&key], now);
    let before = state.clone();
    let error = state
        .vote_withdrawal_finalized([1; 20], &ACTION, BridgeTime::new(6, 7, 8), &snapshot)
        .unwrap_err();
    assert_eq!(error.discriminant(), Some(0x94));
    assert_eq!(state, before);
}
