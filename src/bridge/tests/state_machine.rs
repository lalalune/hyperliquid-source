use std::collections::BTreeSet;

use bridge::{
    has_bridge_quorum, has_bridge_quorum_for_voters, Bridge2State, BridgeMachineError,
    BridgeRequestKey, BridgeTime, BridgeVoteOutcome, DepositElectorate, DepositOutcome,
    DepositVotePayload, DepositVoter, EthEventId, EthEventKey,
    Node115BridgeEvent, ValidatorSetSnapshot, ValidatorStake, BRIDGE2_AMOUNT_EXCLUSIVE_MAX,
    BRIDGE2_ERR_AMOUNT_OUT_OF_RANGE, BRIDGE2_ERR_MISSING_OR_FINALIZED_WITHDRAWAL,
    BRIDGE2_ERR_RECOVERY_FAILED, BRIDGE2_ERR_SIGNER_MISMATCH, BRIDGE2_ERR_VALIDATOR_SET_MISMATCH,
    BRIDGE2_FIELD_OFFSETS, BRIDGE2_OK_DISCRIMINANT, BRIDGE2_WITHDRAWAL_BALANCE_BUG_MSG,
    BRIDGE2_MAINNET_ADDRESS,
};
use global_constants::ChainName;

fn sample_valset(epoch: u64) -> ValidatorSetSnapshot {
    ValidatorSetSnapshot {
        epoch,
        validators: vec![
            ValidatorStake {
                key: [0x11; 32],
                hot_address: [0x11; 20],
                cold_address: [0xa1; 20],
                power: 100,
            },
            ValidatorStake {
                key: [0x22; 32],
                hot_address: [0x22; 20],
                cold_address: [0xa2; 20],
                power: 100,
            },
            ValidatorStake {
                key: [0x33; 32],
                hot_address: [0x33; 20],
                cold_address: [0xa3; 20],
                power: 100,
            },
        ],
    }
}

fn deposit_event(block_number: u64, log_index: u64) -> EthEventId {
    EthEventId {
        block_number,
        t: 1_700_000_000 + block_number,
        event_type: Node115BridgeEvent::Deposit,
        log_index,
        tx_hash: [block_number as u8; 32],
    }
}

fn vote_deposit(
    state: &mut Bridge2State,
    hot: u8,
    event: &EthEventId,
    payload: &DepositVotePayload,
    now: BridgeTime,
) -> Result<DepositOutcome, BridgeMachineError> {
    let (validators, members) = (sample_valset(1), BTreeSet::new());
    let electorate = DepositElectorate { validators: &validators, members: &members };
    state.vote_eth_deposit(DepositVoter::Validator([hot; 20]), event, payload, now, electorate)
}

#[test]
fn quorum_strict_two_thirds_and_u128_overflow_boundaries() {
    // 0x422e243..0x422e261: 2u128 * total < 3u128 * voted (strictly greater than 2/3)
    assert!(!has_bridge_quorum(0, 0));
    assert!(!has_bridge_quorum(0, 300));
    assert!(!has_bridge_quorum(199, 300));
    // Exact 2/3 tie: 2 * 300 == 600 == 3 * 200 -> NOT strictly less -> false
    assert!(!has_bridge_quorum(200, 300));
    // Strictly above 2/3: 2 * 300 = 600 < 603 = 3 * 201 -> true
    assert!(has_bridge_quorum(201, 300));
    assert!(has_bridge_quorum(1, 1));
    assert!(!has_bridge_quorum(1, 2));
    assert!(has_bridge_quorum(2, 2));

    // Large u64 values where u64*2 or u64*3 would overflow without u128 arithmetic
    let big_total = u64::MAX - 1; // divisible by 3? u64::MAX = 18446744073709551615 (divisible by 3!)
    let exact_two_thirds = (u64::MAX / 3) * 2;
    assert!(!has_bridge_quorum(exact_two_thirds, u64::MAX));
    assert!(has_bridge_quorum(exact_two_thirds + 1, u64::MAX));
    assert!(has_bridge_quorum(big_total, big_total));

    // Checked u64 stake summation overflow returns false (0x422e167 / 0x422e224 jb -> false)
    let overflow_valset = ValidatorSetSnapshot {
        epoch: 1,
        validators: vec![
            ValidatorStake {
                key: [0x01; 32],
                hot_address: [0x01; 20],
                cold_address: [0x11; 20],
                power: u64::MAX,
            },
            ValidatorStake {
                key: [0x02; 32],
                hot_address: [0x02; 20],
                cold_address: [0x22; 20],
                power: 1,
            },
        ],
    };
    let voters: BTreeSet<[u8; 32]> = [[0x01; 32], [0x02; 32]].into_iter().collect();
    assert!(!has_bridge_quorum_for_voters(&voters, &overflow_valset));
}

#[test]
fn bridge2_field_offsets_match_node115_serializer_layout() {
    assert_eq!(BRIDGE2_FIELD_OFFSETS.len(), 15);
    assert_eq!(BRIDGE2_FIELD_OFFSETS[0], ("r", 0x00));
    assert_eq!(BRIDGE2_FIELD_OFFSETS[1], ("eth_id_to_deposit_votes", 0x18));
    assert_eq!(BRIDGE2_FIELD_OFFSETS[2], ("withdrawal_signatures", 0x80));
    assert_eq!(
        BRIDGE2_FIELD_OFFSETS[3],
        ("withdrawal_finalized_votes", 0xb8)
    );
    assert_eq!(BRIDGE2_FIELD_OFFSETS[4], ("validator_set_signatures", 0xf0));
    assert_eq!(
        BRIDGE2_FIELD_OFFSETS[5],
        ("validator_set_finalized_votes", 0x128)
    );
    assert_eq!(BRIDGE2_FIELD_OFFSETS[6], ("finished_deposits_data", 0x160));
    assert_eq!(BRIDGE2_FIELD_OFFSETS[11], ("bal", 0x1c8));
    assert_eq!(
        BRIDGE2_FIELD_OFFSETS[12],
        ("last_pruned_deposit_block_number", 0x1d0)
    );
    assert_eq!(BRIDGE2_FIELD_OFFSETS[14], ("oaw", 0x1e4));
    assert_eq!(BRIDGE2_FIELD_OFFSETS[9], ("dvp", 0x60));
}

/// deposit_votes_emulated.rs compares every rule with the target code.
#[test]
fn a_finished_deposit_is_credited_once() {
    let mut state = Bridge2State::new(ChainName::Mainnet, BRIDGE2_MAINNET_ADDRESS);
    let event = deposit_event(100, 0);
    let payload = DepositVotePayload { user: [0x42; 20], usd: 5_000_000 };
    let mut vote = |hot| vote_deposit(&mut state, hot, &event, &payload, BridgeTime::new(1000, 10, 0));
    assert_eq!(vote(0x99), Err(BridgeMachineError::UnknownValidator([0x99; 20])));
    // 0x22 brings the stake to exactly two thirds, which is not enough.
    for hot in [0x11, 0x11, 0x22] {
        assert_eq!(vote(hot), Ok(DepositOutcome::Recorded));
    }
    assert_eq!(vote(0x33), Ok(DepositOutcome::Finished { credited: true }));
    assert_eq!(vote(0x11), Ok(DepositOutcome::Recorded));
    assert_eq!(state.bal, 5_000_000);
    assert_eq!(state.finished_deposits_data.len(), 1);
}

#[test]
fn withdrawal_request_signing_adversarial_errors_and_finalization() {
    let valset = sample_valset(1);
    let mut state = Bridge2State::new(ChainName::Mainnet, BRIDGE2_MAINNET_ADDRESS);
    state.bal = 10_000;

    let user = [0x55; 20];
    let dest = [0x66; 20];
    let nonce = 77u64;

    // Underflow -> "bridge2 withdrawal balance bug", balance unchanged. 0x44d83f0 has no
    // other limit on the amount.
    for usd in [10_001, BRIDGE2_AMOUNT_EXCLUSIVE_MAX] {
        let err_under = state.request_withdrawal(user, dest, usd, nonce).unwrap_err();
        assert_eq!(err_under.panic_message(), Some(BRIDGE2_WITHDRAWAL_BALANCE_BUG_MSG));
        assert_eq!(state.bal, 10_000);
    }

    // Valid withdrawal request debits bal
    let payload = state.request_withdrawal(user, dest, 2_500, nonce).unwrap();
    assert_eq!(state.bal, 7_500);

    // Duplicate (user, nonce) rejected without double-debiting
    let duplicate = state.request_withdrawal(user, dest, 100, nonce).unwrap_err();
    assert!(matches!(duplicate, BridgeMachineError::DuplicateWithdrawal(_)));
    assert_eq!(duplicate.discriminant(), Some(0x9e));
    assert_eq!(state.bal, 7_500);

    // sign_withdrawal adversarial errors:
    // 1. Out-of-range amount -> 0x154
    let err_sig_cap = state
        .sign_withdrawal(
            [0x11; 20],
            user,
            dest,
            BRIDGE2_AMOUNT_EXCLUSIVE_MAX,
            nonce,
            [0xaa; 65],
            &valset,
            |_, _| Some([0x11; 20]),
        )
        .unwrap_err();
    assert_eq!(err_sig_cap.discriminant(), Some(BRIDGE2_ERR_AMOUNT_OUT_OF_RANGE));

    // 2. ECDSA recovery failure -> 0x7e
    let err_rec = state
        .sign_withdrawal(
            [0x11; 20],
            user,
            dest,
            2_500,
            nonce,
            [0xaa; 65],
            &valset,
            |_, _| None,
        )
        .unwrap_err();
    assert_eq!(err_rec.discriminant(), Some(BRIDGE2_ERR_RECOVERY_FAILED));

    // 3. Recovered signer != validator_hot -> 0x12e
    let err_mismatch = state
        .sign_withdrawal(
            [0x11; 20],
            user,
            dest,
            2_500,
            nonce,
            [0xaa; 65],
            &valset,
            |_, _| Some([0x22; 20]),
        )
        .unwrap_err();
    assert_eq!(err_mismatch.discriminant(), Some(BRIDGE2_ERR_SIGNER_MISMATCH));

    // 4. Missing or mismatched destination/amount -> 0x94
    let err_missing = state
        .sign_withdrawal(
            [0x11; 20],
            user,
            [0x77; 20], // wrong destination
            2_500,
            nonce,
            [0xaa; 65],
            &valset,
            |_, _| Some([0x11; 20]),
        )
        .unwrap_err();
    assert_eq!(
        err_missing.discriminant(),
        Some(BRIDGE2_ERR_MISSING_OR_FINALIZED_WITHDRAWAL)
    );

    // 5. Valid signatures reach quorum only strictly above 2/3
    for (idx, hot) in [[0x11; 20], [0x22; 20], [0x33; 20]].into_iter().enumerate() {
        let out = state
            .sign_withdrawal(hot, user, dest, 2_500, nonce, [idx as u8; 65], &valset, |p, _| {
                assert_eq!(p, &payload);
                Some(hot)
            })
            .unwrap();
        if idx < 2 {
            assert_eq!(
                out,
                BridgeVoteOutcome::Pending {
                    votes: idx + 1,
                    ok_discriminant: BRIDGE2_OK_DISCRIMINANT,
                }
            );
        } else {
            assert_eq!(
                out,
                BridgeVoteOutcome::QuorumReached {
                    votes: 3,
                    ok_discriminant: BRIDGE2_OK_DISCRIMINANT,
                }
            );
        }
    }

    // Finalization voting moves pending withdrawal to finished_withdrawal_to_time
    let key = BridgeRequestKey {
        address: user,
        word: nonce,
    };
    let fin_time = BridgeTime::new(2000, 5, 500);
    let action = bridge::finalize_vote::FinalizationAction {
        hash: [7; 32],
        nonce,
        amount: 2_500,
        user,
        destination: dest,
    };
    assert!(matches!(
        state.vote_withdrawal_finalized([0x11; 20], &action, fin_time, &valset),
        Ok(BridgeVoteOutcome::Pending { votes: 1, .. })
    ));
    assert!(matches!(
        state.vote_withdrawal_finalized([0x22; 20], &action, fin_time, &valset),
        Ok(BridgeVoteOutcome::Pending { votes: 2, .. })
    ));
    assert!(matches!(
        state.vote_withdrawal_finalized([0x33; 20], &action, fin_time, &valset),
        Ok(BridgeVoteOutcome::QuorumReached { votes: 3, .. })
    ));
    assert!(!state.pending_withdrawals.contains_key(&key));
    assert_eq!(state.finished_withdrawal_to_time.get(&key), Some(&fin_time));

    // Late signature on already-finalized withdrawal returns 0x94
    let err_late = state
        .sign_withdrawal(
            [0x11; 20],
            user,
            dest,
            2_500,
            nonce,
            [0xaa; 65],
            &valset,
            |_, _| Some([0x11; 20]),
        )
        .unwrap_err();
    assert_eq!(
        err_late.discriminant(),
        Some(BRIDGE2_ERR_MISSING_OR_FINALIZED_WITHDRAWAL)
    );
}

#[test]
fn validator_set_signing_finalization_and_pruning_match_node115() {
    let valset_e0 = sample_valset(0);
    let valset_e1 = sample_valset(1);
    let mut wrong_e1 = sample_valset(1);
    wrong_e1.validators[0].power = 999;
    let update_e0 = valset_e0.update().unwrap();
    let update_e1 = valset_e1.update().unwrap();
    let wrong_update_e1 = wrong_e1.update().unwrap();

    let mut state = Bridge2State::new(ChainName::Mainnet, BRIDGE2_MAINNET_ADDRESS);
    state.open_signature_round(0).unwrap();

    // Mismatched expected validator set -> 0x37
    let err_sign_mm = state
        .sign_validator_set_update(
            [0x11; 20],
            &wrong_update_e1,
            [1u8; 65],
            &valset_e0,
            Some(&update_e1),
            |_, _| Some([0x11; 20]),
        )
        .unwrap_err();
    assert_eq!(err_sign_mm.discriminant(), Some(BRIDGE2_ERR_VALIDATOR_SET_MISMATCH));

    // Sign epoch 1 across 3 validators
    for hot in [[0x11; 20], [0x22; 20], [0x33; 20]] {
        assert!(state
            .sign_validator_set_update(hot, &update_e1, [2u8; 65], &valset_e0, Some(&update_e1), |_, _| Some(hot))
            .is_ok());
    }
    assert_eq!(state.validator_set_signatures.get(&1).map(|r| r.signatures.len()), Some(3));
    assert_eq!(state.validator_set_signatures.get(&1).map(|r| r.decided), Some(true));

    // Stale/current epoch 0 finalization vote -> NoOp Ok 0x1a2 (0x44d807c)
    assert_eq!(
        state.vote_validator_set_finalized([0x11; 20], &update_e0, &valset_e0, Some(&update_e0)),
        Ok(BridgeVoteOutcome::NoOp {
            ok_discriminant: BRIDGE2_OK_DISCRIMINANT,
        })
    );

    // Mismatched finalization payload -> 0x37 (0x44d8067)
    let err_fin_mm = state
        .vote_validator_set_finalized([0x11; 20], &wrong_update_e1, &valset_e0, Some(&update_e1))
        .unwrap_err();
    assert_eq!(err_fin_mm.discriminant(), Some(BRIDGE2_ERR_VALIDATOR_SET_MISMATCH));

    // Finalize epoch 1 -> prunes validator_set_signatures below 1, retains round 1 (0x368a570)
    for hot in [[0x11; 20], [0x22; 20]] {
        assert!(matches!(
            state.vote_validator_set_finalized(hot, &update_e1, &valset_e0, Some(&update_e1)),
            Ok(BridgeVoteOutcome::Pending { .. })
        ));
    }
    assert!(matches!(
        state.vote_validator_set_finalized([0x33; 20], &update_e1, &valset_e0, Some(&update_e1)),
        Ok(BridgeVoteOutcome::QuorumReached { votes: 3, .. })
    ));
    assert!(!state.validator_set_signatures.contains_key(&0));
    assert!(state.validator_set_signatures.contains_key(&1));

    // Pruning test matching 0x44d7860..0x44d7b10 (exact 3-word BridgeTime <= cutoff)
    let t_old = BridgeTime::new(-10, 50, 100);
    let t_eq = BridgeTime::new(100, 20, 300);
    let t_new = BridgeTime::new(100, 20, 301);
    let p = DepositVotePayload {
        user: [0x44; 20],
        usd: 100,
    };
    for (blk, tm) in [(50, t_old), (120, t_eq), (150, t_new)] {
        let ev = deposit_event(blk, 0);
        for hot in [0x11, 0x22, 0x33] {
            vote_deposit(&mut state, hot, &ev, &p, tm).unwrap();
        }
    }
    let w_old = BridgeRequestKey {
        address: [0x70; 20],
        word: 1,
    };
    let w_new = BridgeRequestKey {
        address: [0x70; 20],
        word: 2,
    };
    state.finished_withdrawal_to_time.insert(w_old.clone(), t_eq);
    state.finished_withdrawal_to_time.insert(w_new.clone(), t_new);

    let (pruned_dep, pruned_wd) = state.prune(t_eq);
    assert_eq!(pruned_dep, 2); // blocks 50 and 120 pruned
    assert_eq!(pruned_wd, 1); // w_old (== cutoff) pruned, w_new (> cutoff) retained
    assert_eq!(state.last_pruned_deposit_block_number, 120);
    assert_eq!(state.finished_deposits_data.len(), 1);
    assert_eq!(state.finished_deposits_data.keys().next().map(|e: &EthEventKey| e.block_number), Some(150));
    assert!(!state.finished_withdrawal_to_time.contains_key(&w_old));
    assert!(state.finished_withdrawal_to_time.contains_key(&w_new));

    // Subsequent deposit vote at or below last_pruned_deposit_block_number (120) is rejected
    assert_eq!(
        vote_deposit(&mut state, 0x11, &deposit_event(120, 9), &p, t_new),
        Err(BridgeMachineError::PrunedDepositBlock {
            block_number: 120,
            last_pruned: 120,
        })
    );
}

#[test]
fn validator_epoch_crossing_after_reweight() {
    // One vote for epoch 2 survives activation of epoch 1. At 400/600
    // it still needs another voter. At 401/601 it already has quorum.
    for power in [400, 401] {
        let mut state = Bridge2State::new(ChainName::Mainnet, BRIDGE2_MAINNET_ADDRESS);
        let initial = sample_valset(0);
        let mut next = sample_valset(1);
        next.validators[0].power = power;
        let target = sample_valset(2);
        let next_u = next.update().unwrap();
        let target_u = target.update().unwrap();
        state.open_signature_round(1).unwrap();
        state.open_signature_round(2).unwrap();
        state
            .vote_validator_set_finalized([0x11; 20], &target_u, &initial, Some(&target_u))
            .unwrap();
        for hot in [0x11, 0x22, 0x33] {
            state
                .vote_validator_set_finalized([hot; 20], &next_u, &initial, Some(&next_u))
                .unwrap();
        }
        let before = state.clone();
        assert_eq!(
            state.vote_validator_set_finalized([0x11; 20], &target_u, &next, Some(&target_u)),
            Ok(BridgeVoteOutcome::Pending {
                votes: 1,
                ok_discriminant: 0x1a2,
            })
        );
        assert_eq!(state, before);

        let result = state
            .vote_validator_set_finalized([0x22; 20], &target_u, &next, Some(&target_u))
            .unwrap();
        if power == 400 {
            assert_eq!(
                result,
                BridgeVoteOutcome::QuorumReached {
                    votes: 2,
                    ok_discriminant: 0x1a2,
                }
            );
            assert!(!state.validator_set_signatures.contains_key(&1));
            assert!(state.validator_set_signatures.contains_key(&2));
        } else {
            assert_eq!(
                result,
                BridgeVoteOutcome::Pending {
                    votes: 2,
                    ok_discriminant: 0x1a2,
                }
            );
            let mut expected = before;
            expected
                .validator_set_finalized_votes
                .get_mut(&2)
                .unwrap()
                .voters
                .insert([0x22; 32]);
            assert_eq!(state, expected);
        }
    }
}
