use std::collections::BTreeSet;

use bridge::{
    has_bridge_quorum, has_bridge_quorum_for_voters, Bridge2State, BridgeMachineError,
    BridgeRequestKey, BridgeTime, BridgeVoteOutcome, DepositVotePayload, EthEventId,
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
                hot_address: [0x11; 20],
                cold_address: [0xa1; 20],
                power: 100,
            },
            ValidatorStake {
                hot_address: [0x22; 20],
                cold_address: [0xa2; 20],
                power: 100,
            },
            ValidatorStake {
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
                hot_address: [0x01; 20],
                cold_address: [0x11; 20],
                power: u64::MAX,
            },
            ValidatorStake {
                hot_address: [0x02; 20],
                cold_address: [0x22; 20],
                power: 1,
            },
        ],
    };
    let voters: BTreeSet<[u8; 20]> = [[0x01; 20], [0x02; 20]].into_iter().collect();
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
}

#[test]
fn deposit_voting_quorum_dedup_overflow_and_replay_protection() {
    let valset = sample_valset(1);
    let mut state = Bridge2State::new(ChainName::Mainnet, BRIDGE2_MAINNET_ADDRESS);
    let ev = deposit_event(100, 0);
    let payload = DepositVotePayload {
        user: [0x42; 20],
        usd: 5_000_000,
    };
    let t1 = BridgeTime::new(1000, 10, 0);

    // Unknown validator rejected without modifying state
    assert_eq!(
        state.vote_eth_deposit([0x99; 20], ev.clone(), payload.clone(), t1, &valset),
        Err(BridgeMachineError::UnknownValidator([0x99; 20]))
    );
    assert_eq!(state.bal, 0);

    // Vote 1 (100/300) -> pending
    assert_eq!(
        state.vote_eth_deposit([0x11; 20], ev.clone(), payload.clone(), t1, &valset),
        Ok(BridgeVoteOutcome::Pending {
            votes: 1,
            ok_discriminant: BRIDGE2_OK_DISCRIMINANT,
        })
    );
    // Duplicate vote from same validator does not advance quorum
    assert_eq!(
        state.vote_eth_deposit([0x11; 20], ev.clone(), payload.clone(), t1, &valset),
        Ok(BridgeVoteOutcome::Pending {
            votes: 1,
            ok_discriminant: BRIDGE2_OK_DISCRIMINANT,
        })
    );
    // Vote 2 (200/300 = exact 2/3 tie) -> STILL pending!
    assert_eq!(
        state.vote_eth_deposit([0x22; 20], ev.clone(), payload.clone(), t1, &valset),
        Ok(BridgeVoteOutcome::Pending {
            votes: 2,
            ok_discriminant: BRIDGE2_OK_DISCRIMINANT,
        })
    );
    assert_eq!(state.bal, 0);

    // Vote 3 (300/300 > 2/3) -> QuorumReached, credits bal, moves to finished_deposits_data
    assert_eq!(
        state.vote_eth_deposit([0x33; 20], ev.clone(), payload.clone(), t1, &valset),
        Ok(BridgeVoteOutcome::QuorumReached {
            votes: 3,
            ok_discriminant: BRIDGE2_OK_DISCRIMINANT,
        })
    );
    assert_eq!(state.bal, 5_000_000);
    assert_eq!(state.finished_deposits_data.len(), 1);
    assert!(state.eth_id_to_deposit_votes.is_empty());

    // Replay of already-finalized deposit rejected
    assert_eq!(
        state.vote_eth_deposit([0x11; 20], ev, payload, t1, &valset),
        Err(BridgeMachineError::AlreadyFinalizedDeposit(deposit_event(
            100, 0
        )))
    );

    // Balance overflow is atomic (does not credit bal or finalize deposit)
    state.bal = u64::MAX - 10;
    let ev2 = deposit_event(101, 1);
    let huge = DepositVotePayload {
        user: [0x42; 20],
        usd: 11,
    };
    assert!(state
        .vote_eth_deposit([0x11; 20], ev2.clone(), huge.clone(), t1, &valset)
        .is_ok());
    assert!(state
        .vote_eth_deposit([0x22; 20], ev2.clone(), huge.clone(), t1, &valset)
        .is_ok());
    assert_eq!(
        state.vote_eth_deposit([0x33; 20], ev2.clone(), huge, t1, &valset),
        Err(BridgeMachineError::BalanceOverflow {
            balance: u64::MAX - 10,
            amount: 11,
        })
    );
    assert_eq!(state.bal, u64::MAX - 10);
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

    // Boundary check at 0x0ccc_cccc_cccc_cccc -> 0x154
    let err_cap = state
        .request_withdrawal(user, dest, BRIDGE2_AMOUNT_EXCLUSIVE_MAX, nonce)
        .unwrap_err();
    assert_eq!(err_cap.discriminant(), Some(BRIDGE2_ERR_AMOUNT_OUT_OF_RANGE));
    assert_eq!(state.bal, 10_000);

    // Underflow -> "bridge2 withdrawal balance bug", balance unchanged
    let err_under = state.request_withdrawal(user, dest, 10_001, nonce).unwrap_err();
    assert_eq!(err_under.panic_message(), Some(BRIDGE2_WITHDRAWAL_BALANCE_BUG_MSG));
    assert_eq!(state.bal, 10_000);

    // Valid withdrawal request debits bal
    let payload = state.request_withdrawal(user, dest, 2_500, nonce).unwrap();
    assert_eq!(state.bal, 7_500);

    // Duplicate (user, nonce) rejected without double-debiting
    assert!(matches!(
        state.request_withdrawal(user, dest, 100, nonce),
        Err(BridgeMachineError::DuplicateWithdrawal(_))
    ));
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
    assert!(matches!(
        state.vote_withdrawal_finalized([0x11; 20], key.clone(), fin_time, &valset),
        Ok(BridgeVoteOutcome::Pending { votes: 1, .. })
    ));
    assert!(matches!(
        state.vote_withdrawal_finalized([0x22; 20], key.clone(), fin_time, &valset),
        Ok(BridgeVoteOutcome::Pending { votes: 2, .. })
    ));
    assert!(matches!(
        state.vote_withdrawal_finalized([0x33; 20], key.clone(), fin_time, &valset),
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

    let mut state = Bridge2State::new(ChainName::Mainnet, BRIDGE2_MAINNET_ADDRESS);
    assert_eq!(state.current_validator_epoch, 0);

    // Mismatched expected validator set -> 0x37
    let err_sign_mm = state
        .sign_validator_set_update(
            [0x11; 20],
            &wrong_e1,
            &valset_e1,
            [1u8; 65],
            &valset_e0,
            |_, _| Some([0x11; 20]),
        )
        .unwrap_err();
    assert_eq!(err_sign_mm.discriminant(), Some(BRIDGE2_ERR_VALIDATOR_SET_MISMATCH));

    // Sign epoch 1 across 3 validators
    for hot in [[0x11; 20], [0x22; 20], [0x33; 20]] {
        assert!(state
            .sign_validator_set_update(hot, &valset_e1, &valset_e1, [2u8; 65], &valset_e0, |_, _| Some(hot))
            .is_ok());
    }
    assert_eq!(state.validator_set_signatures.get(&1).map(|m| m.len()), Some(3));

    // Stale/current epoch 0 finalization vote -> NoOp Ok 0x1a2 (0x44d807c)
    assert_eq!(
        state.vote_validator_set_finalized([0x11; 20], &valset_e0, &valset_e0, &valset_e0),
        Ok(BridgeVoteOutcome::NoOp {
            ok_discriminant: BRIDGE2_OK_DISCRIMINANT,
        })
    );

    // Mismatched finalization payload -> 0x37 (0x44d8067)
    let err_fin_mm = state
        .vote_validator_set_finalized([0x11; 20], &wrong_e1, &valset_e1, &valset_e0)
        .unwrap_err();
    assert_eq!(err_fin_mm.discriminant(), Some(BRIDGE2_ERR_VALIDATOR_SET_MISMATCH));

    // Finalize epoch 1 -> advances current_validator_epoch and prunes validator_set_signatures[1]
    for hot in [[0x11; 20], [0x22; 20]] {
        assert!(matches!(
            state.vote_validator_set_finalized(hot, &valset_e1, &valset_e1, &valset_e0),
            Ok(BridgeVoteOutcome::Pending { .. })
        ));
    }
    assert_eq!(state.current_validator_epoch, 0);
    assert!(matches!(
        state.vote_validator_set_finalized([0x33; 20], &valset_e1, &valset_e1, &valset_e0),
        Ok(BridgeVoteOutcome::QuorumReached { votes: 3, .. })
    ));
    assert_eq!(state.current_validator_epoch, 1);
    assert!(!state.validator_set_signatures.contains_key(&1));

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
        for hot in [[0x11; 20], [0x22; 20], [0x33; 20]] {
            state
                .vote_eth_deposit(hot, ev.clone(), p.clone(), tm, &valset_e1)
                .unwrap();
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
    assert_eq!(state.finished_deposits_data[0].eth_block_number, 150);
    assert!(!state.finished_withdrawal_to_time.contains_key(&w_old));
    assert!(state.finished_withdrawal_to_time.contains_key(&w_new));

    // Subsequent deposit vote at or below last_pruned_deposit_block_number (120) is rejected
    assert_eq!(
        state.vote_eth_deposit([0x11; 20], deposit_event(120, 9), p, t_new, &valset_e1),
        Err(BridgeMachineError::PrunedDepositBlock {
            block_number: 120,
            last_pruned: 120,
        })
    );
}
