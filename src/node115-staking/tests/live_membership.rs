use node115_staking::{
    snapshot::{
        history::{HistoryRows, StakeHistory},
        membership::StakeRow,
    },
    *,
};
const OWNER: [u8; 20] = [1; 20];
const SIGNER: [u8; 20] = [2; 20];
const NOW: JailingTime = JailingTime::new(719164, 100, 0);
fn profile() -> ValidatorProfileInput {
    ValidatorProfileInput {
        signer: SIGNER,
        node_ip: [8, 8, 8, 8],
        name: "val".into(),
        description: "test".into(),
        commission_bps: 0,
        disable_delegations: false,
    }
}
fn history() -> StakeHistory<StakeRow> {
    StakeHistory {
        anchor: 1,
        rows: HistoryRows::Ring(Default::default()),
    }
}
#[test]
fn live_total_precedes_profile_and_removal_precedes_next_capture() {
    let mut state = ValidatorLifecycleState {
        permissionless: true,
        ..Default::default()
    };
    let mut live = DelegationState {
        current_epoch: Some(2),
        ..Default::default()
    };
    let mut h = history();
    live.active_stakes.insert(
        OWNER,
        ActiveValidatorStake {
            current_stake: 0,
            epoch_min_stake: 0,
        },
    );
    // The runtime row is required even before the lifecycle profile exists.
    live.validators.insert(
        OWNER,
        ValidatorDelegationInfo {
            profile_disabled: false,
            delegations_disabled: false,
            registered_at: NOW,
        },
    );
    live.user_balances.insert(SIGNER, 100);
    live.delegate_or_undelegate(
        StakingChain::Testnet,
        NOW,
        SIGNER,
        OWNER,
        100,
        DelegationMode::Delegate { no_lockup: true },
    )
    .unwrap();
    let before = live.clone();
    assert_eq!(
        state
            .unregister_live(OWNER, &mut live, &h)
            .unwrap_err()
            .native_tag(),
        0x144
    );
    state
        .register_validator(StakingChain::Testnet, NOW, OWNER, profile(), 0, 0)
        .unwrap();
    assert_eq!(
        state
            .unregister_live(OWNER, &mut live, &h)
            .unwrap_err()
            .native_tag(),
        0x144
    );
    assert_eq!(live, before);
    live.delegate_or_undelegate(
        StakingChain::Testnet,
        NOW,
        SIGNER,
        OWNER,
        100,
        DelegationMode::Undelegate {
            min_self_delegation: 0,
        },
    )
    .unwrap();
    h.capture(1, None, &live, 4);
    state.unregister_live(OWNER, &mut live, &h).unwrap();
    assert_eq!(state.retired_signer_rounds[&SIGNER], 1);
    h.capture(2000, None, &live, 4);
    assert!(h.resolve(1).unwrap().1.active.contains_key(&OWNER));
    assert!(!h.resolve(2200).unwrap().1.active.contains_key(&OWNER));
    assert_eq!(
        live.delegate_or_undelegate(
            StakingChain::Testnet,
            NOW,
            SIGNER,
            OWNER,
            1,
            DelegationMode::Delegate { no_lockup: true }
        ),
        Err(DelegationError::UnknownValidator)
    );
}

#[test]
fn registration_publishes_before_delegation_and_uses_live_balance() {
    let mut state = ValidatorLifecycleState {
        permissionless: true,
        ..Default::default()
    };
    let mut live = DelegationState {
        native_token_exists: true,
        self_delegation_requirement: 100,
        ..Default::default()
    };
    live.user_balances.insert(OWNER, 120);
    live.pending_withdrawals.insert(OWNER, 21);
    let register = |s: &mut ValidatorLifecycleState, l: &mut DelegationState| {
        s.register_live(l, StakingChain::Testnet, NOW, OWNER, profile(), 100, false)
    };
    assert_eq!(register(&mut state, &mut live), Err(0x10b));
    assert!(live.active_stakes.is_empty() && state.validators.is_empty());
    live.pending_withdrawals.insert(OWNER, 20);
    // The delegation fails with 0x9b here, but 0x2c77b7e drops that error.
    assert_eq!(register(&mut state, &mut live), Ok(()));
    assert!(state.jailed_signers.contains(&SIGNER));
    assert_eq!(state.validators[&OWNER].total_delegated, 0);
    assert_eq!(live.active_stakes[&OWNER].current_stake, 0);
    assert_eq!(live.user_balances[&OWNER], 120);
    assert_eq!(register(&mut state, &mut live), Err(0x97));
    let mut h = history();
    state.unregister_live(OWNER, &mut live, &h).unwrap();
    live.current_epoch = Some(5);
    let mut next = profile();
    next.signer = [3; 20];
    state
        .register_live(
            &mut live,
            StakingChain::Testnet,
            NOW,
            OWNER,
            next,
            100,
            true,
        )
        .unwrap();
    assert_eq!(live.user_balances[&OWNER], 20);
    assert_eq!(
        live.user_delegations[&OWNER][&OWNER].locked_until,
        add_secs_saturating(NOW, StakingChain::Testnet.delegation_lockup_secs())
    );
    assert_eq!(
        live.validator_delegators[&OWNER][&OWNER],
        EpochMinStake {
            current: 100,
            epoch_min: 0,
            last_epoch: 5
        }
    );
    h.capture(1, None, &live, 1);
    assert_eq!(
        h.resolve(1).unwrap().1.active[&OWNER],
        ActiveValidatorStake {
            epoch_min_stake: 0,
            current_stake: 100
        }
    );
    assert_eq!(
        state
            .unregister_live(OWNER, &mut live, &h)
            .unwrap_err()
            .native_tag(),
        0x144
    );
}

#[test]
fn registration_resolves_history_after_publication_without_epoch_fallback() {
    for (amount, populated) in [(0, false), (1, false), (1, true)] {
        let mut h = history();
        let mut state = ValidatorLifecycleState {
            permissionless: true,
            ..Default::default()
        };
        let mut live = DelegationState {
            native_token_exists: true,
            current_epoch: Some(99),
            ..Default::default()
        };
        live.user_balances.insert(OWNER, 10);
        if populated {
            h.capture(0, Some(0), &live, 1);
        }
        assert_eq!(
            state.register_live_at(
                &mut live,
                StakingChain::Testnet,
                NOW,
                OWNER,
                profile(),
                amount,
                true,
                Some((&h, 1))
            ),
            Ok(())
        );
        assert!(state.validators.contains_key(&OWNER));
        assert_eq!(live.current_epoch, Some(99));
        assert_eq!(
            live.active_stakes[&OWNER].current_stake,
            u64::from(populated)
        );
        if populated {
            assert_eq!(live.validator_delegators[&OWNER][&OWNER].last_epoch, 0);
        } else {
            assert!(live.validator_delegators.is_empty());
        }
    }
}

#[test]
fn profile_changes_gate_new_stake_without_revoking_eligible_owners() {
    let mut state = ValidatorLifecycleState {
        permissionless: true,
        ..Default::default()
    };
    let mut live = DelegationState {
        native_token_exists: true,
        min_self_delegation_for_delegations: 100,
        ..Default::default()
    };
    let chain = StakingChain::Testnet;
    live.user_balances.insert(OWNER, 101);
    state
        .register_live(&mut live, chain, NOW, OWNER, profile(), 0, true)
        .unwrap();
    let mut h = history();
    h.capture(1, Some(1), &live, 1);
    let delegate = |live: &mut DelegationState, amount| {
        live.handle_token_delegate_at(chain, NOW, OWNER, OWNER, amount, 0, Some((&h, 1)))
    };
    let eligible = |state: &ValidatorLifecycleState, live: &DelegationState| {
        let (_, row) = h.resolve(1).unwrap();
        state
            .select_epoch_owners(&row.active, row.limit, live)
            .0
            .contains_key(&OWNER)
    };
    let change = |state: &mut ValidatorLifecycleState, live: &mut DelegationState, disabled| {
        let patch = ValidatorProfilePatch {
            disable_delegations: Some(disabled),
            ..Default::default()
        };
        state
            .submit_profile_change_live(live, chain, NOW, OWNER, patch, true, &h)
            .unwrap();
    };

    delegate(&mut live, 99).unwrap();
    change(&mut state, &mut live, true);
    let denied = Err(DelegationError::ValidatorDelegationsDisabled);
    assert_eq!(delegate(&mut live, 1), denied);
    assert!(!eligible(&state, &live));
    change(&mut state, &mut live, false);
    delegate(&mut live, 1).unwrap();
    assert!(eligible(&state, &live));
    change(&mut state, &mut live, true);
    assert_eq!(delegate(&mut live, 1), denied);
    assert!(eligible(&state, &live));
    assert_eq!(live.user_balances[&OWNER], 1);

    let invalid = ValidatorProfilePatch {
        name: Some(String::new()),
        disable_delegations: Some(false),
        ..Default::default()
    };
    let before = live.clone();
    assert_eq!(
        state.submit_profile_change_live(&mut live, chain, NOW, OWNER, invalid, true, &h),
        Err(ValidatorLifecycleError::NameLengthOutOfRange { len: 0 })
    );
    assert_eq!(live, before);

    // Clearing the profile flag must not clear the separate runtime block.
    live.validators
        .get_mut(&OWNER)
        .unwrap()
        .delegations_disabled = true;
    change(&mut state, &mut live, false);
    assert!(!live.validators[&OWNER].profile_disabled);
    assert_eq!(delegate(&mut live, 1), denied);
}

#[test]
fn moving_stake_rechecks_destination_profile_after_source_unlock() {
    // The last four bytes participate in both self checks (0x2c68c17, 0x3c35385).
    let mut user = OWNER;
    user[19] = 3;
    let mut destination = OWNER;
    destination[19] = 4;
    let chain = StakingChain::Testnet;
    let mut state = ValidatorLifecycleState {
        permissionless: true,
        ..Default::default()
    };
    let mut live = DelegationState {
        native_token_exists: true,
        min_self_delegation_for_delegations: 5,
        user_balances: [(user, 12)].into(),
        ..Default::default()
    };
    let second = ValidatorProfileInput {
        signer: [5; 20],
        node_ip: [8, 8, 4, 4],
        ..profile()
    };
    for (owner, input) in [(OWNER, profile()), (destination, second)] {
        state
            .register_live(&mut live, chain, NOW, owner, input, 0, true)
            .unwrap();
    }
    let mut h = history();
    h.capture(1, None, &live, 2);
    for (owner, amount) in [(OWNER, 10), (destination, 2)] {
        live.handle_token_delegate_at(chain, NOW, user, owner, amount, 0, Some((&h, 1)))
            .unwrap();
    }
    h.capture(1801, None, &live, 2);
    let unlock = JailingTime::new(719164, 220, 0);
    let early = JailingTime::new(719164, 219, 999_999_999);
    let mut change = |live: &mut DelegationState, now, owner, disabled| {
        let patch = ValidatorProfilePatch {
            disable_delegations: Some(disabled),
            ..Default::default()
        };
        state
            .submit_profile_change_live(live, chain, now, owner, patch, true, &h)
            .unwrap();
    };
    let act = |live: &mut DelegationState, now, owner, raw| {
        live.handle_token_delegate_at(chain, now, user, owner, 6, raw, Some((&h, 2001)))
    };

    // Mode 0 bypasses profile admission but still checks the lock (0x42218df).
    change(&mut live, early, OWNER, true);
    let before = live.clone();
    assert_eq!(
        act(&mut live, early, OWNER, 1),
        Err(DelegationError::LockupActive {
            locked_until: unlock
        })
    );
    assert_eq!(live, before);
    act(&mut live, unlock, OWNER, 1).unwrap();
    assert_eq!(live.user_balances[&user], 6);
    assert!(!live.validators[&OWNER].delegations_disabled);

    // A separate action reads the destination's live flag before any debit.
    change(&mut live, unlock, destination, true);
    let credited = live.clone();
    assert_eq!(
        act(&mut live, unlock, destination, 0),
        Err(DelegationError::ValidatorDelegationsDisabled)
    );
    assert_eq!(live, credited);
    change(&mut live, unlock, destination, false);
    act(&mut live, unlock, destination, 0).unwrap();
    assert_eq!(live.user_balances[&user], 0);
    assert_eq!(live.user_total_delegated(&user), 12);
    assert!(live.validators[&OWNER].profile_disabled);

    // Rollover snapshots the remainder on exit and the old amount on entry.
    let renewed = JailingTime::new(719164, 340, 0);
    for (owner, amount, minimum, locked_until) in
        [(OWNER, 4, 4, unlock), (destination, 8, 2, renewed)]
    {
        assert_eq!(
            live.user_delegations[&user][&owner],
            UserDelegation {
                amount,
                locked_until
            }
        );
        assert_eq!(live.validator_total_delegated[&owner], amount);
        assert_eq!(live.active_stakes[&owner].current_stake, amount);
        assert_eq!(
            live.validator_delegators[&owner][&user],
            EpochMinStake {
                current: amount,
                epoch_min: minimum,
                last_epoch: 1801
            }
        );
    }
}
