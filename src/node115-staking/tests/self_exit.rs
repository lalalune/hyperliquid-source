use node115_staking::{
    snapshot::{
        history::{HistoryRows, StakeHistory},
        membership::{HistoryPolicy, StakingView},
    },
    *,
};

const OWNER: Address = [1; 20];
const SIGNER: Address = [2; 20];
const CHAIN: StakingChain = StakingChain::Testnet;
const NOW: JailingTime = JailingTime::new(719164, 100, 0);
const LATER: JailingTime = JailingTime::new(719164, 300, 0);

fn registered() -> (ValidatorLifecycleState, DelegationState) {
    let mut state = ValidatorLifecycleState {
        permissionless: true,
        ..Default::default()
    };
    let mut live = DelegationState {
        native_token_exists: true,
        current_epoch: Some(0),
        user_balances: [(OWNER, 20)].into(),
        ..Default::default()
    };
    let profile = ValidatorProfileInput {
        signer: SIGNER,
        node_ip: [8, 8, 8, 8],
        name: "validator".into(),
        description: "test".into(),
        commission_bps: 0,
        disable_delegations: false,
    };
    state
        .register_live(&mut live, CHAIN, NOW, OWNER, profile, 10, true)
        .unwrap();
    (state, live)
}

#[test]
fn full_exit_blocks_redelegation_but_signer_uses_live_profile_over_lagged_stake() {
    let (mut state, mut live) = registered();
    let mut history = StakeHistory {
        anchor: 0,
        rows: HistoryRows::Ring(Default::default()),
    };
    history.capture(0, None, &live, 2);
    live.handle_token_delegate_at(CHAIN, LATER, OWNER, OWNER, 10, 1, Some((&history, 1999)))
        .unwrap();
    assert!(!live.user_delegations.contains_key(&OWNER));
    let policy = HistoryPolicy {
        interval: 1800,
        capacity: 2,
    };
    history.tick_retirements(&mut state, policy, 1800, 1999, Some(0), &live);

    let view = |clock| StakingView {
        history: &history,
        clock,
        delegations: &live,
        live_limit: Some(0),
    };
    assert!(view(1999).contains_signer(&state, &SIGNER));
    let next = [3; 20];
    state
        .submit_profile_change(
            CHAIN,
            LATER,
            OWNER,
            ValidatorProfilePatch {
                signer: Some(next),
                ..Default::default()
            },
            true,
            Some(&history),
        )
        .unwrap();
    assert!(!view(1999).contains_signer(&state, &SIGNER));
    assert!(view(1999).contains_signer(&state, &next));
    assert!(!view(2000).contains_signer(&state, &next));

    assert!(!live.validators[&OWNER].profile_disabled);
    let before = live.clone();
    for no_lockup in [false, true] {
        assert_eq!(
            live.delegate_or_undelegate_at(
                CHAIN,
                LATER,
                OWNER,
                OWNER,
                1,
                DelegationMode::Delegate { no_lockup },
                Some((&history, 2000))
            ),
            Err(DelegationError::ValidatorDelegationsDisabled)
        );
        assert_eq!(live, before);
    }
}

#[test]
fn removing_only_self_row_blocks_even_when_another_delegation_survives() {
    let (mut state, mut live) = registered();
    let other = [4; 20];
    let profile = ValidatorProfileInput {
        signer: [5; 20],
        node_ip: [8, 8, 4, 4],
        ..state.validators[&OWNER].profile.clone()
    };
    state
        .register_live(&mut live, CHAIN, NOW, other, profile, 0, true)
        .unwrap();
    live.handle_token_delegate(CHAIN, NOW, OWNER, other, 2, 0)
        .unwrap();
    live.handle_token_delegate(CHAIN, LATER, OWNER, other, 1, 1)
        .unwrap();
    assert!(!live.validators[&other].delegations_disabled);
    live.handle_token_delegate(CHAIN, LATER, OWNER, OWNER, 10, 1)
        .unwrap();
    assert_eq!(live.user_delegations[&OWNER][&other].amount, 1);
    assert!(live.validators[&OWNER].delegations_disabled);
}

#[test]
fn surviving_self_row_compares_unsigned_and_equality_does_not_disable() {
    for (minimum, blocked) in [(0, false), (1, false), (2, true), (u64::MAX, true)] {
        let (_, mut live) = registered();
        live.min_self_delegation_for_delegations = minimum;
        live.handle_token_delegate(CHAIN, LATER, OWNER, OWNER, 9, 1)
            .unwrap();
        assert_eq!(live.validators[&OWNER].delegations_disabled, blocked);
    }
}
