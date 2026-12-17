use node115_staking::*;
const NOW: JailingTime = JailingTime::new(719164, 100, 0);
const USER: Address = [1; 20];
const OWNER: Address = [2; 20];

#[test]
fn no_lockup_still_requires_runtime_row_and_respects_auto_disable() {
    let mut live = DelegationState {
        current_epoch: Some(12),
        min_self_delegation_for_delegations: 5,
        ..Default::default()
    };
    live.active_stakes.insert(
        OWNER,
        ActiveValidatorStake {
            current_stake: 0,
            epoch_min_stake: 0,
        },
    );
    live.user_balances.insert(USER, 10);
    live.user_balances.insert(OWNER, 10);
    let apply = |state: &mut DelegationState, user, mode| {
        state.delegate_or_undelegate(StakingChain::Testnet, NOW, user, OWNER, 10, mode)
    };
    let free = DelegationMode::Delegate { no_lockup: true };
    let before = live.clone();
    assert_eq!(
        apply(&mut live, USER, free),
        Err(DelegationError::UnknownValidator)
    );
    assert_eq!(live, before);
    live.validators.insert(
        OWNER,
        ValidatorDelegationInfo {
            profile_disabled: true,
            delegations_disabled: false,
            registered_at: NOW,
        },
    );
    assert_eq!(
        apply(
            &mut live,
            USER,
            DelegationMode::Delegate { no_lockup: false }
        ),
        Err(DelegationError::ValidatorDelegationsDisabled)
    );
    apply(&mut live, OWNER, free).unwrap();
    assert_eq!(live.user_delegations[&OWNER][&OWNER].locked_until, NOW);
    apply(&mut live, OWNER, DelegationMode::UncheckedUndelegate).unwrap();
    assert!(live.validators[&OWNER].delegations_disabled);
    let before = live.clone();
    assert_eq!(
        apply(&mut live, USER, free),
        Err(DelegationError::ValidatorDelegationsDisabled)
    );
    assert_eq!(live, before);
}
