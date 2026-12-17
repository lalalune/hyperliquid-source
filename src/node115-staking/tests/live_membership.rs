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
