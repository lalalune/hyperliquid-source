use node115_staking::{
    DelegationState, JailingTime, StakingChain, UserDelegation, ValidatorLifecycleState,
    ValidatorProfileInput,
};

#[test]
fn protected_missing_profile_and_non_self_rows_do_not_use_slots() {
    let now = JailingTime::new(719164, 200, 0);
    let mut live = ValidatorLifecycleState {
        permissionless: true,
        ..Default::default()
    };
    for id in 2..=5 {
        live.register_validator(
            StakingChain::Mainnet,
            now,
            [id; 20],
            ValidatorProfileInput {
                signer: [id + 10; 20],
                node_ip: [8, 8, 8, id],
                name: "v".into(),
                description: "validator".into(),
                commission_bps: 0,
                disable_delegations: true,
            },
            0,
            0,
        )
        .unwrap();
    }
    live.protected_validators.extend([[1; 20], [3; 20]]);
    let mut d = DelegationState {
        min_self_delegation_for_delegations: u64::MAX,
        ..Default::default()
    };
    for (from, to) in [(2, 4), (4, 2), (4, 4), (5, 5)] {
        d.user_delegations.entry([from; 20]).or_default().insert(
            [to; 20],
            UserDelegation {
                amount: u64::MAX,
                locked_until: now,
            },
        );
    }
    let rows = [(1, 999), (3, 0), (2, 10), (4, 9), (5, 8)].map(|(i, w)| ([i; 20], w));
    let selected = live.select_ranked_owners(&d, rows, Some(2));
    assert_eq!(
        live.signer_weights(&selected),
        [([13; 20], 0), ([14; 20], 1000)].into()
    );
    let zero = live.select_ranked_owners(&d, rows, Some(1));
    assert_eq!(live.signer_weights(&zero), [([13; 20], 1000)].into());
    assert!(live.select_ranked_owners(&d, rows, Some(0)).0.is_empty());
    d.min_self_delegation_for_delegations = 0;
    assert_eq!(live.select_ranked_owners(&d, rows, None).0.len(), 4);
}
