use node115_staking::{JailingTime, StakingChain, ValidatorLifecycleState, ValidatorProfileInput};

fn profile() -> ValidatorProfileInput {
    ValidatorProfileInput {
        signer: [3; 20],
        name: "alice".into(),
        description: "test".into(),
        node_ip: [8, 8, 8, 8],
        commission_bps: 100,
        disable_delegations: false,
    }
}

#[test]
fn repeated_full_input_consumes_both_cooldowns_without_retirement() {
    let owner = [1; 20];
    let at = |second, nanos| JailingTime::new(1, second, nanos);
    let mut state = ValidatorLifecycleState {
        permissionless: true,
        per_validator_change_cooldown_secs: 10,
        global_change_cooldown_secs: 20,
        ..Default::default()
    };
    state
        .register_validator(StakingChain::Mainnet, at(1, 5), owner, profile(), 0, 0)
        .unwrap();
    state.last_global_signer_or_ip_change = Some(at(1, 5));
    for (time, tag) in [(at(11, 4), 0x135), (at(11, 5), 0x136), (at(21, 4), 0x136)] {
        let before = state.clone();
        assert_eq!(
            state
                .change_profile(time, owner, profile())
                .unwrap_err()
                .native_tag(),
            tag
        );
        assert_eq!(state, before);
    }
    let now = at(21, 5);
    let mut expected = state.clone();
    expected
        .validators
        .get_mut(&owner)
        .unwrap()
        .last_signer_or_ip_change = now;
    expected.last_global_signer_or_ip_change = Some(now);
    state.change_profile(now, owner, profile()).unwrap();
    assert_eq!(state, expected);
    assert_eq!(
        state
            .change_profile(now, owner, profile())
            .unwrap_err()
            .native_tag(),
        0x135
    );
}
