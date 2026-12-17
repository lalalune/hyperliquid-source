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
fn change_preflight_tags_and_precedence() {
    let now = JailingTime::new(719_164, 1, 0);
    let mut state = ValidatorLifecycleState {
        permissionless: true,
        ..Default::default()
    };
    state
        .register_validator(StakingChain::Mainnet, now, [1; 20], profile(), 0, 0)
        .unwrap();
    let limit = 0x0ccc_cccc_cccc_cccbu64;
    // owner, commission, name bytes, description bytes, first native error
    for (owner, commission, name, desc, tag) in [
        (1, limit + 1, 101, 1001, 0x154),
        (2, u64::MAX, 1, 1, 0x154),
        (2, limit, 101, 1001, 0x95),
        (1, limit, 1, 1, 0x132),
        (1, 100, 100, 1000, 0x130),
        (1, 100, 101, 1000, 0x158),
        (1, 100, 51, 1001, 0x158),
        (1, 100, 50, 1001, 0x158),
        (1, 100, 50, 1000, 0x1a2),
    ] {
        let mut copy = state.clone();
        let mut input = profile();
        input.name = "a".repeat(name);
        input.description = "b".repeat(desc);
        input.commission_bps = commission;
        let result = copy.change_profile(now, [owner; 20], input);
        assert_eq!(
            result.map_or_else(|e| e.native_tag(), |_| 0x1a2),
            tag,
            "{owner} {commission} {name} {desc}"
        );
        if tag != 0x1a2 {
            assert_eq!(copy, state);
        }
    }
}
