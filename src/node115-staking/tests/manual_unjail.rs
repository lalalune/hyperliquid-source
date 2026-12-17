use node115_staking::{
    JailingError, JailingTime, StakingChain, ValidatorLifecycleState, ValidatorProfileInput,
    ValidatorProfilePatch,
};

const OWNER: [u8; 20] = [1; 20];
const SIGNER: [u8; 20] = [2; 20];
const NOW: JailingTime = JailingTime::new(719_164, 10, 7);

fn registered(protected: bool) -> ValidatorLifecycleState {
    let mut state = ValidatorLifecycleState {
        permissionless: true,
        ..Default::default()
    };
    if protected {
        state.protected_validators.insert(OWNER);
    }
    let profile = ValidatorProfileInput {
        signer: SIGNER,
        node_ip: [8, 8, 4, 4],
        name: "a".into(),
        description: "b".into(),
        disable_delegations: false,
        commission_bps: 1,
    };
    state
        .register_validator_with_jail_flag(StakingChain::Mainnet, NOW, OWNER, profile, 0, 0, false)
        .unwrap();
    assert!(state.jailed_signers.contains(&SIGNER));
    state
}

#[test]
fn registration_unjail_ip_jail_and_occupied_clock_replacement() {
    let mut s = registered(false);
    // An absent protected owner with the signer's bytes grants no exemption.
    s.protected_validators.insert(SIGNER);
    s.manual_unjail(SIGNER, NOW).unwrap();
    assert_eq!(s.last_manual_unjail[&SIGNER], NOW);
    s.manual_unjail(SIGNER, NOW.add_seconds(1)).unwrap();
    assert_eq!(s.last_manual_unjail[&SIGNER], NOW);
    s.patch_profile_with_jail_flag(
        NOW.add_seconds(2),
        OWNER,
        ValidatorProfilePatch {
            node_ip: Some([8, 8, 8, 8]),
            ..Default::default()
        },
        false,
    )
    .unwrap();
    let end = NOW.add_seconds(300);
    let just_before = JailingTime { nanos: 6, ..end };
    s.jailed_until.insert(SIGNER, end);
    let before = s.clone();
    assert_eq!(
        s.manual_unjail(SIGNER, just_before),
        Err(JailingError::JailedUntil(end))
    );
    assert_eq!(s, before);
    s.jailed_until.insert(SIGNER, just_before);
    let before = s.clone();
    assert_eq!(
        s.manual_unjail(SIGNER, just_before)
            .unwrap_err()
            .status_code(),
        0x9f
    );
    assert_eq!(s, before);
    s.manual_unjail(SIGNER, end).unwrap();
    assert_eq!(s.last_manual_unjail[&SIGNER], end);
    assert_eq!(s.jailed_until[&SIGNER], just_before);
    assert!(s.jailed_signers.is_empty());
}

#[test]
fn protected_current_signer_bypasses_both_clocks_but_retirement_wins() {
    let mut s = registered(true);
    s.jailed_until.insert(SIGNER, NOW.add_seconds(5));
    s.last_manual_unjail.insert(SIGNER, NOW);
    let mut expected = s.clone();
    expected.jailed_signers.clear();
    s.manual_unjail(SIGNER, NOW.add_seconds(1)).unwrap();
    assert_eq!(s, expected);
    s.unregister_validator(OWNER).unwrap();
    for jailed in [true, false] {
        if !jailed {
            s.jailed_signers.clear();
            s.retired_signers.clear(); // full row alone still implies membership
        }
        let before = s.clone();
        assert_eq!(
            s.manual_unjail(SIGNER, NOW).unwrap_err().status_code(),
            0x99
        );
        assert_eq!(s, before);
    }
}
