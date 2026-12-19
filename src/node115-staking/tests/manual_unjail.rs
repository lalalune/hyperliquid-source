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
        // 0x3c3cc04 reads selector A; on chains 1 and 2 it equals selector B.
        state.protected_validators.insert(OWNER);
        state.private_ip_exempt.insert(OWNER);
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

#[test]
fn expiry_drops_elapsed_history_without_releasing_the_signer() {
    use node115_staking::JailingState;

    // #115 0x387881a and 0x454faa5 retain only now < last + 300s.
    // Inputs and deadlines from cooldown_deadline_115, in CE days.
    for (last, end) in [
        (
            JailingTime::new(0, 43_200, 5),
            JailingTime::new(0, 43_500, 5),
        ),
        (
            JailingTime::new(736_329, 86_399, 1_500_000_000),
            JailingTime::new(736_330, 299, 500_000_000),
        ),
        (
            JailingTime::new(95_745_399, 86_100, 0),
            JailingTime::new(95_745_399, 86_399, 999_999_999),
        ),
    ] {
        let mut state = JailingState::new();
        state.jailed_validators.insert(SIGNER);
        state.last_manual_unjail.insert(SIGNER, last);
        state.jailed_until.insert(OWNER, end);
        let mut expected = state.clone();
        state.expire_and_prune(JailingTime {
            nanos: end.nanos - 1,
            ..end
        });
        assert_eq!(state, expected);

        expected.last_manual_unjail.clear();
        expected.jailed_until.clear();
        state.expire_and_prune(end);
        assert_eq!(state, expected);
    }
}

#[test]
fn live_expiry_preserves_independent_clocks_and_manual_admission() {
    use node115_staking::JailingAction;

    let mut state = registered(false);
    state.manual_unjail(SIGNER, NOW).unwrap();
    state
        .apply_jailing_action(SIGNER, NOW, JailingAction::SelfJail, None)
        .unwrap();
    let before = JailingTime::new(719_164, 310, 6);
    let end = JailingTime::new(719_164, 310, 7);
    let other = [3; 20];
    state.jailed_until.insert(SIGNER, before);
    state.jailed_until.insert(other, end);
    state.last_manual_unjail.insert(other, before);

    let mut expected = state.clone();
    expected.jailed_until.remove(&SIGNER);
    state.prune_jail_times(before);
    assert_eq!(
        state.manual_unjail(SIGNER, before),
        Err(JailingError::ManualUnjailCooldown)
    );
    assert_eq!(state, expected);

    expected.jailed_until.remove(&other);
    expected.last_manual_unjail.remove(&SIGNER);
    state.prune_jail_times(end);
    assert_eq!(state, expected);
    state.manual_unjail(SIGNER, end).unwrap();
    assert!(!state.jailed_signers.contains(&SIGNER));
    assert_eq!(state.last_manual_unjail[&SIGNER], end);
}
