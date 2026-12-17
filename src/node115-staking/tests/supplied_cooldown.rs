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
    let at = |second, nanos| JailingTime::new(719_164, second, nanos);
    let mut state = ValidatorLifecycleState {
        permissionless: true,
        per_validator_change_cooldown_secs: 10,
        global_change_cooldown_secs: 20,
        ..Default::default()
    };
    state
        .register_validator(StakingChain::Mainnet, at(1, 5), owner, profile(), 0, 0)
        .unwrap();
    state.change_profile(at(1, 5), owner, profile()).unwrap();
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
    expected.last_global_signer_or_ip_change = now;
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

#[test]
fn registration_does_not_spend_the_first_change() {
    let owner = [1; 20];
    let now = JailingTime::new(739_000, 12, 34);
    let mut state = ValidatorLifecycleState {
        permissionless: true,
        per_validator_change_cooldown_secs: 600,
        ..Default::default()
    };
    state
        .register_validator(StakingChain::Mainnet, now, owner, profile(), 0, 0)
        .unwrap();
    let initial = state.clone();
    assert_eq!(initial.validators[&owner].registered_at, now);
    state.change_profile(now, owner, profile()).unwrap();
    assert_eq!(
        initial.validators[&owner].last_signer_or_ip_change,
        JailingTime::new(719_163, 0, 0)
    );
    assert_eq!(initial.last_global_signer_or_ip_change, JailingTime::EPOCH);
    assert_eq!(state.validators[&owner].last_signer_or_ip_change, now);
    assert_eq!(state.validators[&owner].registered_at, now);
    let before = state.clone();
    assert_eq!(
        state
            .change_profile(now, owner, profile())
            .unwrap_err()
            .native_tag(),
        0x135
    );
    assert_eq!(state, before);
}

fn check_deadline(start: JailingTime, seconds: u64, deadline: JailingTime) {
    let owner = [1; 20];
    for local in [true, false] {
        let mut state = ValidatorLifecycleState {
            permissionless: true,
            per_validator_change_cooldown_secs: if local { seconds } else { 0 },
            global_change_cooldown_secs: if local { 0 } else { seconds },
            ..Default::default()
        };
        state
            .register_validator(StakingChain::Mainnet, start, owner, profile(), 0, 0)
            .unwrap();
        state
            .validators
            .get_mut(&owner)
            .unwrap()
            .last_signer_or_ip_change = start;
        state.last_global_signer_or_ip_change = start;
        let before = state.clone();
        let early = JailingTime {
            nanos: deadline.nanos - 1,
            ..deadline
        };
        assert_eq!(
            state
                .change_profile(early, owner, profile())
                .unwrap_err()
                .native_tag(),
            if local { 0x135 } else { 0x136 }
        );
        assert_eq!(state, before);
        state.change_profile(deadline, owner, profile()).unwrap();
        assert_eq!(state.validators[&owner].last_signer_or_ip_change, deadline);
        assert_eq!(state.last_global_signer_or_ip_change, deadline);
        assert_eq!(state.validators[&owner].registered_at, start);
    }
}

#[test]
fn duration_cap_carries_fraction_across_midnight() {
    let start = JailingTime::new(719_163, 763, 200_000_000);
    check_deadline(
        start,
        9_223_372_037,
        JailingTime::new(825_915, 0, 54_775_807),
    );
    check_deadline(
        start,
        9_223_372_036,
        JailingTime::new(825_914, 86_399, 200_000_000),
    );
}

#[test]
fn date_overflow_unlocks_at_last_representable_instant() {
    let start = JailingTime::new(95_745_399, 86_398, 5);
    check_deadline(start, 2, JailingTime::new(95_745_399, 86_399, 999_999_999));
    check_deadline(start, 1, JailingTime::new(95_745_399, 86_399, 5));
}

#[test]
fn missing_time_row_rejects_only_clocked_edits() {
    use node115_staking::{ValidatorLifecycleError, ValidatorProfilePatch};
    let owner = [1; 20];
    let now = JailingTime::new(739_000, 12, 34);
    let mut state = ValidatorLifecycleState {
        permissionless: true,
        ..Default::default()
    };
    state
        .register_validator(StakingChain::Mainnet, now, owner, profile(), 0, 0)
        .unwrap();
    state.missing_time_rows.insert(owner);
    let mut metadata = ValidatorProfilePatch {
        name: Some("renamed".into()),
        ..Default::default()
    };
    state.patch_profile(now, owner, metadata.clone()).unwrap();
    assert_eq!(state.validators[&owner].profile.name, "renamed");
    assert!(state.missing_time_rows.contains(&owner));
    for blocked in [false, true] {
        if blocked {
            state.global_change_cooldown_secs = 60;
            state.last_global_signer_or_ip_change = now;
        }
        for patch in [
            ValidatorProfilePatch {
                signer: Some([4; 20]),
                ..Default::default()
            },
            ValidatorProfilePatch {
                node_ip: Some(profile().node_ip),
                ..Default::default()
            },
        ] {
            let before = state.clone();
            let result = state.patch_profile_with_jail_flag(now, owner, patch, false);
            assert_eq!(result.map_err(|e| e.native_tag()), Err(0x155));
            assert_eq!(state, before);
        }
    }
    metadata.name = Some(String::new());
    metadata.signer = Some(profile().signer);
    assert_eq!(
        state.patch_profile(now, owner, metadata),
        Err(ValidatorLifecycleError::NameLengthOutOfRange { len: 0 })
    );
    state.unregister_validator(owner).unwrap();
    let mut fresh = profile();
    fresh.signer = [5; 20];
    state
        .register_validator(StakingChain::Mainnet, now, owner, fresh.clone(), 0, 0)
        .unwrap();
    assert!(!state.missing_time_rows.contains(&owner));
    assert_eq!(
        state
            .change_profile(now, owner, fresh)
            .unwrap_err()
            .native_tag(),
        0x136
    );
}

#[test]
fn fractional_profile_clocks_round_before_adding_to_the_timestamp() {
    let owner = [1; 20];
    let start = JailingTime::new(739_000, 86_399, 999_999_999);
    for (seconds, whole, nanos) in [
        (1.0 / 1024.0, 0, 976_562),
        (3.0 / 1024.0, 0, 2_929_688),
        (1.0 + 1.0 / 1024.0, 1, 976_562),
        (1.0 + 3.0 / 1024.0, 1, 2_929_688),
        (0.999_999_999_9, 1, 0),
        (1.999_999_999_9, 2, 0),
    ] {
        for local in [true, false] {
            let mut state = ValidatorLifecycleState {
                permissionless: true,
                ..Default::default()
            };
            state
                .register_validator(StakingChain::Mainnet, start, owner, profile(), 0, 0)
                .unwrap();
            state.change_profile(start, owner, profile()).unwrap();
            if local {
                state.set_profile_cooldowns(seconds, 0.0);
            } else {
                state.set_profile_cooldowns(0.0, seconds);
            }
            let deadline = if nanos == 0 {
                JailingTime::new(739_001, whole - 1, 999_999_999)
            } else {
                JailingTime::new(739_001, whole, nanos - 1)
            };
            let early = JailingTime {
                nanos: deadline.nanos - 1,
                ..deadline
            };
            let before = state.clone();
            assert_eq!(
                state
                    .change_profile(early, owner, profile())
                    .map_err(|e| e.native_tag()),
                Err(if local { 0x135 } else { 0x136 })
            );
            assert_eq!(before, state);
            state.change_profile(deadline, owner, profile()).unwrap();
        }
    }
}

#[test]
fn exceptional_seconds_use_the_microsecond_fallback() {
    let mut state = ValidatorLifecycleState::default();
    for invalid in [-1.0, f64::NEG_INFINITY, f64::NAN, f64::INFINITY, f64::MAX] {
        state.set_profile_cooldowns(2.0_f64.powi(64), invalid);
        assert_eq!(state.per_validator_change_cooldown_secs, 18_446_744_073_709);
        assert_eq!(state.per_validator_change_cooldown_nanos, 551_615_000);
        assert_eq!(state.global_change_cooldown_secs, 0);
        assert_eq!(state.global_change_cooldown_nanos, 0);
    }
}

#[test]
fn leap_second_profile_boundaries() {
    let owner = [1; 20];
    let start = JailingTime::new(739_000, 86_399, 1_500_000_000);
    for (interval, deadline) in [
        (0.0, start),
        (0.25, JailingTime::new(739_000, 86_399, 1_750_000_000)),
        (0.5, JailingTime::new(739_001, 0, 0)),
        (0.75, JailingTime::new(739_001, 0, 250_000_000)),
        (1.25, JailingTime::new(739_001, 0, 750_000_000)),
    ] {
        for local in [true, false] {
            let mut state = ValidatorLifecycleState {
                permissionless: true,
                ..Default::default()
            };
            state
                .register_validator(StakingChain::Mainnet, start, owner, profile(), 0, 0)
                .unwrap();
            state.change_profile(start, owner, profile()).unwrap();
            if local {
                state.set_profile_cooldowns(interval, 0.0);
            } else {
                state.set_profile_cooldowns(0.0, interval);
            }
            if interval > 0.0 {
                let early = if deadline.nanos == 0 {
                    JailingTime::new(739_000, 86_399, 1_999_999_999)
                } else {
                    JailingTime {
                        nanos: deadline.nanos - 1,
                        ..deadline
                    }
                };
                let before = state.clone();
                assert_eq!(
                    state
                        .change_profile(early, owner, profile())
                        .map_err(|e| e.native_tag()),
                    Err(if local { 0x135 } else { 0x136 })
                );
                assert_eq!(before, state);
            }
            state.change_profile(deadline, owner, profile()).unwrap();
        }
    }
}

#[test]
fn leap_second_manual_unjail_boundary() {
    use node115_staking::{JailingAction, JailingError, JailingState};
    let mut state = JailingState::new();
    let signer = [3; 20];
    let start = JailingTime::new(739_000, 86_399, 1_500_000_000);
    state.jailed_validators.insert(signer);
    state.last_manual_unjail.insert(signer, start);
    let unjail = |state: &mut JailingState, nanos| {
        state.apply_action(
            signer,
            JailingTime::new(739_001, 299, nanos),
            JailingAction::ManualUnjail,
            false,
        )
    };
    assert_eq!(
        unjail(&mut state, 499_999_999),
        Err(JailingError::ManualUnjailCooldown)
    );
    assert!(state.jailed_validators.contains(&signer));
    assert_eq!(state.last_manual_unjail[&signer], start);
    unjail(&mut state, 500_000_000).unwrap();
    assert!(!state.jailed_validators.contains(&signer));
    assert_eq!(
        state.last_manual_unjail[&signer],
        JailingTime::new(739_001, 299, 500_000_000)
    );
}

// RE-008-node115-profile-clock-global-default: #115 deserializes an absent `lsc` (state +0x350) as
// 1970-01-01T00:00:00, and 0x3c3d480 reads it without a presence test. A global cooldown that ends
// after `now` when counted from 1970 therefore refuses the first signer or IP change with 0x136.
#[test]
fn global_clock_starts_at_the_epoch() {
    let owner = [1; 20];
    let now = JailingTime::new(739_000, 12, 34);
    let since_epoch = (739_000 - 719_163) as u64 * 86_400 + 12;
    for (cooldown, refused) in [(since_epoch, false), (since_epoch + 1, true)] {
        let mut state = ValidatorLifecycleState {
            permissionless: true,
            global_change_cooldown_secs: cooldown,
            ..Default::default()
        };
        assert_eq!(state.last_global_signer_or_ip_change, JailingTime::EPOCH);
        assert_eq!(JailingTime::default(), JailingTime::new(719_163, 0, 0));
        state
            .register_validator(StakingChain::Mainnet, now, owner, profile(), 0, 0)
            .unwrap();
        let before = state.clone();
        let result = state.change_profile(now, owner, profile());
        if refused {
            assert_eq!(result.unwrap_err().native_tag(), 0x136);
            assert_eq!(state, before);
        } else {
            result.unwrap();
            assert_eq!(state.last_global_signer_or_ip_change, now);
        }
    }
}
