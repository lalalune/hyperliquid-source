//! Stateful profile-conflict regressions for the node #115 wrapper at 0x3c3a700.
//!
//! All fixtures use the public API available before conflict validation was
//! added. Existing rows have distinct addresses, IPs and signers unless a
//! validator uses its own address as signer, which the native self-row skip
//! permits. Conflicting requests are rejected without changing any state.

use node115_staking::{
    Address, JailingTime, MAX_REGISTERED_VALIDATORS, StakingChain, ValidatorLifecycleState,
    ValidatorProfileInput,
};

const NOW: JailingTime = JailingTime {
    major: 719_173,
    seconds: 1_000,
    nanos: 0,
};

fn address(id: u16) -> Address {
    let mut address = [0; 20];
    address[18..].copy_from_slice(&id.to_be_bytes());
    address
}

fn time(seconds: u32) -> JailingTime {
    JailingTime { seconds, ..NOW }
}

fn profile(ip_id: u16, signer_id: u16) -> ValidatorProfileInput {
    let ip_tail = ip_id.to_be_bytes();
    ValidatorProfileInput {
        node_ip: [8, 9, ip_tail[0], ip_tail[1]],
        name: format!("Validator {ip_id}"),
        description: "Profile conflict fixture".into(),
        commission_bps: 100,
        disable_delegations: false,
        signer: address(signer_id),
    }
}

fn state() -> ValidatorLifecycleState {
    ValidatorLifecycleState {
        permissionless: true,
        native_token_exists: true,
        ..Default::default()
    }
}

fn register(state: &mut ValidatorLifecycleState, id: u16, profile: ValidatorProfileInput) {
    state
        .register_validator(StakingChain::Mainnet, NOW, address(id), profile, 0, 0)
        .unwrap();
}

fn assert_registration_error(
    state: &mut ValidatorLifecycleState,
    id: u16,
    profile: ValidatorProfileInput,
    expected_tag: u16,
) {
    let before = state.clone();
    let error = state
        .register_validator(StakingChain::Mainnet, NOW, address(id), profile, 0, 0)
        .expect_err("conflicting registration was accepted");
    assert_eq!(error.native_tag(), expected_tag, "{error:?}");
    assert_eq!(*state, before, "rejected registration changed state");
}

fn assert_profile_change_error(
    state: &mut ValidatorLifecycleState,
    id: u16,
    profile: ValidatorProfileInput,
    at: JailingTime,
    expected_tag: u16,
) {
    let before = state.clone();
    let error = state
        .change_profile(at, address(id), profile)
        .expect_err("conflicting profile change was accepted");
    assert_eq!(error.native_tag(), expected_tag, "{error:?}");
    assert_eq!(*state, before, "rejected profile change changed state");
}

fn assert_unregister_error(state: &mut ValidatorLifecycleState, id: u16, expected_tag: u16) {
    let before = state.clone();
    let error = state
        .unregister_validator(address(id))
        .expect_err("invalid unregister was accepted");
    assert_eq!(error.native_tag(), expected_tag, "{error:?}");
    assert_eq!(*state, before, "rejected unregister changed state");
}

#[test]
fn registration_rejects_both_address_signer_alias_directions() {
    let mut state = state();
    register(&mut state, 1, profile(1, 101));

    // Proposed signer equals another validator's address.
    assert_registration_error(&mut state, 2, profile(2, 1), 0x137);
    // Proposed validator address equals another validator's signer.
    assert_registration_error(&mut state, 101, profile(2, 102), 0x137);
    register(&mut state, 2, profile(2, 102));
}

#[test]
fn registration_rejects_duplicate_ip_and_duplicate_signer() {
    let mut state = state();
    register(&mut state, 1, profile(1, 101));
    assert_registration_error(&mut state, 2, profile(1, 102), 0x133);
    assert_registration_error(&mut state, 2, profile(2, 101), 0x134);
    register(&mut state, 2, profile(2, 102));
}

#[test]
fn profile_changes_use_the_same_active_conflict_rules() {
    let mut state = state();
    register(&mut state, 1, profile(1, 101));
    register(&mut state, 2, profile(2, 102));

    assert_profile_change_error(&mut state, 2, profile(2, 1), NOW, 0x137);
    assert_profile_change_error(&mut state, 2, profile(1, 102), NOW, 0x133);
    assert_profile_change_error(&mut state, 2, profile(2, 101), NOW, 0x134);
    state
        .change_profile(NOW, address(2), profile(3, 103))
        .unwrap();
}

#[test]
fn each_row_checks_address_alias_before_ip_before_signer() {
    let mut self_signer = state();
    register(&mut self_signer, 1, profile(1, 1));
    // All three conflicts occur in the same existing row; alias wins.
    assert_registration_error(&mut self_signer, 2, profile(1, 1), 0x137);

    let mut distinct_signer = state();
    register(&mut distinct_signer, 1, profile(1, 101));
    // With no address alias, the IP error precedes the signer error.
    assert_registration_error(&mut distinct_signer, 2, profile(1, 101), 0x133);
}

#[test]
fn first_conflicting_row_is_selected_by_all_twenty_address_bytes() {
    // Addresses 1 and 2 differ only in their final byte. Both rows are valid;
    // the proposed profile conflicts with their different fields.
    for (ip_owner, alias_owner, expected_tag) in [(1, 2, 0x133), (2, 1, 0x137)] {
        for reverse_insertion in [false, true] {
            let mut state = state();
            let mut rows = [(ip_owner, profile(1, 101)), (alias_owner, profile(2, 102))];
            if reverse_insertion {
                rows.reverse();
            }
            for (id, row) in rows {
                register(&mut state, id, row);
            }
            assert_registration_error(&mut state, 3, profile(1, alias_owner), expected_tag);
        }
    }
}

#[test]
fn own_row_is_skipped_and_own_address_can_be_a_signer() {
    let mut state = state();
    register(&mut state, 1, profile(1, 1));
    let mut renamed = profile(1, 1);
    renamed.name = "Renamed without changing keys".into();
    state
        .change_profile(NOW, address(1), renamed.clone())
        .unwrap();
    assert_registration_error(&mut state, 1, renamed, 0x97);

    register(&mut state, 2, profile(2, 102));
    state
        .change_profile(NOW, address(2), profile(2, 2))
        .unwrap();
    assert_eq!(state.validators[&address(2)].profile.signer, address(2));
}

#[test]
fn private_ip_exemption_does_not_allow_another_validators_ip() {
    let mut state = state();
    state.private_ip_exempt.extend([address(1), address(2)]);
    let mut first = profile(1, 101);
    first.node_ip = [10, 0, 0, 1];
    register(&mut state, 1, first);

    let mut second = profile(2, 102);
    second.node_ip = [10, 0, 0, 1];
    assert_registration_error(&mut state, 2, second.clone(), 0x133);
    second.node_ip = [10, 0, 0, 2];
    register(&mut state, 2, second.clone());
    second.node_ip = [10, 0, 0, 1];
    assert_profile_change_error(&mut state, 2, second, NOW, 0x133);
}

#[test]
fn primitive_profile_errors_precede_active_conflicts() {
    let mut state = state();
    register(&mut state, 1, profile(1, 101));
    register(&mut state, 2, profile(2, 102));
    let mut invalid = profile(1, 1);
    invalid.name.clear();
    assert_registration_error(&mut state, 3, invalid.clone(), 0x130);
    assert_profile_change_error(&mut state, 2, invalid, NOW, 0x130);
}

#[test]
fn capacity_precedes_profile_and_active_conflict_errors() {
    let mut state = state();
    for id in 1..=MAX_REGISTERED_VALIDATORS as u16 {
        register(&mut state, id, profile(id, 10_000 + id));
    }
    let mut invalid = profile(1, 1);
    invalid.name.clear();
    assert_registration_error(&mut state, 2_000, profile(1, 1), 0x96);
    assert_registration_error(&mut state, 2_000, invalid, 0x96);
}

#[test]
fn active_conflicts_precede_both_cooldown_errors() {
    let mut state = ValidatorLifecycleState {
        per_validator_change_cooldown_secs: 600,
        global_change_cooldown_secs: 120,
        ..state()
    };
    register(&mut state, 1, profile(1, 101));
    register(&mut state, 2, profile(2, 102));

    state.change_profile(NOW, address(1), profile(1, 101)).unwrap();
    assert_profile_change_error(&mut state, 1, profile(2, 101), time(1_100), 0x133);
    assert_profile_change_error(&mut state, 1, profile(3, 101), time(1_100), 0x135);
    state
        .change_profile(time(1_600), address(1), profile(3, 101))
        .unwrap();
    assert_profile_change_error(&mut state, 2, profile(3, 102), time(1_650), 0x133);
    assert_profile_change_error(&mut state, 2, profile(4, 102), time(1_650), 0x136);
    state
        .change_profile(time(1_720), address(2), profile(4, 102))
        .unwrap();
}

#[test]
fn successful_signer_change_retires_the_previous_signer() {
    let mut state = state();
    register(&mut state, 1, profile(1, 101));
    state
        .change_profile(NOW, address(1), profile(1, 102))
        .unwrap();

    assert_registration_error(&mut state, 2, profile(2, 101), 0x134);
    assert_profile_change_error(&mut state, 1, profile(1, 101), NOW, 0x134);
    register(&mut state, 2, profile(2, 103));
}

#[test]
fn successful_unregister_retires_signer_for_same_and_other_validators() {
    let mut state = state();
    register(&mut state, 1, profile(1, 101));
    state.unregister_validator(address(1)).unwrap();
    assert!(!state.validators.contains_key(&address(1)));

    assert_registration_error(&mut state, 1, profile(1, 101), 0x134);
    assert_registration_error(&mut state, 2, profile(2, 101), 0x134);
    register(&mut state, 1, profile(1, 102));
}

#[test]
fn ip_only_change_does_not_retire_the_current_signer() {
    let mut state = state();
    register(&mut state, 1, profile(1, 101));
    state
        .change_profile(NOW, address(1), profile(2, 101))
        .unwrap();
    // If the IP-only update retired this signer, the next self-row-skipping
    // validation would fail the retired-signer check after its active scan.
    state
        .change_profile(NOW, address(1), profile(3, 101))
        .unwrap();
    assert_registration_error(&mut state, 1, profile(3, 101), 0x97);
}

#[test]
fn rejected_profile_change_does_not_retire_either_signer() {
    let mut state = state();
    register(&mut state, 1, profile(1, 101));
    register(&mut state, 2, profile(2, 102));
    assert_profile_change_error(&mut state, 1, profile(2, 103), NOW, 0x133);

    state
        .change_profile(NOW, address(1), profile(1, 101))
        .unwrap();
    register(&mut state, 3, profile(3, 103));
}

#[test]
fn rejected_unregister_does_not_retire_the_current_signer() {
    let mut state = state();
    state
        .register_validator(
            StakingChain::Mainnet,
            NOW,
            address(1),
            profile(1, 101),
            1,
            1,
        )
        .unwrap();
    assert_unregister_error(&mut state, 1, 0x144);
    assert_unregister_error(&mut state, 2, 0x95);
    state
        .change_profile(NOW, address(1), profile(1, 101))
        .unwrap();
}

#[test]
fn retired_signer_check_runs_after_the_entire_active_scan() {
    let mut state = state();
    register(&mut state, 1, profile(1, 101));
    state.unregister_validator(address(1)).unwrap();
    register(&mut state, 2, profile(2, 102));

    assert_registration_error(&mut state, 3, profile(2, 101), 0x133);
    assert_registration_error(&mut state, 3, profile(3, 101), 0x134);
    assert_profile_change_error(&mut state, 2, profile(2, 101), NOW, 0x134);
    register(&mut state, 3, profile(3, 103));
}
