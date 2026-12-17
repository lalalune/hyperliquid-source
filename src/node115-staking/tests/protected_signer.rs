use node115_staking::{
    Address, JailingTime, StakingChain, TAG_INVALID_INPUT, TAG_VALIDATOR_IP_ALREADY_USED,
    TAG_VALIDATOR_RECENT_SIGNER_OR_IP_CHANGE, ValidatorLifecycleState, ValidatorProfileInput,
};

const NOW: JailingTime = JailingTime::new(719_164, 100, 0);

fn address(byte: u8) -> Address {
    let mut address = [0x41; 20];
    address[19] = byte;
    address
}

fn state() -> ValidatorLifecycleState {
    let mut state = ValidatorLifecycleState {
        permissionless: true,
        ..Default::default()
    };
    for id in 1..=3 {
        let profile = ValidatorProfileInput {
            node_ip: [8, 8, 8, id],
            signer: address(10 + id),
            name: format!("Validator {id}"),
            description: "Synthetic validator".into(),
            commission_bps: 100,
            disable_delegations: false,
        };
        state
            .register_validator(StakingChain::Mainnet, NOW, address(id), profile, 0, 0)
            .unwrap();
    }
    state.protected_validators.extend([address(1), address(2)]);
    state
}

fn rotate(state: &mut ValidatorLifecycleState, owner: u8, signer: u8) -> Result<(), u16> {
    let mut new_profile = state.validators[&address(owner)].profile.clone();
    new_profile.signer = address(signer);
    state
        .change_profile(NOW, address(owner), new_profile)
        .map_err(|err| err.native_tag())
}

#[test]
fn another_protected_current_signer_in_jail_blocks_rotation() {
    let mut s = state();
    // Jailing a validator address, an unrelated signer's address, or the actor's
    // own signer is insufficient. The lookup uses the other owner's current signer.
    s.jailed_signers
        .extend([address(2), address(13), address(11)]);
    rotate(&mut s, 1, 20).unwrap();
    s.jailed_signers.insert(address(12));
    let before = s.clone();
    assert_eq!(rotate(&mut s, 1, 21), Err(TAG_INVALID_INPUT));
    assert_eq!(s, before);
    rotate(&mut s, 3, 21).unwrap(); // unprotected actor
}

#[test]
fn retirement_by_another_protected_owner_survives_removal() {
    for unregister in [false, true] {
        let mut s = state();
        if unregister {
            s.unregister_validator(address(2)).unwrap();
        } else {
            rotate(&mut s, 2, 22).unwrap();
        }
        assert_eq!(s.retired_signer_owners.get(&address(12)), Some(&address(2)));
        assert!(s.jailed_signers.contains(&address(12)));
        s.jailed_signers.clear();
        let before = s.clone();
        assert_eq!(rotate(&mut s, 1, 21), Err(TAG_INVALID_INPUT));
        assert_eq!(s, before);
        // The history value identifies a protected owner even if the signer key is unprotected.
        s.protected_validators.remove(&address(2));
        rotate(&mut s, 1, 21).unwrap();
        rotate(&mut s, 1, 23).unwrap(); // self's earlier retirement is excluded
    }
}

#[test]
fn unchanged_signer_bypasses_protection_and_other_failures_keep_their_order() {
    let mut s = state();
    s.jailed_signers.insert(address(12));
    let mut ip_only = s.validators[&address(1)].profile.clone();
    ip_only.node_ip = [8, 8, 9, 1];
    s.change_profile(NOW, address(1), ip_only).unwrap();
    assert!(s.retired_signers.is_empty());
    let before = s.clone();
    let mut duplicate = s.validators[&address(1)].profile.clone();
    duplicate.node_ip = s.validators[&address(2)].profile.node_ip;
    duplicate.signer = address(21);
    assert_eq!(
        s.change_profile(NOW, address(1), duplicate)
            .unwrap_err()
            .native_tag(),
        TAG_VALIDATOR_IP_ALREADY_USED
    );
    assert_eq!(s, before);
    s.validators.get_mut(&address(1)).unwrap().last_signer_or_ip_change = NOW;
    s.per_validator_change_cooldown_secs = 200;
    let before = s.clone();
    assert_eq!(rotate(&mut s, 1, 21), Err(TAG_INVALID_INPUT));
    assert_eq!(s, before);
    s.jailed_signers.clear();
    assert_eq!(
        rotate(&mut s, 1, 21),
        Err(TAG_VALIDATOR_RECENT_SIGNER_OR_IP_CHANGE)
    );
}

#[test]
fn retirement_filter_compares_the_owner_field_ignoring_the_retired_signer_key() {
    let mut s = state();
    // A protected key with an unprotected owner cannot block the actor.
    s.retired_signers.insert(address(2));
    s.retired_signer_owners.insert(address(2), address(3));
    rotate(&mut s, 1, 20).unwrap();
    s.retired_signer_owners.insert(address(31), address(2));
    let before = s.clone();
    assert_eq!(rotate(&mut s, 1, 21), Err(TAG_INVALID_INPUT));
    assert_eq!(s, before);
}
