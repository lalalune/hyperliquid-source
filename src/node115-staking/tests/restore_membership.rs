use node115_staking::*;

fn registered(signer: Address) -> RegisteredValidator {
    let time = JailingTime::new(719164, 100, 0);
    RegisteredValidator {
        profile: ValidatorProfileInput {
            signer,
            node_ip: [8; 4],
            name: "val".into(),
            description: String::new(),
            commission_bps: 0,
            disable_delegations: true,
        },
        registered_at: time,
        last_signer_or_ip_change: time,
        total_delegated: 0,
    }
}

#[test]
fn restore_projects_signers_and_preserves_other_state() {
    // The collector skips on either search hit. Exercise all eight combinations.
    for mask in 0..8 {
        let mut state = ValidatorLifecycleState::default();
        let key = [3; 20];
        if mask & 1 != 0 {
            state.jailed_signers.insert(key);
        }
        if mask & 2 != 0 {
            state.validators.insert([2; 20], registered(key));
        }
        if mask & 4 != 0 {
            state.retired_signers.insert(key);
        }
        state
            .jailed_until
            .insert(key, JailingTime::new(719164, 100, 0));
        state.protected_validators.insert(key);
        let mut expected = state.clone();
        if mask == 1 {
            expected.jailed_signers.clear();
        }
        state.restore_jailed_signers();
        assert_eq!(state, expected, "mask {mask}");
        state.restore_jailed_signers();
        assert_eq!(state, expected);
    }
}

#[test]
fn owners_are_not_signers_and_retired_keys_do_not_expire_on_restore() {
    let mut state = ValidatorLifecycleState::default();
    for n in 0..100u8 {
        let mut signer = [0; 20];
        signer[19] = n;
        state.jailed_signers.insert(signer);
        if n % 2 == 0 {
            state.validators.insert([n; 20], registered(signer));
        }
        if n % 3 == 0 {
            state.retire_signer_with_history(signer, [n; 20], None);
            state.retired_signer_rounds.insert(signer, 0);
        }
    }
    state.jailed_signers.insert([2; 20]);
    state.restore_jailed_signers();
    assert!(!state.jailed_signers.contains(&[2; 20]));
    assert_eq!(state.jailed_signers.len(), 67);
    assert!(
        state
            .jailed_signers
            .iter()
            .all(|k| k[19] % 2 == 0 || k[19] % 3 == 0)
    );
    assert_eq!(state.retired_signer_rounds.len(), 34);
}
