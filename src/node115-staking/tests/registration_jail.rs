use node115_staking::{
    JailingTime, StakingChain, ValidatorLifecycleState, ValidatorProfileInput,
    ValidatorProfilePatch,
};

fn register(s: &mut ValidatorLifecycleState, id: u8, skip: bool) -> Result<(), u16> {
    let mut signer = [7; 20];
    signer[19] = id;
    let profile = ValidatorProfileInput {
        signer,
        node_ip: [8, 8, 8, id],
        name: "x".into(),
        description: "y".into(),
        disable_delegations: id == 1,
        commission_bps: 1,
    };
    s.register_validator_with_jail_flag(
        StakingChain::Mainnet,
        JailingTime::new(719_164, 1, 0),
        [id; 20],
        profile,
        0,
        0,
        skip,
    )
    .map_err(|e| e.native_tag())
}

#[test]
fn registration_jail_blocks_another_protected_rotation() {
    for skip in [true, false] {
        let mut s = ValidatorLifecycleState {
            permissionless: true,
            protected_validators: [[1; 20], [2; 20]].into(),
            ..Default::default()
        };
        register(&mut s, 1, skip).unwrap();
        let first = s.validators[&[1; 20]].profile.signer;
        assert_eq!(s.jailed_signers.contains(&first), !skip);
        assert!(s.retired_signers.is_empty());
        register(&mut s, 2, false).unwrap();
        let second = s.validators[&[2; 20]].profile.signer;
        assert_eq!(s.jailed_signers.contains(&second), skip);
        assert_eq!(s.jailed_signers.len(), 1);
        let before = s.clone();
        let result = s.patch_profile(
            JailingTime::new(719_164, 2, 0),
            [2; 20],
            ValidatorProfilePatch {
                signer: Some([9; 20]),
                ..Default::default()
            },
        );
        if skip {
            result.unwrap();
        } else {
            assert_eq!(result.unwrap_err().native_tag(), 0x155);
            assert_eq!(s, before);
        }
    }
}

#[test]
fn duplicate_does_not_jail_and_unprotected_owner_bypasses_guard() {
    let mut s = ValidatorLifecycleState {
        permissionless: true,
        protected_validators: [[1; 20]].into(),
        ..Default::default()
    };
    register(&mut s, 1, true).unwrap();
    let before = s.clone();
    assert_eq!(register(&mut s, 1, false), Err(0x97));
    assert_eq!(s, before);
    s.jailed_signers
        .insert(s.validators[&[1; 20]].profile.signer);
    register(&mut s, 2, false).unwrap();
    assert!(
        s.jailed_signers
            .contains(&s.validators[&[2; 20]].profile.signer)
    );
    assert_eq!(s.jailed_signers.len(), 2);
}
