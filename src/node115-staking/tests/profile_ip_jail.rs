use node115_staking::{
    JailingTime, StakingChain, ValidatorLifecycleState, ValidatorProfileInput,
    ValidatorProfilePatch,
};

const OWNER: [u8; 20] = [1; 20];
const OLD: [u8; 20] = [2; 20];
const NEW: [u8; 20] = [3; 20];

fn setup() -> ValidatorLifecycleState {
    let mut s = ValidatorLifecycleState {
        permissionless: true,
        per_validator_change_cooldown_secs: 1,
        ..Default::default()
    };
    let profile = ValidatorProfileInput {
        node_ip: [8; 4],
        name: "a".into(),
        description: "b".into(),
        commission_bps: 1,
        disable_delegations: false,
        signer: OLD,
    };
    s.register_validator(
        StakingChain::Mainnet,
        JailingTime::new(719_164, 1, 0),
        OWNER,
        profile,
        0,
        0,
    )
    .unwrap();
    let current = s.validators[&OWNER].profile.clone();
    s.change_profile(JailingTime::new(719_164, 1, 0), OWNER, current)
        .unwrap();
    s
}

#[test]
fn ip_call_uses_merged_signer_and_does_not_retire_it() {
    for ip in [None, Some([8; 4]), Some([9; 4])] {
        for signer in [None, Some(OLD), Some(NEW)] {
            for skip in [false, true] {
                let mut s = setup();
                let patch = ValidatorProfilePatch {
                    node_ip: ip,
                    signer,
                    ..Default::default()
                };
                s.patch_profile_with_jail_flag(JailingTime::new(719_164, 2, 0), OWNER, patch, skip)
                    .unwrap();
                let mut expected = std::collections::BTreeSet::new();
                if signer == Some(NEW) {
                    expected.insert(OLD);
                }
                assert_eq!(s.retired_signers, expected);
                if ip.is_some() && !skip {
                    expected.insert(signer.unwrap_or(OLD));
                }
                assert_eq!(s.jailed_signers, expected, "{ip:?} {signer:?} {skip}");
            }
        }
    }
}

#[test]
fn blocked_jail_keeps_profile_but_failed_cooldown_keeps_everything() {
    let mut s = setup();
    s.protected_validators.extend([OWNER, NEW]);
    s.retired_signer_owners.insert([4; 20], NEW);
    let patch = ValidatorProfilePatch {
        node_ip: Some([9; 4]),
        ..Default::default()
    };
    let before = s.clone();
    assert_eq!(
        s.patch_profile_with_jail_flag(JailingTime::new(719_164, 1, 0), OWNER, patch.clone(), false)
            .unwrap_err()
            .native_tag(),
        0x135
    );
    assert_eq!(s, before);
    s.patch_profile_with_jail_flag(JailingTime::new(719_164, 2, 0), OWNER, patch.clone(), false)
        .unwrap();
    assert_eq!(s.validators[&OWNER].profile.node_ip, [9; 4]);
    assert!(s.jailed_signers.is_empty());
    s.retired_signer_owners.clear();
    s.patch_profile_with_jail_flag(JailingTime::new(719_164, 3, 0), OWNER, patch, false)
        .unwrap();
    assert!(s.jailed_signers.contains(&OLD));
}
