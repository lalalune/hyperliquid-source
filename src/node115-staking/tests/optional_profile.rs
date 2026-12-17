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

use node115_staking::ValidatorProfilePatch;

const OWNER: [u8; 20] = [1; 20];

fn state() -> ValidatorLifecycleState {
    let mut state = ValidatorLifecycleState {
        permissionless: true,
        per_validator_change_cooldown_secs: 10,
        ..Default::default()
    };
    state
        .register_validator(
            StakingChain::Mainnet,
            JailingTime::new(719_164, 5, 0),
            OWNER,
            profile(),
            0,
            0,
        )
        .unwrap();
    state
        .change_profile(JailingTime::new(719_164, 5, 0), OWNER, profile())
        .unwrap();
    state
}

#[test]
fn all_field_masks_preserve_omissions_and_gate_both_timestamp_writes() {
    for mask in 0..64 {
        let mut s = state();
        let mut expected = s.clone();
        let row = expected.validators.get_mut(&OWNER).unwrap();
        let mut patch = ValidatorProfilePatch::default();
        if mask & 1 != 0 {
            patch.node_ip = Some(profile().node_ip);
        }
        if mask & 2 != 0 {
            patch.signer = Some(profile().signer);
        }
        if mask & 4 != 0 {
            patch.name = Some("new".into());
            row.profile.name = "new".into();
        }
        if mask & 8 != 0 {
            patch.description = Some("changed".into());
            row.profile.description = "changed".into();
        }
        if mask & 16 != 0 {
            patch.commission_bps = Some(0);
            row.profile.commission_bps = 0;
        }
        if mask & 32 != 0 {
            patch.disable_delegations = Some(true);
            row.profile.disable_delegations = true;
        }
        let early = JailingTime::new(719_164, 14, 999_999_999);
        if mask & 3 == 0 {
            s.patch_profile(early, OWNER, patch).unwrap();
        } else {
            assert_eq!(
                s.patch_profile(early, OWNER, patch.clone())
                    .unwrap_err()
                    .native_tag(),
                0x135,
                "mask {mask}"
            );
            assert_eq!(s, state());
            let at = JailingTime::new(719_164, 15, 0);
            s.patch_profile(at, OWNER, patch).unwrap();
            row.last_signer_or_ip_change = at;
            expected.last_global_signer_or_ip_change = Some(at);
        }
        assert_eq!(s, expected, "mask {mask}");
    }
}

#[test]
fn inherited_invalid_name_skips_input_bound_but_reaches_profile_validation() {
    let mut s = state();
    s.validators.get_mut(&OWNER).unwrap().profile.name = "a".repeat(101);
    for (name, tag) in [
        (None, 0x130),
        (Some("a".repeat(101)), 0x158),
        (Some(String::new()), 0x130),
    ] {
        let before = s.clone();
        let patch = ValidatorProfilePatch {
            name,
            ..Default::default()
        };
        assert_eq!(
            s.patch_profile(JailingTime::new(719_164, 6, 0), OWNER, patch)
                .unwrap_err()
                .native_tag(),
            tag
        );
        assert_eq!(s, before);
    }
}
