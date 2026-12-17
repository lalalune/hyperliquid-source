use node115_staking::{
    JailingAction::{ManualUnjail, SelfJail, VoteToJail},
    JailingError, JailingTime, StakingChain, ValidatorLifecycleState, ValidatorProfileInput,
    ValidatorProfilePatch,
};
use std::collections::BTreeMap;

const NOW: JailingTime = JailingTime::new(719_164, 100, 17);

fn signer(id: u8) -> [u8; 20] {
    let mut key = [9; 20];
    key[19] = id;
    key
}

fn pair() -> ValidatorLifecycleState {
    let mut state = ValidatorLifecycleState {
        permissionless: true,
        ..Default::default()
    };
    for id in [1, 2] {
        state
            .register_validator(
                StakingChain::Mainnet,
                NOW,
                [id; 20],
                ValidatorProfileInput {
                    signer: signer(id),
                    node_ip: [8, 8, 8, id],
                    name: "v".into(),
                    description: "validator".into(),
                    commission_bps: 0,
                    disable_delegations: false,
                },
                0,
                0,
            )
            .unwrap();
    }
    state
}

#[test]
fn self_jail_uses_other_protected_owners_even_after_unregister() {
    let mut s = pair();
    s.protected_validators.extend([[1; 20], [2; 20]]);
    s.apply_jailing_action(signer(1), NOW, SelfJail, None)
        .unwrap();
    assert!(s.jailed_signers.contains(&signer(1)));
    let before = s.clone();
    s.apply_jailing_action(signer(2), NOW, SelfJail, None)
        .unwrap();
    assert_eq!(s, before);
    s.apply_jailing_action(signer(1), NOW, ManualUnjail, None)
        .unwrap();
    s.apply_jailing_action(signer(2), NOW, SelfJail, None)
        .unwrap();
    assert!(s.jailed_signers.contains(&signer(2)));
    s.unregister_validator([2; 20]).unwrap();
    let retired = s.clone();
    s.apply_jailing_action(signer(1), NOW, SelfJail, None)
        .unwrap();
    assert_eq!(s, retired);
}

#[test]
fn votes_use_current_target_signer_and_separate_snapshot_then_gate_manual_release() {
    let mut s = pair();
    s.protected_validators.insert([2; 20]);
    let weights = BTreeMap::from([(signer(3), 2), (signer(4), 1)]);
    let end = NOW.add_seconds(90);
    let vote = |target, jail_until| VoteToJail { target, jail_until };
    let before = s.clone();
    for (target, snapshot) in [
        ([1; 20], Some(&weights)),
        (signer(2), Some(&weights)),
        (signer(1), None),
    ] {
        s.apply_jailing_action(signer(3), NOW, vote(target, end), snapshot)
            .unwrap();
        assert_eq!(s, before);
    }
    s.apply_jailing_action(signer(3), NOW, vote(signer(1), end), Some(&weights))
        .unwrap();
    assert_eq!(s.jail_votes[&signer(1)][&signer(3)], end);
    assert!(s.jailed_signers.is_empty());
    s.apply_jailing_action(signer(4), NOW, vote(signer(1), NOW), Some(&weights))
        .unwrap();
    assert!(s.jail_votes.is_empty());
    assert_eq!(s.jailed_until[&signer(1)], end);
    s.apply_jailing_action(signer(1), NOW, SelfJail, None)
        .unwrap();
    assert_eq!(
        s.apply_jailing_action(signer(1), NOW, ManualUnjail, None),
        Err(JailingError::JailedUntil(end))
    );
    s.apply_jailing_action(signer(1), end, ManualUnjail, None)
        .unwrap();
    assert_eq!(s.last_manual_unjail[&signer(1)], end);
    assert!(s.jailed_signers.is_empty());
}

#[test]
fn rotation_changes_target_membership_without_transferring_votes() {
    let mut s = pair();
    let weights = BTreeMap::from([(signer(3), 1), (signer(4), 1)]);
    for (voter, target) in [(3, 1), (4, 1), (4, 5)] {
        if voter == 4 && target == 1 {
            s.patch_profile(
                NOW,
                [1; 20],
                ValidatorProfilePatch {
                    signer: Some(signer(5)),
                    ..Default::default()
                },
            )
            .unwrap();
        }
        s.apply_jailing_action(
            signer(voter),
            NOW,
            VoteToJail {
                target: signer(target),
                jail_until: NOW,
            },
            Some(&weights),
        )
        .unwrap();
    }
    assert_eq!(s.jail_votes[&signer(1)], BTreeMap::from([(signer(3), NOW)]));
    assert_eq!(s.jail_votes[&signer(5)], BTreeMap::from([(signer(4), NOW)]));
    assert!(s.jailed_until.is_empty());
    assert!(s.jailed_signers.contains(&signer(1)));
    assert!(!s.jailed_signers.contains(&signer(5)));
}

#[test]
fn two_voters_match_widened_crossing_and_sorted_median() {
    // Independent two-row oracle from 0x422e3d3 and 0x3c3c929.
    // The first vote is the later timestamp. An early crossing drains it
    // before the second voter arrives. Otherwise both votes participate.
    let initial = pair();
    let values = [
        0,
        1,
        2,
        3,
        4,
        5,
        u64::MAX / 3,
        u64::MAX / 2,
        1 << 63,
        u64::MAX - 1,
        u64::MAX,
    ];
    for a in values {
        for b in values {
            let mut s = initial.clone();
            let weights = BTreeMap::from([(signer(3), a), (signer(4), b)]);
            let later = NOW.add_seconds(10);
            let total = u128::from(a) + u128::from(b);
            let valid = total > 0 && total <= u128::from(u64::MAX);
            let first = valid && 3 * u128::from(a) > 2 * total;
            for (id, jail_until) in [(3, later), (4, NOW)] {
                s.apply_jailing_action(
                    signer(id),
                    NOW,
                    VoteToJail {
                        target: signer(1),
                        jail_until,
                    },
                    Some(&weights),
                )
                .unwrap();
                if id == 3 {
                    assert_eq!(s.jailed_signers.contains(&signer(1)), first);
                }
            }
            let expected = valid.then_some(if first || a > b { later } else { NOW });
            assert_eq!(s.jailed_until.get(&signer(1)).copied(), expected, "{a} {b}");
            assert_eq!(s.jail_votes.is_empty(), valid && !first);
        }
    }
}
