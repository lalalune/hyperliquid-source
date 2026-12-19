use node115_staking::{
    JailingTime, StakingChain, ValidatorLifecycleState, ValidatorProfileInput,
    ValidatorProfilePatch, snapshot::SelectedOwners,
};
use std::collections::BTreeMap;
const NOW: JailingTime = JailingTime::new(719_164, 100, 17);

fn registered(n: u8) -> ValidatorLifecycleState {
    let mut state = ValidatorLifecycleState {
        permissionless: true,
        ..Default::default()
    };
    for id in 1..=n {
        state
            .register_validator(
                StakingChain::Mainnet,
                NOW,
                [id; 20],
                ValidatorProfileInput {
                    signer: [id + 40; 20],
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
fn floor_changes_first_crossing_and_rotation_rekeys_voters() {
    let mut s = registered(2);
    let selected = SelectedOwners(BTreeMap::from([([1; 20], 4), ([2; 20], 1), ([3; 20], 1)]));
    let end = NOW.add_seconds(100);
    s.patch_profile(
        NOW,
        [1; 20],
        ValidatorProfilePatch {
            signer: Some([50; 20]),
            ..Default::default()
        },
    )
    .unwrap();
    let before = s.clone();
    for (voter, snap) in [(41, Some(&selected)), (1, Some(&selected)), (50, None)] {
        s.vote_to_jail_from_snapshot([voter; 20], [42; 20], end, snap);
        assert_eq!(s, before);
    }
    // 4/6 is exactly two thirds. 666/(666+166+166) strictly exceeds it.
    s.vote_to_jail_from_snapshot([50; 20], [42; 20], end, Some(&selected));
    assert_eq!(s.jailed_until[&[42; 20]], end);
    assert!(s.jail_votes.is_empty());
}

#[test]
fn protected_additions_supply_fallback_voters_and_change_median() {
    let mut s = registered(2);
    // Chains 1 and 2: the vote-target set (selector A) equals the weight set (selector B).
    s.protected_validators
        .extend((1..=5).filter(|&i| i != 2).map(|i| [i; 20]));
    s.private_ip_exempt
        .extend((1..=5).filter(|&i| i != 2).map(|i| [i; 20]));
    let selected = SelectedOwners(BTreeMap::from([([1; 20], 1)]));
    let later = NOW.add_seconds(300);
    s.vote_to_jail_from_snapshot([41; 20], [41; 20], later, Some(&selected));
    assert!(s.jail_votes.is_empty());
    for voter in [3, 4] {
        s.vote_to_jail_from_snapshot([voter; 20], [42; 20], NOW, Some(&selected));
        assert!(s.jailed_until.is_empty());
    }
    // 2001 + 2001 outweighs the last 3001. Missing owner 5 still counts.
    s.vote_to_jail_from_snapshot([41; 20], [42; 20], later, Some(&selected));
    assert_eq!(s.jailed_until[&[42; 20]], NOW);
    assert!(s.jail_votes.is_empty());
}

#[test]
fn fallback_collision_keeps_later_owner_in_both_sort_sizes() {
    for n in [2u8, 10, 11, 24] {
        let s = registered(n);
        let mut rows = BTreeMap::new();
        for i in 1..=n {
            rows.insert([i; 20], 1);
            rows.insert([i + 40; 20], 2);
        }
        let map = s.signer_weights(&SelectedOwners(rows));
        assert_eq!(map.len(), usize::from(n));
        for i in 1..=n {
            assert_eq!(map[&[40 + i; 20]], 2000 / (3 * u64::from(n)));
        }
    }
}
