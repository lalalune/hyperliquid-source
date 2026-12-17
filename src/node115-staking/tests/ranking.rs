use node115_staking::{
    ActiveValidatorStake, DelegationState, JailingTime, StakingChain, ValidatorLifecycleState,
    ValidatorProfileInput,
};
use std::collections::BTreeMap;

#[test]
fn capped_epoch_to_peer_vote_across_sort_boundary() {
    let now = JailingTime::new(719164, 200, 0);
    let mut live = ValidatorLifecycleState {
        permissionless: true,
        ..Default::default()
    };
    let mut active = BTreeMap::new();
    for id in 1..=22 {
        live.register_validator(
            StakingChain::Mainnet,
            now,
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
        active.insert(
            [id; 20],
            ActiveValidatorStake {
                epoch_min_stake: match id {
                    1 | 2 => 4,
                    3 => 1,
                    _ => 0,
                },
                current_stake: 100 + u64::from(id),
            },
        );
    }
    live.protected_validators.insert([3; 20]);
    for count in (19..=22).rev() {
        let d = DelegationState::default();
        let selected = live.select_epoch_owners(&active, Some(2), &d);
        assert_eq!(selected.0, [([3; 20], 1), ([1; 20], 4)].into());
        assert_eq!(
            live.signer_weights(&selected),
            [([41; 20], 800), ([43; 20], 200)].into()
        );
        let mut voting = live.clone();
        voting.vote_to_jail_from_snapshot([42; 20], [44; 20], now, Some(&selected));
        assert!(voting.jail_votes.is_empty());
        voting.vote_to_jail_from_snapshot([41; 20], [44; 20], now, Some(&selected));
        assert_eq!(voting.jailed_until[&[44; 20]], now);
        active.remove(&[count; 20]);
    }
}
