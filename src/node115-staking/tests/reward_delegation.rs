use node115_staking::{
    rewards::RewardDelegation,
    snapshot::history::{HistoryRows, StakeHistory},
    *,
};

const OWNER: Address = [1; 20];
const OTHER: Address = [2; 20];
const NOW: JailingTime = JailingTime::new(719164, 100, 0);
const CHAIN: StakingChain = StakingChain::Testnet;

fn reward(validator: Address, amount: u64, flag: bool) -> RewardDelegation {
    RewardDelegation {
        user: OWNER,
        validator,
        amount,
        flag,
    }
}

#[test]
fn reward_crosses_minimum_but_cannot_reverse_a_runtime_block() {
    let mut state = ValidatorLifecycleState {
        permissionless: true,
        ..Default::default()
    };
    let mut live = DelegationState {
        min_self_delegation_for_delegations: 5,
        ..Default::default()
    };
    for (owner, id) in [(OWNER, 1), (OTHER, 2)] {
        let profile = ValidatorProfileInput {
            node_ip: [8, 8, 8, id],
            name: "val".into(),
            description: "test".into(),
            commission_bps: 0,
            disable_delegations: true,
            signer: [10 + id; 20],
        };
        state
            .register_live(&mut live, CHAIN, NOW, owner, profile, 0, true)
            .unwrap();
    }
    let mut history = StakeHistory {
        anchor: 1,
        rows: HistoryRows::Ring(Default::default()),
    };
    history.capture(1, None, &live, 4);
    let selected = |live: &DelegationState| {
        state
            .select_ranked_owners(live, [(OWNER, 10)], None)
            .0
            .contains_key(&OWNER)
    };
    // Supply the balance at loop entry. Neither reward tag grants a second credit.
    live.user_balances.insert(OWNER, 8);
    for (amount, flag, eligible) in [(4, false, false), (1, true, true)] {
        live.delegate_rewards(
            CHAIN,
            NOW,
            [reward(OWNER, amount, flag)],
            Some((&history, 1)),
        );
        assert_eq!(selected(&live), eligible);
    }
    assert_eq!(live.user_balances[&OWNER], 3);
    assert_eq!(live.user_delegations[&OWNER][&OWNER].locked_until, NOW);
    live.delegate_or_undelegate_at(
        CHAIN,
        NOW,
        OWNER,
        OWNER,
        1,
        DelegationMode::UncheckedUndelegate,
        Some((&history, 1)),
    )
    .unwrap();
    assert!(!selected(&live));
    assert!(live.validators[&OWNER].delegations_disabled);
    let totals = live.delegate_rewards(
        CHAIN,
        NOW,
        [
            reward(OWNER, 1, false),
            reward(OTHER, 2, false),
            reward(OTHER, 1, true),
        ],
        Some((&history, 1)),
    );
    assert_eq!(totals, [((OWNER, false), 3), ((OWNER, true), 1)].into());
    assert!(!selected(&live));
    assert!(live.validators[&OWNER].delegations_disabled);
    assert_eq!(live.user_delegations[&OWNER][&OWNER].amount, 4);
    assert_eq!(live.user_delegations[&OWNER][&OTHER].amount, 3);
    assert_eq!(live.user_balances[&OWNER], 1);
}

#[test]
fn refused_amounts_saturate_by_user_and_flag_without_changing_stake() {
    let mut live = DelegationState::default();
    let before = live.clone();
    let totals = live.delegate_rewards(
        CHAIN,
        NOW,
        [
            reward(OWNER, u64::MAX, false),
            reward(OTHER, 1, false),
            RewardDelegation {
                user: OTHER,
                ..reward(OWNER, 2, false)
            },
            reward(OWNER, 3, true),
        ],
        None,
    );
    assert_eq!(
        totals,
        [
            ((OWNER, false), u64::MAX),
            ((OTHER, false), 2),
            ((OWNER, true), 3)
        ]
        .into()
    );
    assert_eq!(live, before);
}
