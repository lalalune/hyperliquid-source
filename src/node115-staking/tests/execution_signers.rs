use node115_staking::{
    snapshot::membership::{ExecutionStakeRow, StakeRow},
    *,
};
use std::collections::BTreeSet;

#[test]
fn member_projection_is_single_step_and_independent_of_selection() {
    let mut state = ValidatorLifecycleState::default();
    for (owner, signer) in [(1, 2), (2, 3), (4, 2)] {
        state.validators.insert(
            [owner; 20],
            RegisteredValidator {
                profile: ValidatorProfileInput {
                    signer: [signer; 20],
                    node_ip: [8; 4],
                    name: "v".into(),
                    description: String::new(),
                    commission_bps: 0,
                    disable_delegations: false,
                },
                registered_at: Default::default(),
                last_signer_or_ip_change: Default::default(),
                total_delegated: 0,
            },
        );
    }
    let mut row = ExecutionStakeRow {
        stake: StakeRow::default(),
        members: BTreeSet::from([[1; 20], [4; 20], [9; 20]]),
    };
    row.stake.active.insert(
        [2; 20],
        ActiveValidatorStake {
            current_stake: 0,
            epoch_min_stake: 7,
        },
    );
    let out = row.project(&state, &DelegationState::default());
    assert_eq!(out.members, BTreeSet::from([[2; 20], [9; 20]]));
    assert_eq!(out.weights[&[3; 20]], 1000);
    row.stake.limit = Some(0);
    let capped = row.project(&state, &DelegationState::default());
    assert!(capped.weights.is_empty());
    assert_eq!(capped.members, out.members);
}
