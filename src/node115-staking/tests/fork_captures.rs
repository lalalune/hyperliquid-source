use node115_staking::{
    DelegationState, ValidatorLifecycleState,
    snapshot::{
        history::{HistoryRows, StakeHistory, StakingHistories},
        membership::HistoryPolicy,
    },
};

fn histories() -> StakingHistories {
    StakingHistories {
        jailed: HistoryRows::Ring(Default::default()),
        stakes: StakeHistory {
            anchor: 10,
            rows: HistoryRows::Ring(Default::default()),
        },
        jail_policy: HistoryPolicy {
            interval: 5,
            capacity: 2,
        },
        stake_policy: HistoryPolicy {
            interval: 100,
            capacity: 4,
        },
    }
}

#[test]
fn fork_bypasses_deadlines_and_restores_before_jail_capture() {
    let mut h = histories();
    let mut anchor = 0;
    let mut state = ValidatorLifecycleState::default();
    let mut live = DelegationState::default();
    let stale = [1; 20];
    let retired = [2; 20];
    state.jailed_signers.insert(stale);
    h.tick(&mut state, 10, 10, None, &live);
    state.retire_signer_with_history(retired, [3; 20], Some(&h.stakes));
    live.active_stakes.insert(
        [4; 20],
        node115_staking::ActiveValidatorStake {
            current_stake: 91,
            epoch_min_stake: 17,
        },
    );
    h.restore_at_fork(&mut state, &mut anchor, 11, Some(0), &live);
    assert_eq!((h.stakes.anchor, anchor), (11, 11));
    let (&key, row) = h.stakes.resolve(0).unwrap();
    assert_eq!(key, 11);
    assert_eq!(row.limit, Some(0));
    assert_eq!(row.active, live.active_stakes);
    assert_eq!(state.retired_signer_rounds[&retired], 10);
    assert_eq!(state.jailed_signers, [retired].into());
    state.jailed_signers.clear();
    let HistoryRows::Ring(rows) = &h.jailed else {
        panic!()
    };
    assert_eq!(rows[0], (10, [stale].into()));
    assert_eq!(rows[1], (11, [retired].into()));
}

#[test]
fn same_round_replaces_and_each_capacity_still_applies() {
    for (jail, stake) in [(0, 1), (1, 0), (1, 1)] {
        let mut h = histories();
        let mut anchor = 1;
        let mut state = ValidatorLifecycleState::default();
        let live = DelegationState::default();
        state.jailed_signers.insert([9; 20]);
        h.tick(&mut state, 20, 20, None, &live);
        h.jail_policy.capacity = jail;
        h.stake_policy.capacity = stake;
        h.restore_at_fork(&mut state, &mut anchor, 20, Some(5), &live);
        assert_eq!((h.stakes.anchor, anchor), (20, 20));
        assert_eq!(
            h.stakes.resolve(20).map(|(_, row)| row.limit),
            (stake == 1).then_some(Some(5))
        );
        let HistoryRows::Ring(rows) = &h.jailed else {
            panic!()
        };
        assert_eq!(rows.len(), jail);
        assert!(rows.iter().all(|(r, set)| *r == 20 && set.is_empty()));
    }
}
