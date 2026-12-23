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
fn capture_precedes_release_and_has_its_own_clock() {
    let mut h = histories();
    let mut state = ValidatorLifecycleState::default();
    let live = DelegationState::default();
    let signer = [42; 20];
    state.retire_signer_with_history(signer, [2; 20], Some(&h.stakes));
    h.tick(&mut state, 10, 10, None, &live);
    assert!(!state.jailed_signers.contains(&signer));
    h.tick(&mut state, 14, 10, None, &live);
    h.tick(&mut state, 15, 10, None, &live);
    assert_eq!(h.stakes.latest_round(), Some(10));
    let HistoryRows::Ring(rows) = &h.jailed else {
        panic!()
    };
    assert_eq!(rows[0], (10, [signer].into()));
    assert_eq!(rows[1], (15, Default::default()));
    h.jail_policy.capacity = 0;
    h.tick(&mut state, 19, 10, None, &live);
    assert!(matches!(&h.jailed, HistoryRows::Ring(r) if r.len()==2));
    h.tick(&mut state, 20, 10, None, &live);
    assert!(matches!(&h.jailed, HistoryRows::Ring(r) if r.is_empty()));
}

#[test]
fn saturated_deadline_replaces_at_max_and_compacts_after_eviction() {
    let mut h = histories();
    let mut state = ValidatorLifecycleState::default();
    let live = DelegationState::default();
    h.jail_policy = HistoryPolicy {
        interval: 1,
        capacity: 65,
    };
    for round in 1..=65 {
        h.tick(&mut state, round, 0, None, &live);
    }
    assert!(matches!(&h.jailed, HistoryRows::Tree(t) if t.len()==65));
    h.tick(&mut state, u64::MAX - 1, 0, None, &live);
    h.jail_policy = HistoryPolicy {
        interval: 5,
        capacity: 32,
    };
    h.tick(&mut state, u64::MAX - 1, 0, None, &live);
    assert!(matches!(&h.jailed, HistoryRows::Tree(t) if t.len()==65));
    h.tick(&mut state, u64::MAX, 0, None, &live);
    assert!(matches!(&h.jailed, HistoryRows::Tree(t) if t.len()==32));
    state.jailed_signers.insert([9; 20]);
    h.jail_policy.capacity = 31;
    h.tick(&mut state, u64::MAX, 0, None, &live);
    let HistoryRows::Ring(rows) = h.jailed else {
        panic!()
    };
    assert_eq!(rows.len(), 31);
    assert_eq!(rows[0].0, 37);
    assert_eq!(rows[30], (u64::MAX, [[9; 20]].into()));
}
