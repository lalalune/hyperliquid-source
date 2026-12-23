use node115_staking::{
    DelegationState, ValidatorLifecycleState,
    snapshot::{
        history::{HistoryRows, StakeHistory, StakingHistories},
        membership::HistoryPolicy,
    },
};
use std::collections::{BTreeSet, VecDeque};

fn sample(keys: &[u64], tree: bool) -> StakingHistories {
    let policy = HistoryPolicy {
        interval: 1,
        capacity: 64,
    };
    let mut rows = VecDeque::with_capacity(keys.len() + 1);
    // Place the second logical row at the physical seam.
    for _ in 0..rows.capacity() - 1 {
        rows.push_back((0, BTreeSet::new()));
    }
    while rows.pop_front().is_some() {}
    for (i, &key) in keys.iter().enumerate() {
        rows.push_back((key, [[i as u8; 20]].into()));
    }
    if keys.len() > 1 {
        assert!(!rows.as_slices().1.is_empty());
    }
    StakingHistories {
        jailed: if tree {
            HistoryRows::Tree(rows.into_iter().collect())
        } else {
            HistoryRows::Ring(rows)
        },
        stakes: StakeHistory {
            anchor: 9000,
            rows: HistoryRows::Ring(Default::default()),
        },
        jail_policy: policy,
        stake_policy: policy,
    }
}

#[test]
fn jail_cutoff_is_independent_of_stake_and_misses_return_query() {
    for tree in [false, true] {
        let h = sample(&[99, 100, 1900, 1902], tree);
        for (clock, index) in [(0, 1), (2099, 1), (2100, 2), (2101, 2), (2102, 3)] {
            assert_eq!(h.jailed_at(100, clock), Ok(&[[index; 20]].into()));
        }
        assert_eq!(h.jailed_at(98, 777), Err(777));
        assert_eq!(h.jailed_at(99, 777), Ok(&[[0; 20]].into()));
        assert_eq!(sample(&[], tree).jailed_at(100, 2100), Err(2100));
        let top = u64::MAX;
        let edge = sample(&[top - 201, top - 200, top - 1], tree);
        assert_eq!(edge.jailed_at(top - 201, top - 1), Ok(&[[0; 20]].into()));
        assert_eq!(edge.jailed_at(top - 201, top), Ok(&[[1; 20]].into()));
        assert_eq!(edge.jailed_at(top - 1, top), Ok(&[[2; 20]].into()));
    }
}

#[test]
fn empty_fork_row_hides_prior_jails_until_next_row_becomes_visible() {
    let mut h = sample(&[99], false);
    let mut anchor = 0;
    let mut state = ValidatorLifecycleState::default();
    let live = DelegationState::default();
    h.restore_at_fork(&mut state, &mut anchor, 100, None, &live);
    state.jailed_signers.insert([9; 20]);
    h.tick(&mut state, 101, 101, None, &live);
    assert_eq!(h.jailed_at(anchor, 2099), Ok(&BTreeSet::new()));
    assert_eq!(h.jailed_at(anchor, 2100), Ok(&[[9; 20]].into()));
}
