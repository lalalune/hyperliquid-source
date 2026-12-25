use node115_staking::{snapshot::history::*, *};
use std::collections::{BTreeSet, VecDeque};

#[test]
fn independent_bounds_keep_empty_jail_clears() {
    let state = ValidatorLifecycleState::default();
    let mut live = DelegationState::default();
    live.active_stakes.insert(
        [4; 20],
        ActiveValidatorStake {
            current_stake: 1,
            epoch_min_stake: 1,
        },
    );
    let mut stakes = StakeHistory {
        anchor: 50,
        rows: HistoryRows::Ring(Default::default()),
    };
    for key in [0, 5, u64::MAX] {
        stakes.capture_execution(key, Some(0), &live, &Default::default(), 4);
    }
    let mut tail = [1; 20];
    tail[19] = 2;
    let keys = [0, 5, u64::MAX];
    let sets = [
        BTreeSet::from([[1; 20], tail]),
        BTreeSet::new(),
        BTreeSet::from([tail]),
    ];
    let mut ring = VecDeque::with_capacity(4);
    for _ in 0..ring.capacity() - 1 {
        ring.push_back((0, BTreeSet::new()));
    }
    ring.push_back((0, sets[0].clone()));
    ring.drain(..ring.len() - 1);
    ring.extend([(5, sets[1].clone()), (u64::MAX, sets[2].clone())]);
    assert!(!ring.as_slices().1.is_empty());
    for rows in [
        HistoryRows::Tree(ring.iter().cloned().collect()),
        HistoryRows::Ring(ring),
    ] {
        for (bounds, j, s) in [
            (None, 3, 3),
            (Some((0, 5)), 2, 1),
            (Some((5, 0)), 1, 2),
            (Some((u64::MAX, 4)), 0, 2),
            (Some((4, u64::MAX)), 2, 0),
        ] {
            let batch = stakes.execution_batch(&rows, bounds, &state, &live);
            assert_eq!(
                batch.jailed,
                keys.into_iter()
                    .zip(sets.clone())
                    .rev()
                    .take(j)
                    .collect::<Vec<_>>()
            );
            assert_eq!(
                batch.stakes.iter().map(|r| r.0).collect::<Vec<_>>(),
                keys.into_iter().rev().take(s).collect::<Vec<_>>()
            );
        }
    }
}
