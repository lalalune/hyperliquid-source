use node115_staking::snapshot::{
    history::{HistoryRows, StakeHistory, StakingHistories},
    membership::HistoryPolicy,
};
use std::collections::{BTreeMap, BTreeSet};
type Key = [u8; 20];
const A: Key = [1; 20];
const B: Key = [2; 20];
const C: Key = [3; 20];

fn histories() -> StakingHistories {
    let p = HistoryPolicy {
        interval: 1,
        capacity: 10,
    };
    StakingHistories {
        jailed: HistoryRows::Ring([(10, [A].into()), (20, [B].into())].into()),
        stakes: StakeHistory {
            anchor: 0,
            rows: HistoryRows::Ring(Default::default()),
        },
        jail_policy: p,
        stake_policy: p,
    }
}

#[test]
fn independent_snapshots_filter_before_sum_and_union_after_filter() {
    let h = histories();
    let mut near = A;
    near[19] = 2;
    let weights = StakeHistory {
        anchor: 20,
        rows: HistoryRows::Tree(BTreeMap::from([
            (10, [(A, 11)].into()),
            (20, [(A, u64::MAX), (B, 1011), (near, 0)].into()),
        ])),
    };
    let extra = BTreeSet::from([A, B, C]);
    let first = h.proposer_stakes(10, &weights, 2009, &extra).unwrap();
    assert_eq!(first.weights, [(B, 1011), (near, 0)].into());
    assert_eq!(first.total, 1011);
    assert_eq!(first.combined, extra);
    assert_eq!(first.deduction, 3);
    let next = h.proposer_stakes(10, &weights, 2010, &extra).unwrap();
    assert_eq!(next.weights, [(A, u64::MAX), (near, 0)].into());
    assert_eq!(next.total, u64::MAX);
    assert_eq!(next.deduction, (u64::MAX - 1000) / 3);
}

#[test]
fn miss_is_distinct_from_all_jailed_and_empty_union() {
    let mut h = histories();
    let mut w = StakeHistory {
        anchor: 9,
        rows: HistoryRows::Ring([(10, [(A, 5)].into())].into()),
    };
    let extra = BTreeSet::new();
    assert_eq!(h.proposer_stakes(10, &w, 100, &extra).unwrap_err(), 100);
    w.anchor = 10;
    assert_eq!(h.proposer_stakes(9, &w, 100, &extra).unwrap_err(), 100);
    let empty = h.proposer_stakes(10, &w, 100, &extra).unwrap();
    assert!(empty.weights.is_empty());
    assert_eq!((empty.total, empty.deduction), (0, 0));
    h.jailed = HistoryRows::Tree([(10, BTreeSet::new())].into());
    w.rows = HistoryRows::Ring([(10, [(A, u64::MAX), (C, 2)].into())].into());
    let full = h.proposer_stakes(10, &w, 100, &extra).unwrap();
    assert_eq!((full.total, full.deduction), (u64::MAX, 0));
    assert_eq!(full.weights.len(), 2);
    for (amount, expected) in [(999, 0), (1000, 0), (1001, 1)] {
        w.rows = HistoryRows::Ring([(10, [(A, amount)].into())].into());
        assert_eq!(
            h.proposer_stakes(10, &w, 100, &[C].into())
                .unwrap()
                .deduction,
            expected
        );
    }
}
