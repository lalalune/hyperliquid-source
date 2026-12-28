//! Compare both histories with the #115 worker through the conversion boundaries.
use super::{NvExecutionUpdate, Rounds, StakeMap, StakeSet, state};
use node115_stake_predicate::Row;
use std::collections::{BTreeMap, BTreeSet};

const CASES: &str =
    include_str!("../../../../research/work-items/RE-012-i3927-history-conversions/cases.jsonl");
type Case = (
    usize,
    usize,
    Vec<u64>,
    Vec<(u64, u8)>,
    serde::de::IgnoredAny,
    serde::de::IgnoredAny,
);

fn validators(token: u8) -> BTreeSet<[u8; 20]> {
    [[token; 20]].into()
}

fn snapshot(token: u8, original: bool) -> StakeSet {
    let a = Row {
        key: [token; 20],
        weight: u64::from(token),
    };
    let b = Row {
        key: [token + 1; 20],
        weight: u64::from(token) + 1000,
    };
    let stakes = if original {
        let unused = Row {
            key: [0xa5; 20],
            weight: 0xa5a5_a5a5_a5a5_a5a5,
        };
        StakeMap::ring(vec![b, unused, a], 2, 2)
    } else {
        StakeMap::ring(vec![a, b], 0, 2)
    };
    StakeSet {
        stakes: stakes.unwrap(),
        validators: validators(token),
        validator_count: 1,
    }
}

fn storage(value: &StakeSet) -> *const Row {
    let StakeMap::Ring { rows, .. } = &value.stakes else {
        unreachable!()
    };
    rows.as_ptr()
}

#[test]
fn retained_rounds_keep_their_stake_buffers() {
    for line in CASES.lines() {
        let (n, head, keys, expected, _, _): Case = serde_json::from_str(line).unwrap();
        let mut worker = state(&(vec![], vec![], 8), 0);
        let mut slots = vec![(1, snapshot(128, true)); 80];
        let mut original = BTreeMap::new();
        for index in 0..n {
            let round = (2 * index) as u64;
            let token = index as u8 + 1;
            worker.proposers.jailed.insert(round, validators(token));
            let set = snapshot(token, true);
            original.insert(round, storage(&set));
            slots[(head + index) % 80] = (round, set);
        }
        worker.history.rounds = Rounds::ring(slots, head, n).unwrap();
        let mut update = NvExecutionUpdate {
            execution: 9,
            ..Default::default()
        };
        for (i, round) in keys.into_iter().enumerate() {
            let token = 88 + i as u8;
            update.jailed.push((round, validators(token)));
            update.stakes.push((round, snapshot(token, true)));
        }
        worker.apply_update(&update);
        let Rounds::Tree(stakes) = &worker.history.rounds else {
            unreachable!()
        };
        assert_eq!(worker.history.execution, 9);
        assert_eq!(worker.proposers.jailed.len(), expected.len());
        assert_eq!(stakes.len(), expected.len());
        for (round, token) in expected {
            assert_eq!(worker.proposers.jailed[&round], validators(token));
            let retained = &stakes[&round];
            assert_eq!(retained, &snapshot(token, original.contains_key(&round)));
            if let Some(&ptr) = original.get(&round) {
                assert!(
                    storage(retained) == ptr,
                    "recloned round {round} with len {n}, head {head}"
                );
            } else {
                assert!(
                    update
                        .stakes
                        .iter()
                        .all(|(_, value)| storage(value) != storage(retained))
                );
            }
        }
    }
}
