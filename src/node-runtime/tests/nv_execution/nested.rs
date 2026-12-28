//! RE-012 #3927. Tree-backed snapshots at the two history merge sites.
use super::{NvExecutionUpdate, Rounds, StakeMap, StakeSet, state};
use std::collections::BTreeSet;

fn payload(n: u64) -> StakeSet {
    let validators: BTreeSet<_> = (0..n)
        .map(|i| {
            let mut key = [i as u8; 20];
            key[16..].copy_from_slice(&((i + 1000) as u32).to_le_bytes());
            key
        })
        .collect();
    StakeSet {
        stakes: StakeMap::tree(validators.iter().map(|&k| (k, u64::MAX - u64::from(k[0])))),
        validators,
        validator_count: n,
    }
}

#[test]
fn nested_snapshots_survive_duplicates_until_the_round_is_trimmed() {
    // The offline comparison checks every child edge and weight for these shapes.
    let cases: serde_json::Value = serde_json::from_str(include_str!(
        "../../../../research/work-items/RE-012-i3927-history-merge-model/records.json"
    ))
    .unwrap();
    let trees = cases["trees"].as_array().unwrap();
    assert_eq!(trees.len(), 12);
    for row in trees {
        let stake = row[0] == 1;
        let count = row[1].as_u64().unwrap() * (row[2].as_u64().unwrap() + 1) - 1;
        let key = row[3].as_u64().unwrap();
        let kept = row[5] != 0;
        let mut worker = state(&(vec![], vec![], 8), 0);
        let update = |rounds: Vec<(u64, StakeSet)>| {
            let mut event = NvExecutionUpdate::default();
            if stake {
                event.stakes = rounds;
            } else {
                event.jailed = rounds.into_iter().map(|(r, s)| (r, s.validators)).collect();
            }
            event
        };
        let expected = payload(count);
        let first = update(vec![(key, expected.clone())]);
        worker.apply_update(&first);
        drop(first);
        worker.apply_update(&update(vec![(key, payload(0))]));
        for trim in [false, true] {
            if trim {
                worker.apply_update(&update((1..=30).map(|r| (r, payload(0))).collect()));
            }
            let present = !trim || kept;
            let size = if trim { 30 } else { 1 };
            let Rounds::Tree(rounds) = &worker.history.rounds else {
                unreachable!()
            };
            let jailed = &worker.proposers.jailed;
            if stake {
                assert!(jailed.is_empty());
                assert_eq!(rounds.len(), size);
                assert_eq!(rounds.get(&key), present.then_some(&expected));
            } else {
                assert!(rounds.is_empty());
                assert_eq!(jailed.len(), size);
                assert_eq!(jailed.get(&key), present.then_some(&expected.validators));
            }
        }
    }
}
