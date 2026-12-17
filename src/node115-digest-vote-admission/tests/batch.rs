use node115_digest_reference_handoff::{Comparison, HeightEntry, TrackerProjection, timer::*};
use node115_digest_support_gate::supports;
use node115_digest_vote_admission::{support::Payload, tracker::*};
use std::collections::{BTreeMap, BTreeSet};

fn project(history: &History) -> TrackerProjection {
    TrackerProjection {
        heights: history
            .iter()
            .map(|(&h, e)| {
                (
                    h,
                    HeightEntry {
                        selected: e.selected,
                        candidates: e
                            .candidates
                            .iter()
                            .map(|(&d, s)| (d, s.members().keys32))
                            .collect(),
                    },
                )
            })
            .collect(),
        ready: Vec::new(),
    }
}

#[test]
fn votes_through_context_change_and_retention_to_replay() {
    let weights = BTreeMap::from([([1; 32], 1)]);
    let eligible = BTreeSet::from([[2; 20]]);
    let now = Clock(20, 1, 0);
    for high in [49999, 50000, 50001, 50004, 50005, 50006, 50007, u64::MAX] {
        let keys = [0, 4, 5, 6, high];
        for mask in 0..32 {
            let mut history = History::new();
            let mut selected = Vec::new();
            for (i, &height) in keys.iter().enumerate().rev() {
                // Under the first context the long key alone is insufficient.
                // Under the second, candidate 1 still fails the count check.
                let active = mask & (1 << i) != 0;
                if active {
                    selected.push(height);
                }
                for byte in [3, 2, 1] {
                    let result = record(
                        &mut history,
                        Vote {
                            height,
                            digest: [byte; 32],
                            long: Some(([1; 32], true)),
                            short: Some(([if active && byte != 1 { 2 } else { 9 }; 20], true)),
                            payload: Payload([byte; 72]),
                        },
                        |c| supports(&weights, &c.keys32, 1., &eligible, 1, &c.keys20),
                    );
                    assert!(result.selection.is_none());
                }
            }
            selected.reverse();
            let gate = |c: &node115_digest_vote_admission::Candidate| {
                supports(&weights, &c.keys32, 0.5, &eligible, 1, &c.keys20)
            };
            let rows = recheck(&mut history, gate);
            assert_eq!(rows.iter().map(|r| r.height).collect::<Vec<_>>(), selected);
            assert!(rows.iter().all(|r| r.digest == [2; 32]));
            for registered in [false, true] {
                let mut history = history.clone();
                let mut state = PendingProducer {
                    pending: PendingStorage::Tree(Default::default()),
                    watermark: 10,
                    match_word: 0x101,
                };
                assert_eq!(
                    state.apply_selected(&mut history, 5, now, rows.iter().map(|r| r.height)),
                    Some(selected.len())
                );
                let last = selected.last().copied().unwrap_or_default();
                assert_eq!(state.watermark, last.max(10));
                assert_eq!(
                    state.match_word,
                    if selected.contains(&5) { 1 } else { 0x101 }
                );
                assert!(
                    matches!(state.pending,PendingStorage::Ring{len,..} if len==selected.len())
                        || selected.is_empty()
                );
                let retained = |key: &u64| key.abs_diff(last) <= 50000 || *key > last;
                assert_eq!(
                    history.keys().copied().collect::<Vec<_>>(),
                    keys.into_iter().filter(retained).collect::<Vec<_>>()
                );
                assert!(recheck(&mut history, gate).is_empty());
                let expected: Vec<_> = selected
                    .iter()
                    .copied()
                    .filter(retained)
                    .map(|k| (k, [2; 32]))
                    .collect();
                let mut tracker = project(&history);
                let mut pending = state.pending;
                let registry = if registered {
                    [(1, [([1; 32], [2; 20])].into())].into()
                } else {
                    Default::default()
                };
                let result = tracker
                    .replay_pending(&mut pending, now, 0., &registry, 1, &[(5, [0; 32])].into())
                    .unwrap();
                assert!(matches!(pending, PendingStorage::Ring { len: 0, .. }));
                if !registered {
                    assert!(result.sink_pairs.is_empty());
                    continue;
                }
                assert_eq!(result.sink_pairs, expected);
                if let Some(index) = expected.iter().position(|r| r.0 == 5) {
                    assert_eq!(result.comparisons.len(), index + 1);
                    assert_eq!(result.comparisons[index].comparison, Comparison::Mismatch);
                } else {
                    assert_eq!(result.comparisons.len(), expected.len());
                }
            }
        }
    }
}
