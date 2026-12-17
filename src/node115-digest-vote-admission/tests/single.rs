use node115_digest_reference_handoff::{HeightEntry, TrackerProjection, timer::*};
use node115_digest_support_gate::supports;
use node115_digest_vote_admission::{support::Payload, tracker::*};
use std::{cell::RefCell, collections::BTreeMap};

#[test]
fn single_result_boundaries_and_recorder_order() {
    let submitted = core::array::from_fn(|i| i as u8);
    for h in [49999, 50000, 50001, 50002, u64::MAX] {
        for word in [0, 0x8000_0000_0000_0000, 0x8000_0000_0000_0001, u64::MAX] {
            for byte in 0..=32 {
                let mut row = [0xff; 96];
                row[..8].copy_from_slice(&u64::to_le_bytes(word));
                row[64..].copy_from_slice(&submitted);
                if byte < 32 {
                    row[64 + byte] ^= 1;
                }
                let mut producer = PendingProducer {
                    pending: PendingStorage::Tree(Default::default()),
                    watermark: 50001,
                    match_word: 0xabcd,
                };
                let mut history = BTreeMap::from([(0, ()), (1, ()), (h, ())]);
                let events = RefCell::new(Vec::new());
                let live = word != 0x8000_0000_0000_0001;
                let status = producer.apply_single(
                    &mut history,
                    50001,
                    Clock(20, 1, 0),
                    SingleVoteResult {
                        height: h,
                        submitted: &submitted,
                        result: &row,
                    },
                    |tag| events.borrow_mut().push(tag),
                    || events.borrow_mut().push(99),
                );
                assert_eq!(status, Some([0xa2, 1, u8::from(live)]));
                let expected: &[u8] = if !live {
                    &[]
                } else if byte < 32 {
                    &[10, 99]
                } else {
                    &[99]
                };
                assert_eq!(*events.borrow(), expected);
                assert_eq!(
                    producer.match_word,
                    if live && h == 50001 { 1 } else { 0xabcd }
                );
                assert_eq!(producer.watermark, if live { h.max(50001) } else { 50001 });
                assert_eq!(
                    matches!(producer.pending, PendingStorage::Ring { len: 1, .. }),
                    live
                );
                assert_eq!(
                    history.keys().copied().collect::<Vec<_>>(),
                    [0, 1, h]
                        .into_iter()
                        .filter(|k| !live || h - k <= 50000)
                        .collect::<Vec<_>>()
                );
            }
        }
    }
}

#[test]
fn quorum_crossing_then_duplicate_to_timer() {
    let mut history = History::new();
    let digest = [7; 32];
    let weights = [([1; 32], 1)].into();
    let eligible = [[2; 20]].into();
    let mut state = PendingProducer {
        pending: PendingStorage::Tree(Default::default()),
        watermark: 0,
        match_word: 0,
    };
    let now = Clock(20, 1, 0);
    for i in 0..3 {
        let vote = Vote {
            height: 5,
            digest,
            long: Some(([1; 32], true)),
            short: (i != 0).then_some(([2; 20], true)),
            payload: Payload([i; 72]),
        };
        let update = record(&mut history, vote, |c| {
            supports(&weights, &c.keys32, 0.5, &eligible, 1, &c.keys20)
        });
        // Only materialize fields read by the continuation.
        let mut result = [0; 96];
        if let Some((d, _)) = update.selection {
            result[64..].copy_from_slice(&d);
        } else {
            result[..8].copy_from_slice(&0x8000_0000_0000_0001u64.to_le_bytes());
        }
        let status = state.apply_single(
            &mut history,
            5,
            now,
            SingleVoteResult {
                height: 5,
                submitted: &digest,
                result: &result,
            },
            |_| panic!(),
            || assert_eq!(i, 1),
        );
        assert_eq!(status, Some([0xa2, 1, u8::from(i == 1)]));
    }
    let entry = &history[&5];
    let mut tracker = TrackerProjection::default();
    tracker.heights.insert(
        5,
        HeightEntry {
            selected: entry.selected,
            candidates: [(digest, entry.candidates[&digest].members().keys32)].into(),
        },
    );
    let registry = [(1, [([1; 32], [2; 20])].into())].into();
    let replay = tracker
        .replay_pending(
            &mut state.pending,
            now,
            0.,
            &registry,
            1,
            &Default::default(),
        )
        .unwrap();
    assert_eq!(replay.sink_pairs, [(5, digest)]);
}
