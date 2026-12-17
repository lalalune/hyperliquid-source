use node115_digest_reference_handoff::timer::*;
use std::cell::RefCell;

const STOP: u64 = (1 << 63) + 1;

#[test]
fn single_then_batch_uses_the_installed_descriptor() {
    let mut cases = 0;
    for key in [0, 49999, 50000, 50001, 50032, 50033, 50034, 50065, u64::MAX] {
        for marker in [STOP - 1, STOP, STOP + 1] {
            for changed in [0, 15, 16, 31, 32] {
                let mut producer = PendingProducer {
                    pending: PendingStorage::Tree(Default::default()),
                    watermark: 50100,
                    match_word: 0xff00,
                };
                let mut history = VoteHistory::Tree((0..65).map(|h| (h, [h; 9])).collect());
                let events = RefCell::new(Vec::new());
                let mut result = [0x55; 96];
                result[..8].copy_from_slice(&marker.to_le_bytes());
                if changed < 32 {
                    result[64 + changed] ^= 1;
                }
                let vote = SingleVoteResult {
                    height: key,
                    submitted: &[0x55; 32],
                    result: &result,
                };
                let live = marker != STOP;
                let status = producer.apply_single_history(
                    &mut history,
                    key,
                    Clock(20, 1, 0),
                    vote,
                    |tag| events.borrow_mut().push(tag),
                    || events.borrow_mut().push(0),
                );
                assert_eq!(status, Some([0xa2, 1, live as u8]));
                let expected = if !live {
                    vec![]
                } else if changed == 32 {
                    vec![0]
                } else {
                    vec![10, 0]
                };
                assert_eq!(*events.borrow(), expected);
                assert_eq!(producer.match_word, if live { 1 } else { 0xff00 });
                assert_eq!(
                    producer.watermark,
                    if live { key.max(50100) } else { 50100 }
                );
                let original = (0u64..65)
                    .filter(|h| !live || h + 50000 >= key)
                    .collect::<Vec<_>>();
                check(&history, &original);
                let mut row = [0; 104];
                row[..8].copy_from_slice(&50037u64.to_le_bytes());
                assert_eq!(
                    producer.apply_history_rows(&mut history, 0, Clock(20, 2, 0), &[row], || {}),
                    Some(1)
                );
                check(
                    &history,
                    &original
                        .into_iter()
                        .filter(|h| *h >= 37)
                        .collect::<Vec<_>>(),
                );
                let PendingStorage::Ring { len, .. } = producer.pending else {
                    panic!()
                };
                assert_eq!(len, 1 + usize::from(live));
                cases += 1;
            }
        }
    }
    println!("{cases} single-to-batch transitions");
}

fn check(history: &VoteHistory, expected: &[u64]) {
    let rows: Vec<_> = match history {
        VoteHistory::Tree(t) => {
            assert!(expected.len() >= 32);
            t.iter().map(|(&h, &v)| HistoryRow(h, v)).collect()
        }
        VoteHistory::Flat(r) => {
            assert!(expected.len() < 32);
            r.iter().copied().collect()
        }
    };
    assert_eq!(
        rows,
        expected
            .iter()
            .map(|&h| HistoryRow(h, [h; 9]))
            .collect::<Vec<_>>()
    );
}
