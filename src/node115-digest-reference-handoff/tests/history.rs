use node115_digest_reference_handoff::timer::*;
use std::collections::VecDeque;

#[test]
fn wrapped_vote_history_through_pending_insertion() {
    let mut cases = 0;
    for n in [0, 1, 2, 6, 11, 31, 32, 33, 63, 64] {
        for cap in [n, n + 3] {
            for head in 0..cap.max(1) {
                let mut rows = VecDeque::with_capacity(cap);
                for _ in 0..head {
                    rows.push_back(HistoryRow(0, [0; 9]));
                    rows.pop_front();
                }
                for i in 0..n {
                    let h = 2 * i as u64;
                    rows.push_back(HistoryRow(h, core::array::from_fn(|j| h * 100 + j as u64)));
                }
                assert_eq!(rows.as_slices().0.len(), n.min(cap - head));
                for key in (49999..=50000 + 2 * n as u64).chain([1 << 63, u64::MAX]) {
                    let mut producer = PendingProducer {
                        pending: PendingStorage::Tree(Default::default()),
                        watermark: 9,
                        match_word: 0xffff,
                    };
                    let mut history = VecDeque::with_capacity(cap);
                    for _ in 0..head {
                        history.push_back(HistoryRow(0, [0; 9]));
                        history.pop_front();
                    }
                    history.extend(rows.iter().copied());
                    assert_eq!(history.as_slices(), rows.as_slices());
                    let expected: Vec<_> = rows
                        .iter()
                        .copied()
                        .filter(|r| key - r.0 <= 50000)
                        .collect();
                    assert_eq!(
                        producer.apply_flat_selected(&mut history, key, Clock(20, 1, 0), [key]),
                        Some(1)
                    );
                    assert_eq!(producer.watermark, key);
                    assert_eq!(producer.match_word, 1);
                    assert_eq!(history.as_slices(), (expected.as_slice(), [].as_slice()));
                    assert_eq!(history.capacity(), expected.len());
                    cases += 1;
                }
            }
        }
    }
    println!("{cases} flat cases");
}
