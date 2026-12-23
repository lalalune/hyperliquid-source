use node115_digest_reference_handoff::timer::{HistoryRow, VoteHistory};
use std::collections::VecDeque;

// 0x4de468c chooses the two physical source lengths before the copy
// at 0x4de48ef. Check the surviving input as well as the new deque.
#[test]
fn flat_split_preserves_prefix_layout_and_packs_suffix() {
    let mut counts = [0usize; 5];
    for cap in (0..=16).chain([31, 32, 33, 64]) {
        for head in 0..cap.max(1) {
            for n in 0..=cap {
                let first = n.min(cap - head);
                let data: Vec<_> = (0..n)
                    .map(|i| {
                        let height = (1u64 << 63) - 32 + 2 * i as u64;
                        HistoryRow(height, std::array::from_fn(|j| height ^ (j as u64 + 1)))
                    })
                    .collect();
                for k in 0..=n {
                    let mut rows = VecDeque::with_capacity(cap);
                    for _ in 0..head {
                        rows.push_back(HistoryRow(0, [0; 9]));
                        rows.pop_front();
                    }
                    rows.extend(data.iter().copied());
                    assert_eq!(rows.as_slices(), data.split_at(first));
                    let old = rows.as_slices().0.as_ptr();
                    let mut left = VoteHistory::Flat(rows);
                    let cutoff = data.get(k).map_or(u64::MAX, |row| row.0);
                    let VoteHistory::Flat(right) = left.split_off(cutoff) else {
                        panic!("flat suffix expected");
                    };
                    let VoteHistory::Flat(left) = left else {
                        panic!("flat prefix expected");
                    };
                    assert_eq!(left.capacity(), cap);
                    assert_eq!(left.as_slices(), data[..k].split_at(first.min(k)));
                    if k > 0 {
                        assert_eq!(left.as_slices().0.as_ptr(), old);
                    }
                    assert_eq!(right.capacity(), n - k);
                    assert_eq!(right.as_slices(), (&data[k..], [].as_slice()));
                    let class = match () {
                        _ if n == 0 => 0,
                        _ if k < first && first == n => 1,
                        _ if k < first => 2,
                        _ if k == first => 3,
                        _ => 4,
                    };
                    counts[class] += 1;
                }
            }
        }
    }
    println!("empty, contiguous early, wrapped early, at seam, past seam = {counts:?}");
    assert!(counts.iter().all(|&v| v > 0));
}
