use node115_bridge_request_abi::*;
use std::collections::VecDeque;
use std::io::{self, Write};

fn main() {
    let mut out = io::BufWriter::new(io::stdout().lock());
    for tree in [false, true] {
        for n in 0..=65u8 {
            for head in if tree {
                vec![0]
            } else {
                vec![0, 1, n / 2, n + 1]
            } {
                for at in 0..=n {
                    let mut rows = VecDeque::with_capacity(n as usize + 2);
                    for _ in 0..head {
                        rows.push_back(([255; 32], [0; 9]));
                    }
                    rows.push_back(([255; 32], [0; 9]));
                    for _ in 0..head {
                        rows.pop_front();
                    }
                    rows.pop_front();
                    for i in 0..n {
                        rows.push_back(([2 * i + 1; 32], [u64::from(i) + 0x1234567800000000; 9]));
                    }
                    let mut tracker = WithdrawalTracker::default();
                    let outer = WithdrawalKey {
                        word: 4,
                        address: [3; 20],
                    };
                    let nested = WithdrawalKey {
                        word: u64::MAX - 2,
                        address: [at; 20],
                    };
                    let store = if tree {
                        WithdrawalStore::Tree(rows.into_iter().collect())
                    } else {
                        WithdrawalStore::Ring(rows)
                    };
                    tracker
                        .0
                        .entry(outer)
                        .or_default()
                        .pairs
                        .insert(nested, store);
                    let mut req = WithdrawalInputs {
                        keys: WithdrawalKeys { outer, nested },
                        tagged: [2 * at; 33],
                        auxiliary: std::array::from_fn(|i| (i as u8) ^ n),
                    };
                    req.tagged[0] = 1;
                    let mut history = WithdrawalHistory::new();
                    history
                        .entry(5)
                        .or_default()
                        .insert([2 * at; 32], WithdrawalStakes::Tree([([0; 20], 1)].into()));
                    let (result, snapshot) =
                        tracker.track_with_selection(&req, &history, 5).unwrap();
                    assert_eq!(result, TrackResult::Pair(SelectionUpdate::Selected));
                    let snapshot = snapshot.unwrap();
                    req.auxiliary.fill(0xee);
                    assert_eq!(
                        tracker.track_with_selection(&req, &history, 5),
                        Some((TrackResult::Pair(SelectionUpdate::Updated), None))
                    );
                    drop(tracker);
                    out.write_all(&snapshot.nested.native_prefix()).unwrap();
                    let mut write = |row: WithdrawalRow| {
                        out.write_all(&row.0).unwrap();
                        for w in row.1 {
                            out.write_all(&w.to_le_bytes()).unwrap();
                        }
                    };
                    match snapshot.primary {
                        WithdrawalStore::Ring(r) => {
                            assert_eq!((r.capacity(), r.as_slices().1.len()), (r.len(), 0));
                            r.into_iter().for_each(&mut write);
                            out.write_all(&[0]).unwrap();
                        }
                        WithdrawalStore::Tree(t) => {
                            t.into_iter().for_each(&mut write);
                            out.write_all(&[1]).unwrap();
                        }
                    }
                }
            }
        }
    }
}
