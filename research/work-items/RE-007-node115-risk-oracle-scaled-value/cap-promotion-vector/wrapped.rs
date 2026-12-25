// Synthetic fixtures for the reconstructed Rust library only.
use node115_risk_oracle_scaled_value::{stage_cap, AssetRow, SmallMap, ValueBook};
use std::collections::VecDeque;

fn main() {
    let book = ValueBook {
        head: [0; 0xf0],
        values: SmallMap::Large(Default::default()),
        mid: [0; 0x38],
        rows: (0..140)
            .map(|_| AssetRow {
                f00: [0; 4],
                factor: 1,
                f28: [0; 7],
            })
            .collect(),
    };
    assert_eq!(std::mem::size_of::<(u64, Option<u64>)>(), 24);
    for n in [63usize, 64] {
        let mut count = 0;
        for capacity in [64, 71] {
            for head in 0..capacity {
                let first = n.min(capacity - head);
                for rank in 0..=n {
                    for value in [None, Some(1_000_000)] {
                        let mut ring = VecDeque::with_capacity(capacity);
                        ring.resize(head + 1, (0, None));
                        ring.drain(..head);
                        // Draining a prefix retains one row so the head stays observable.
                        let mut physical = vec![None; capacity];
                        for i in 0..n {
                            let k = 2 * (i as u64 + 1);
                            let row = (k, (i % 5 != 0).then_some(2_000_000 + k));
                            physical[(head + i) % capacity] = Some(row);
                            if i == 0 {
                                ring[0] = row;
                            } else {
                                ring.push_back(row);
                            }
                        }
                        let (a, b) = ring.as_slices();
                        assert_eq!((a.len(), b.len()), (first, n - first));
                        let mut expected: Vec<_> = physical[head..head + first]
                            .iter()
                            .chain(&physical[..n - first])
                            .map(|r| r.unwrap())
                            .collect();
                        let key = rank as u64 * 2 + 1;
                        expected.insert(rank, (key, value));
                        let mut changes = SmallMap::Small(ring);
                        assert_eq!(stage_cap(&book, &mut changes, key, value), Ok(None));
                        match changes {
                            SmallMap::Large(tree) => {
                                assert_eq!(n, 64);
                                assert!(tree.into_iter().eq(expected));
                            }
                            SmallMap::Small(rows) => {
                                assert_eq!(n, 63);
                                assert!(rows.into_iter().eq(expected));
                            }
                        }
                        count += 1;
                    }
                }
            }
        }
        println!(
            "rows={n} capacity=64,71 heads=135 ranks={} values=2 passed={count}",
            n + 1
        );
    }
}
