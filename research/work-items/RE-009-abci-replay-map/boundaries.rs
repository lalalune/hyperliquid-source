//! Probe-only tests. No captured code runs.
mod base;
use base::{Map, ReplayMap, Row};

fn row(key: u8, occurrence: u64) -> Row {
    let mut address = [0; 20];
    address[19] = key;
    (address, [occurrence; 9])
}

#[test]
fn sorted_and_last_value_retained() {
    for count in [0, 1, 2, 19, 20, 21, 63, 64, 65, 66] {
        for copies in 1..=3 {
            let input = (0..copies)
                .flat_map(|n| (0..count).rev().map(move |k| row(k, n)))
                .collect();
            let result: Vec<Row> = match base::upstream(input) {
                Map::Small(deque) => {
                    assert!(count <= 64);
                    deque.into_iter().collect()
                }
                Map::Large(tree) => {
                    assert!(count > 64);
                    tree.into_iter().collect()
                }
            };
            let expected: Vec<_> = (0..count).map(|k| row(k, copies - 1)).collect();
            assert_eq!(result, expected);
        }
    }
}

#[test]
fn threshold_follows_compaction() {
    let mut rows: Vec<_> = (0..64).map(|k| row(k, 0)).collect();
    rows.push(row(0, 1));
    let Map::Small(deque) = ReplayMap::from_rows(rows) else {
        panic!()
    };
    assert_eq!(deque.len(), 64);
    assert_eq!(deque[0], row(0, 1));
}
