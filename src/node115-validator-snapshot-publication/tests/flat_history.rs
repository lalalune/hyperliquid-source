#[path = "../flat_history.rs"]
mod flat_history;
use flat_history::{FlatHistory, Row};

#[test]
fn empty_and_invalid_cursors() {
    let mut empty = FlatHistory::new(&[], 0, 0).unwrap();
    assert_eq!(empty.pop_min(), Err(0x8000_0000_0000_0001));
    assert_eq!(empty.cursor(), (0, 0));
    assert!(FlatHistory::new(&[], 1, 0).is_none());
    assert!(FlatHistory::new(&[[0; 56]], 1, 1).is_none());
    assert!(FlatHistory::new(&[[0; 56]], 0, 2).is_none());
}

#[test]
fn wrapped_pruning_respects_both_stops() {
    let mut rows = vec![[0; 56]; 1003];
    let first = i64::MAX as u64;
    for i in 0..rows.len() {
        let slot = (1002 + i) % rows.len();
        rows[slot][..8].copy_from_slice(&(first + i as u64).to_le_bytes());
        rows[slot][55] = i as u8;
    }
    let mut history = FlatHistory::new(&rows, 1002, 1003).unwrap();
    assert_eq!(history.prune_one(first + 1), Some(&rows[1002]));
    assert_eq!(history.cursor(), (0, 1002));
    assert_eq!(history.prune_one(first + 1), None);
    assert_eq!(history.cursor(), (0, 1002));
    assert_eq!(history.prune_one(u64::MAX), Some(&rows[0]));
    assert_eq!(history.prune_one(u64::MAX), Some(&rows[1]));
    assert_eq!(history.prune_one(u64::MAX), None);
    assert_eq!(history.cursor(), (2, 1000));
}

#[test]
fn every_small_ring_cursor_returns_the_original_row() {
    for capacity in 1..=17 {
        let rows: Vec<Row> = (0..capacity)
            .map(|i| std::array::from_fn(|j| (i * 57 + j) as u8))
            .collect();
        for head in 0..capacity {
            for len in 0..=capacity {
                let mut history = FlatHistory::new(&rows, head, len).unwrap();
                for i in 0..len {
                    assert_eq!(history.pop_min(), Ok(&rows[(head + i) % capacity]));
                }
                let end = ((head + len) % capacity, 0);
                assert_eq!(history.cursor(), end);
                assert_eq!(history.pop_min(), Err(0x8000_0000_0000_0001));
                assert_eq!(history.cursor(), end);
            }
        }
    }
}

#[test]
fn physical_removals_agree_with_owned_publication() {
    use node115_validator_snapshot_publication::{Moment, Snapshot, Store};
    let old = Moment {
        packed_date: (1970 << 13) | 23,
        seconds: 0,
        nanos: 0,
    };
    for selected in [1, 2, 4, 5, 1003] {
        let mut store = Store::<()> {
            history: (1..=1003)
                .map(|key| {
                    (
                        key,
                        Snapshot {
                            members: Default::default(),
                            moment: old,
                        },
                    )
                })
                .collect(),
            active: Default::default(),
            moment: old,
            period: 1.try_into().unwrap(),
            selected_epoch: selected,
            next_epoch: 1004,
        };
        let mut rows = vec![[0; 56]; 1004];
        for key in 1u64..=1004 {
            rows[(key as usize + 1001) % 1004][..8].copy_from_slice(&key.to_le_bytes());
        }
        let mut ring = FlatHistory::new(&rows, 1002, 1004).unwrap();
        while ring.prune_one(selected).is_some() {}
        assert!(store.periodic_publish(1, 0, Moment { seconds: 1, ..old }));
        let (head, len) = ring.cursor();
        let keys = (0..len)
            .map(|i| u64::from_le_bytes(rows[(head + i) % rows.len()][..8].try_into().unwrap()));
        assert!(keys.eq(store.history.keys().copied()));
    }
}
