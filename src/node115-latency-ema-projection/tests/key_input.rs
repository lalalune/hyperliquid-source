use node115_latency_ema_projection::{DenominatorNotPositive, Key, Tracker, Trackers};
use std::collections::{BTreeMap, BTreeSet};

#[test]
fn sorted_input_filters_absent_and_unrequested_entries() {
    let mut keys = BTreeSet::new();
    let mut records = BTreeMap::new();
    for i in (0..=255u8).rev() {
        let mut k: Key = [0; 20];
        k[0] = i;
        k[19] = !i;
        if i % 3 != 0 {
            keys.insert(k);
            assert!(!keys.insert(k));
        }
        if i % 2 == 0 {
            records.insert(
                k,
                Tracker {
                    prefix: [0; 16],
                    numerator: i as f64,
                    denominator: if i % 3 == 0 { -1. } else { 2. },
                    tail: [0; 72],
                },
            );
        }
    }
    let table = Trackers::Tree(records);
    assert!(table.collect_keys(&BTreeSet::new()).unwrap().is_empty());
    let rows = table.collect_keys(&keys).unwrap();
    let expected: Vec<_> = (0..=255u8).filter(|i| i % 2 == 0 && i % 3 != 0).collect();
    assert_eq!(rows.len(), expected.len());
    for (row, i) in rows.iter().zip(expected) {
        assert_eq!((row.key[0], row.key[19], row.value), (i, !i, i as f64 / 2.));
    }
    let mut invalid = [0; 20];
    invalid[0] = 252;
    invalid[19] = 3;
    keys.insert(invalid);
    assert_eq!(table.collect_keys(&keys), Err(DenominatorNotPositive));
}
