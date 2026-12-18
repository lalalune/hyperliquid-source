// Test the same MIT row builder under the test allocator.
use base::l1x::L1Map;
type Key = [u8; 20];
type Value = Vec<[u64; 9]>;
fn row(id: u8, value: u64) -> (Key, Value) {
    let mut key = [0; 20];
    key[19] = id;
    (key, vec![[value; 9]])
}

#[test]
fn layout() {
    assert_eq!(std::mem::size_of::<(Key, Value)>(), 48);
    assert_eq!(std::mem::offset_of!((Key, Value), 1), 24);
    assert_eq!(std::mem::size_of::<[u64; 9]>(), 72);
    assert_eq!(std::mem::size_of::<L1Map<Key, Value>>(), 32);
}

#[test]
fn empty_single_and_sort_boundary() {
    for n in [0, 1, 2, 20, 21] {
        let mut rows = Vec::with_capacity(96);
        rows.extend((0..n).rev().map(|i| row(i, i.into())));
        let L1Map::Small(ring) = L1Map::from_rows(rows) else {
            panic!()
        };
        assert_eq!(ring.capacity(), n as usize);
        assert!(ring.iter().map(|r| r.0[19]).eq(0..n));
    }
}

#[test]
fn cutoff_follows_dedup_and_last_wins() {
    for n in [64, 65] {
        let mut rows = (0..n).rev().map(|i| row(i, 0)).collect::<Vec<_>>();
        rows.extend([row(1, 12), row(0, 20), row(1, 30)]);
        let ordered: Vec<_> = match L1Map::from_rows(rows) {
            L1Map::Small(ring) => {
                assert_eq!(n, 64);
                ring.into_iter().collect()
            }
            L1Map::Large(tree) => {
                assert_eq!(n, 65);
                tree.into_iter().collect()
            }
        };
        assert_eq!(ordered.len(), n as usize);
        assert_eq!(ordered[0], row(0, 20));
        assert_eq!(ordered[1], row(1, 30));
        assert_eq!(ordered[n as usize - 1], row(n - 1, 0));
    }
}

#[test]
fn separated_duplicates_with_empty_payloads() {
    let low = [0u8; 20];
    let mut high = low;
    high[0] = 1;
    let mut near = low;
    near[16] = 255;
    let rows = vec![
        (high, vec![[2; 9]]),
        (low, vec![]),
        (near, vec![[3; 9]]),
        (low, vec![[5; 9], [7; 9]]),
        (high, vec![]),
    ];
    let L1Map::Small(ring) = L1Map::from_rows(rows) else {
        panic!()
    };
    assert_eq!(ring[0], (low, vec![[5; 9], [7; 9]]));
    assert_eq!(ring[1], (near, vec![[3; 9]]));
    assert_eq!(ring[2], (high, vec![]));
}
