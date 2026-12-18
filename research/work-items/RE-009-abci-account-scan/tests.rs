include!("scan.rs");
use std::collections::{BTreeMap, VecDeque};

fn row(id: u8) -> Row {
    let mut address = [0; 20];
    address[19] = id;
    Row {
        before: [0; 14],
        address,
        tail: [0; 28],
    }
}

fn check(rows: Map<u64, Row>, ids: &[u8]) {
    let state = State {
        before: [0; 115],
        rows,
    };
    for &id in ids {
        let mut key = row(id).address;
        assert!(member(&state, &key));
        key[0] = 1;
        assert!(!member(&state, &key));
    }
    assert!(!member(&state, &row(255).address));
}

#[test]
fn empty_and_wrapped() {
    check(Map::Short(VecDeque::new()), &[]);
    let mut ring = VecDeque::with_capacity(4);
    for i in 0..4 {
        ring.push_back((i, row(i as u8)));
    }
    ring.pop_front();
    ring.pop_front();
    ring.push_back((4, row(4)));
    ring.push_back((5, row(5)));
    assert_eq!(ring.as_slices().1.len(), 2);
    check(Map::Short(ring), &[2, 3, 4, 5]);
}

#[test]
fn tree_boundaries() {
    check(Map::Long(BTreeMap::new()), &[]);
    for n in [1u8, 11, 12, 127] {
        check(
            Map::Long((0..n).map(|i| (1000 - u64::from(i), row(i))).collect()),
            &(0..n).collect::<Vec<_>>(),
        );
    }
}
