// MIT. Independent small-domain oracle and caller boundary cases.
use node115_weighted_fastfold::selected::*;

fn row(k: u8, weight: u64) -> Entry {
    Entry {
        key: [k; 20],
        weight,
    }
}

fn check(map: &WeightMap<'_>, keys: &[Key], expected: bool) {
    let nodes = [KeyNode {
        keys,
        children: &[],
        parent: None,
    }];
    let view = KeyTreeView::new(&nodes, Some(0)).unwrap();
    let mut cursor = KeyCursor::new(&view);
    assert_eq!(
        selected_gate(map, &mut cursor),
        expected,
        "{map:?} {keys:?}"
    );
    assert_eq!(cursor.remaining(), 0);
}

#[test]
fn every_small_ring_and_subset() {
    // Derive the oracle before rotating into storage. Unused slots poison the sum.
    for capacity in 0..=6usize {
        for count in 0..=capacity {
            let logical: Vec<_> = (0..count).map(|i| row(i as u8, 1 << i)).collect();
            for head in 0..capacity.max(1) {
                let mut storage = [row(99, u64::MAX); 6];
                for (i, entry) in logical.iter().enumerate() {
                    storage[(head + i) % capacity] = *entry;
                }
                let flat = FlatMapView::new(&storage[..capacity], head, count).unwrap();
                let map = WeightMap::Flat(flat);
                for mask in 0..(1usize << count) {
                    let mut keys: Vec<_> = (0..count)
                        .filter(|i| mask & (1 << i) != 0)
                        .map(|i| [i as u8; 20])
                        .collect();
                    keys.push([80; 20]); // absent
                    let threshold = ((1usize << count) - 1) * 2 / 3;
                    check(&map, &keys, mask > threshold);
                }
            }
        }
    }
}

#[test]
fn seam_choice_and_unselected_carry() {
    // The first prefix row wins equality, but every duplicate enters the total.
    for (weights, expected) in [([7, 1, 2], true), ([6, 1, 2], false), ([1, 7, 2], false)] {
        let rows = weights.map(|w| row(1, w));
        check(
            &WeightMap::Flat(FlatMapView::new(&rows, 2, 3).unwrap()),
            &[[1; 20]],
            expected,
        );
    }
    let rows = [row(2, 1), row(1, u64::MAX)];
    check(
        &WeightMap::Flat(FlatMapView::new(&rows, 1, 2).unwrap()),
        &[[1; 20]],
        false,
    );
}

#[test]
fn selected_carry_then_resume() {
    let rows = [row(1, u64::MAX)];
    let map = WeightMap::Flat(FlatMapView::new(&rows, 0, 1).unwrap());
    let nodes = [KeyNode {
        keys: &[[1; 20]; 3],
        children: &[],
        parent: None,
    }];
    let view = KeyTreeView::new(&nodes, Some(0)).unwrap();
    let mut cursor = KeyCursor::new(&view);
    assert!(!selected_gate(&map, &mut cursor)); // wrapped MAX-1 would pass
    assert_eq!(cursor.remaining(), 1);
    assert_eq!(cursor.last_yielded(), Some(Position { node: 0, index: 1 }));
    assert!(selected_gate(&map, &mut cursor));
    assert!(!selected_gate(&map, &mut cursor));
}

#[test]
fn internal_row_and_both_leaves() {
    for (middle, left, right, expected) in
        [(6, 1, 2, false), (7, 1, 2, true), (u64::MAX, 0, 1, false)]
    {
        let nodes = [
            MapNode {
                entries: &[row(2, middle)],
                children: &[1, 2],
                parent: None,
            },
            MapNode {
                entries: &[row(1, left)],
                children: &[],
                parent: Some(ParentLink { node: 0, edge: 0 }),
            },
            MapNode {
                entries: &[row(3, right)],
                children: &[],
                parent: Some(ParentLink { node: 0, edge: 1 }),
            },
        ];
        let map = WeightMap::Tree(TreeMapView::new(&nodes, Some(0)).unwrap());
        check(&map, &[[2; 20]], expected);
        check(&map, &[[1; 20], [3; 20]], false);
    }
    check(
        &WeightMap::Tree(TreeMapView::new(&[], None).unwrap()),
        &[],
        false,
    );
}
