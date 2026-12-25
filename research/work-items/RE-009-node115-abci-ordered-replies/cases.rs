use super::*;
use reply::{Outcome, Reply};
use std::collections::{BTreeMap, VecDeque};
use std::sync::Arc;

fn item(i: u64) -> (u64, Bundle) {
    let reply = if i % 3 == 0 {
        Err(format!("rejection {i}"))
    } else {
        Ok(Reply::D(vec![i, i + 1]))
    };
    let group = if i % 4 == 3 {
        vec![]
    } else {
        vec![Outcome {
            reply,
            user: Some([(!i) as u8; 20]),
        }]
    };
    (i, Bundle([i as u8; 32], group))
}

fn check(map: L1Map<u64, Bundle>) {
    let pointers: Vec<_> = (0..map.len() as u64)
        .map(|i| map.get(&i).unwrap().1.as_ptr())
        .collect();
    let header = Header(
        (0..pointers.len())
            .map(|i| ([i as u8; 32], Arc::new(())))
            .collect(),
    );
    let grouped = collect_replies(map, &header);
    assert_eq!(grouped.len(), pointers.len());
    for (i, Bundle(prefix, rows)) in grouped.into_iter().enumerate() {
        assert_eq!(prefix, header.0[i].0);
        assert_eq!(rows.as_ptr(), pointers[i]);
        if i % 4 == 3 {
            assert!(rows.is_empty());
            continue;
        }
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].user, Some([!(i as u8); 20]));
        match &rows[0].reply {
            Err(msg) => assert_eq!(msg, &format!("rejection {i}")),
            Ok(Reply::D(values)) => assert_eq!(values, &[i as u64, i as u64 + 1]),
            _ => panic!("unexpected reply"),
        }
        assert_eq!(rows[0].reply.is_err(), i % 3 == 0);
    }
}

#[test]
fn no_rows_in_either_storage_form() {
    check(L1Map::Small(VecDeque::new()));
    check(L1Map::Large(BTreeMap::new()));
}

#[test]
fn wrapped_ring_both_segments_move_in_order() {
    let mut ring = VecDeque::with_capacity(8);
    ring.push_back(item(3));
    for i in (0..3).rev() {
        ring.push_front(item(i));
    }
    ring.extend((4..8).map(item));
    assert!(!ring.as_slices().1.is_empty());
    check(L1Map::Small(ring));
}

#[test]
fn reversed_insertion_at_promotion_boundary_and_across_tree_levels() {
    for n in [1, 2, 63, 64, 65, 97, 883] {
        let mut map = L1Map::new();
        for (index, reply) in (0..n).rev().map(item) {
            assert!(map.insert(index, reply).is_none());
        }
        assert_eq!(matches!(map, L1Map::Large(_)), n > 64);
        check(map);
    }
}
