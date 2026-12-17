use node115_oracle_nested_keys::{
    dispatch::{dispatch, Pending, State},
    native_filter::{Child, Row, Value, Walk},
    Address, Map,
};
use std::{
    cmp::Reverse,
    collections::{BTreeMap, BinaryHeap, VecDeque},
    num::NonZeroI32,
};

fn addr(id: u8) -> Address {
    let mut a = [0x10; 20];
    a[19] = id;
    a
}

fn val(selection: u64) -> Value {
    Value {
        prefix: [0; 2],
        selection,
        suffix: [0; 8],
    }
}

#[test]
fn value_layout_matches_node115_88_byte_stride() {
    assert_eq!(core::mem::size_of::<Value>(), 88);
    assert_eq!(core::mem::offset_of!(Value, selection), 16);
}

#[test]
fn walk_filters_across_active_outer_and_supplement_mixed_containers() {
    let wanted = 77u64;
    let active_map = Map::Ring(VecDeque::from([(1, val(10)), (2, val(77)), (3, val(77))]));
    let outer_map = Map::Tree(BTreeMap::from([
        (addr(2), Map::Tree(BTreeMap::from([(10, val(99))]))),
        (
            addr(3),
            Map::Ring(VecDeque::from([(20, val(77)), (21, val(88))])),
        ),
    ]));
    let supp_map = Map::Tree(BTreeMap::from([(30, val(77))]));
    let rows: Vec<Row> = Walk::new(
        Some(&outer_map),
        &wanted,
        Some(Child::new(addr(1), &active_map, &wanted)),
        Some(Child::new(addr(4), &supp_map, &wanted)),
    )
    .collect();
    assert_eq!(
        rows,
        vec![
            Row { address: addr(1), key: 2 },
            Row { address: addr(1), key: 3 },
            Row { address: addr(3), key: 20 },
            Row { address: addr(4), key: 30 },
        ]
    );
}

#[test]
fn dispatch_orders_filtered_then_pending_and_requeues_deferred() {
    let t1 = Pending {
        stamp: (NonZeroI32::new(1).unwrap(), 10, 0),
        address: addr(2),
        key: 5,
    };
    let t2 = Pending {
        stamp: (NonZeroI32::new(2).unwrap(), 10, 0),
        address: addr(3),
        key: 6,
    };
    let mut live_match = [0u64; 13];
    live_match[0] = 42;
    let mut live_other = [0u64; 13];
    live_other[0] = 99;

    let mut state = State {
        pending: BinaryHeap::from([Reverse(t2), Reverse(t1)]),
        live: Map::Tree(BTreeMap::from([
            (addr(2), Map::Tree(BTreeMap::from([(5, live_other)]))),
            (addr(3), Map::Ring(VecDeque::from([(6, live_match)]))),
        ])),
        filtered: Map::Tree(BTreeMap::from([(
            addr(1),
            Map::Tree(BTreeMap::from([(1, val(42))])),
        )])),
    };

    let mut seen = Vec::new();
    dispatch(&mut state, 42, 0xaa, 0xbb, |_st, a, k, tag, x, y| {
        assert_eq!(*tag, (1 << 63) + 1);
        assert_eq!((x, y), (0xaa, 0xbb));
        seen.push((*a, k));
    });
    assert_eq!(seen, vec![(addr(1), 1), (addr(3), 6)]);
    assert_eq!(state.pending.len(), 1);
    assert_eq!(state.pending.pop(), Some(Reverse(t1)));
}

#[test]
fn dispatch_phase1_mutations_are_visible_in_phase2() {
    let newly_queued = Pending {
        stamp: (NonZeroI32::new(5).unwrap(), 0, 0),
        address: addr(9),
        key: 77,
    };
    let mut live_match = [0u64; 13];
    live_match[0] = 7;

    let mut state = State {
        pending: BinaryHeap::new(),
        live: Map::Tree(BTreeMap::from([(
            addr(9),
            Map::Tree(BTreeMap::from([(77, live_match)])),
        )])),
        filtered: Map::Tree(BTreeMap::from([(
            addr(1),
            Map::Tree(BTreeMap::from([(1, val(7))])),
        )])),
    };

    let mut seen = Vec::new();
    dispatch(&mut state, 7, 0, 0, |st, a, k, _tag, _, _| {
        seen.push((*a, k));
        if *a == addr(1) {
            st.pending.push(Reverse(newly_queued));
        }
    });
    assert_eq!(seen, vec![(addr(1), 1), (addr(9), 77)]);
    assert!(state.pending.is_empty());
}
