// MIT. Boundary cases for the independently rebuilt level walk only.
use level_check::{Level, Order, PriorityKey, PriorityMap, RingRow, Slab, Slot, check_level};
use std::collections::VecDeque;

fn occupied(px: i64, size: u64, next: Option<usize>) -> Slot {
    Slot::Occupied(Order {
        prev: None,
        next,
        opaque: [0; 18],
        px,
        rest: [0; 5],
        size,
        tail: [0; 5],
    })
}

fn level(cursor: Option<usize>) -> Level {
    Level {
        head: Some(0),
        tail: None,
        cursor,
        ring: VecDeque::new(),
        priorities: PriorityMap::Small(VecDeque::new()),
        total_size: 0,
        count: 0,
    }
}

fn walk(level: Level, entries: Vec<Slot>) {
    let live_count = entries
        .iter()
        .filter(|e| matches!(e, Slot::Occupied(_)))
        .count();
    let orders = Slab {
        entries,
        live_count,
        next_free: usize::MAX,
    };
    // Keep all five arguments across the ThinLTO test link.
    let check = std::hint::black_box(check_level as fn(&Level, usize, bool, i64, &Slab));
    check(&level, 0, false, -49_999, &orders);
}

#[test]
fn empty_and_absent_cursor() {
    walk(level(None), vec![]);
    walk(level(None), vec![occupied(-1, 0, None)]);
    walk(level(Some(0)), vec![]);
}

#[test]
fn bad_next_and_vacant_next_end_the_walk() {
    // The crossed-book replay made the successor absent or vacant,
    // then set a later order's limit price to -1.
    for index in [1, 3, usize::MAX] {
        walk(
            level(Some(0)),
            vec![
                occupied(49_999, 500, Some(index)),
                Slot::Vacant(2),
                occupied(-1, 900, None),
            ],
        );
    }
}

#[test]
fn late_cursor_and_unsigned_size() {
    // A negative earlier price is outside the cursor suffix.
    walk(
        level(Some(1)),
        vec![
            occupied(-1, 1, None),
            occupied(0, u64::MAX, Some(2)),
            occupied(i64::MAX, 0, None),
        ],
    );
}

#[test]
#[should_panic(expected = "TryFromIntError")]
fn cursor_only_reaches_negative_price() {
    // Cutting the head's next link cannot hide an independently set cursor.
    walk(
        level(Some(1)),
        vec![occupied(49_999, 500, Some(2)), occupied(-1, 900, None)],
    );
}

#[test]
#[should_panic(expected = "TryFromIntError")]
fn negative_price_at_second_live_slot() {
    walk(
        level(Some(0)),
        vec![occupied(0, 0, Some(1)), occupied(i64::MIN, 0, None)],
    );
}

fn key(oid: u64) -> PriorityKey {
    PriorityKey { priority: 7, oid }
}

#[test]
fn wrapped_priority_and_ring_rows() {
    let mut l = level(None);
    let mut rows = VecDeque::with_capacity(4);
    for i in 0..4 {
        rows.push_back((key(i), 0));
        l.ring.push_back(RingRow {
            key: key(i),
            opaque: [0; 2],
        });
    }
    rows.pop_front();
    rows.push_back((key(5), 1));
    l.ring.pop_front();
    l.ring.push_back(RingRow {
        key: key(6),
        opaque: [0; 2],
    });
    assert!(!rows.as_slices().1.is_empty());
    assert!(!l.ring.as_slices().1.is_empty());
    l.priorities = PriorityMap::Small(rows);
    // No cursor. A live negative price in the priority scan alone is harmless.
    walk(l, vec![occupied(-1, 0, None), occupied(-1, 0, None)]);
}

#[test]
fn tree_skips_bad_indices_and_rejoins_after_ring_misses() {
    let mut l = level(Some(0));
    l.priorities = PriorityMap::Large((0..256).map(|oid| (key(oid), oid as usize % 3)).collect());
    l.ring.push_back(RingRow {
        key: key(0),
        opaque: [0; 2],
    });
    walk(l, vec![occupied(1, 0, None), Slot::Vacant(0)]);
}

#[test]
#[should_panic(expected = "TryFromIntError")]
fn tree_rejoins_cursor_after_miss() {
    let mut l = level(Some(0));
    l.priorities = PriorityMap::Large((0..256).map(|oid| (key(oid), 0)).collect());
    walk(l, vec![occupied(-1, 1, None)]);
}
