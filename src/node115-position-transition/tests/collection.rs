use node115_position_transition::{
    collection::PositionBook,
    merge::{Position, Saturation},
};

fn row(size: i64, value: u64) -> Position {
    Position {
        header: [1; 16],
        size,
        adjustments: [-1, 7, -8],
        value,
        tail: [0xa5; 8],
    }
}

fn book<const N: usize>(active: u64, rows: [(u64, Position); N]) -> PositionBook {
    PositionBook {
        rows: rows.into(),
        active,
    }
}

#[test]
fn overlaps_are_consumed_once_and_leftovers_bypass_arithmetic() {
    let only_dst = row(0, 42);
    let only_src = row(-7, 23);
    let dst = book(1, [(1, row(3, 10)), (9, only_dst)]);
    let src = book(99, [(0, only_src), (1, row(-3, 12)), (5, row(0, 99))]);
    let out = dst.combine(src, |_, _| panic!());
    let closed = Position {
        adjustments: [-2, 14, -16],
        ..row(0, 0)
    };
    assert_eq!(
        out,
        book(
            1,
            [(0, only_src), (1, closed), (5, row(0, 99)), (9, only_dst)]
        )
    );
}

#[test]
fn occupied_pass_precedes_lower_unmatched_keys() {
    // A global sorted union would saturate the insertion before closing key 9.
    let dst = book(u64::MAX, [(9, row(-1, 1))]);
    let src = book(0, [(0, row(1, 1)), (9, row(1, 1))]);
    assert_eq!(dst.combine(src, |_, _| panic!()).active, u64::MAX);
}

#[test]
fn unsigned_order_matters_for_saturated_counts_and_events() {
    let dst = book(
        u64::MAX,
        [(u64::MAX, row(1, u64::MAX)), (0, row(0, u64::MAX))],
    );
    let src = book(0, [(u64::MAX, row(-1, 1)), (0, row(1, 1))]);
    let mut events = vec![];
    let out = dst.combine(src, |k, e| events.push((k, e)));
    assert_eq!(
        events,
        [(0, Saturation::Value), (u64::MAX, Saturation::Value)]
    );
    assert_eq!(out.active, u64::MAX - 1);
}

#[test]
fn unmatched_count_and_full_record_boundaries() {
    for count in [0, 1, u64::MAX - 1, u64::MAX] {
        for size in [i64::MIN, -1, 0, 1, i64::MAX] {
            let mut incoming = row(size, u64::MAX);
            incoming.header = std::array::from_fn(|i| i as u8);
            incoming.tail = [0, 1, 2, 3, 4, 5, 6, 7];
            let out = book(count, []).combine(book(17, [(u64::MAX, incoming)]), |_, _| panic!());
            assert_eq!(out.rows[&u64::MAX], incoming);
            assert_eq!(
                out.active,
                if size == 0 || count == u64::MAX {
                    count
                } else {
                    count + 1
                }
            );
            assert_eq!(out.clone().combine(book(0, []), |_, _| panic!()), out);
        }
    }
}

#[test]
fn second_pass_preserves_all_72_byte_labels() {
    // Same distinct byte labels as transfer.py at the 0x42064cc call.
    let bytes: [u8; 72] = std::array::from_fn(|i| i as u8);
    let word = |i: usize| u64::from_le_bytes(bytes[i..i + 8].try_into().unwrap());
    let source = Position {
        header: bytes[8..24].try_into().unwrap(),
        size: word(24) as i64,
        adjustments: [word(32) as i64, word(40) as i64, word(48) as i64],
        value: word(56),
        tail: bytes[64..].try_into().unwrap(),
    };
    let out = book(4, []).combine(book(0, [(word(0), source)]), |_, _| panic!());
    assert_eq!(out, book(5, [(word(0), source)]));
}
